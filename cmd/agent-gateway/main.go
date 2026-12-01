// Command agent-gateway is a secretless gateway between AI agents and the APIs they call: one binary, one config
// file, one audit log.
//
//	agent-gateway serve -config gw.json     run the model-API gateway, the CONNECT proxy and the admin socket
//	agent-gateway check -config gw.json     check the config and exit
//	agent-gateway mint                      print a fresh session key (also a canary)
//	agent-gateway forward -listen 127.0.0.1:18120 -to unix:/run/agent-gateway/gw.sock
//	                                        relay TCP on loopback to the gateway's socket, for a container with no network
//	agent-gateway audit verify audit.jsonl  check the audit log's hash chain, its own old files first, and report the
//	                                        first break; or name the files, oldest first
//	agent-gateway version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/config"
	"github.com/dbabi/agent-gateway/internal/egress"
	"github.com/dbabi/agent-gateway/internal/gateway"
	"github.com/dbabi/agent-gateway/internal/metrics"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "agent-gateway:", err)
		os.Exit(1)
	}
}

const usage = `usage:
  agent-gateway serve -config gw.json
  agent-gateway check -config gw.json
  agent-gateway mint
  agent-gateway forward -listen 127.0.0.1:18120 -to unix:/path/gw.sock
  agent-gateway audit verify audit.jsonl | oldest.jsonl ... newest.jsonl
  agent-gateway version`

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "serve", "check":
		path := fs.String("config", "", "the config file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *path == "" {
			return errors.New("-config is required")
		}
		c, err := config.Load(*path, os.Getenv)
		if err != nil {
			return err
		}
		for _, w := range c.Warnings {
			log.Printf("WARNING %s", w)
		}
		if args[0] == "check" {
			admin := ""
			if c.AdminListen != "" {
				admin = ", an admin socket"
			}
			fmt.Fprintf(out, "config ok: %d listeners, %d proxy listeners, %d proxy entries%s\n", len(c.Listen), len(c.ProxyListen),
				len(c.ProxyAllow), admin)
			return nil
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return serve(ctx, c, nil)
	case "mint":
		fmt.Fprintln(out, canary.Mint())
		return nil
	case "forward":
		listen := fs.String("listen", "127.0.0.1:18120", "the loopback address to listen on")
		to := fs.String("to", "", "unix:/path of the gateway's socket")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		path, ok := strings.CutPrefix(*to, "unix:")
		if !ok || path == "" {
			return errors.New("-to must be unix:/path")
		}
		ln, err := listenLoopback(*listen)
		if err != nil {
			return err
		}
		log.Printf("forward: %s -> %s", ln.Addr(), *to)
		return forward(ln, path)
	case "version":
		fmt.Fprintln(out, "agent-gateway", version)
		return nil
	case "audit":
		if len(args) < 3 || args[1] != "verify" {
			return errors.New(usage)
		}
		return verify(args[2:], out)
	}
	return errors.New(usage)
}

// verify checks the audit log's hash chain (#20): one path is the log and its own rotation's old files, read oldest
// first, and more paths are exactly those files, oldest first, as an outside rotator names them.
func verify(paths []string, out io.Writer) error {
	files := paths
	if len(paths) == 1 {
		var err error
		if files, err = audit.Files(paths[0]); err != nil {
			return fmt.Errorf("audit verify: %w", err)
		}
	}
	v, err := audit.Verify(files)
	if err != nil {
		return fmt.Errorf("audit verify: %w", err)
	}
	fmt.Fprintf(out, "audit verify: ok: %d records in %d files, seq %d to %d; the last record's sha256 is %s", v.Records, v.Files,
		v.First, v.Last, v.LastHash)
	if v.Unchained > 0 {
		fmt.Fprintf(out, "; %d lines before the chain, unchecked", v.Unchained)
	}
	if v.Restarts > 0 {
		fmt.Fprintf(out, "; the chain starts again %d times, at the first line of a file", v.Restarts)
	}
	fmt.Fprintln(out)
	return nil
}

// listening reports each listener once it is bound: the serve test's hook.
type listening func(network string, ln net.Listener)

// serve runs the gateway, the proxy, the admin socket and the session sockets on c's listeners until ctx ends or they
// have all stopped. A SIGHUP reopens the audit log and reloads c's file (reload).
func serve(ctx context.Context, c *config.Config, ready listening) error {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	al, err := audit.Open(c.AuditLog, c.AuditMaxBytes, c.AuditKeep)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	defer al.Close()
	for _, u := range c.Upstreams {
		al.Forbid(u.Key)
	}
	for _, s := range c.Sessions.All() {
		al.Forbid(s.Secrets()...)
	}
	d := &egress.Dialer{Fixed: c.TestHosts, NAT64: c.NAT64, Deny: c.Deny}
	var m *metrics.Set // nil: none, and each count is a no-op
	if len(c.MetricsListen) > 0 {
		m = metrics.New(c.Sessions, al)
	}
	gw := &gateway.Server{Policy: c.Policy, Sessions: c.Sessions, Upstreams: c.Upstreams, Transport: d.Transport(), Audit: al, Caps: c.Caps,
		Metrics: m}
	h := gw.Handler()
	var lns []net.Listener
	closeAll := func() {
		for _, ln := range lns {
			ln.Close()
		}
	}
	// every listener binds before any serves, so a serve that can't bind them all serves nothing
	for _, l := range slices.Concat(c.Listen, c.ProxyListen, c.MetricsListen) {
		ln, err := bind(l, c.SocketMode)
		if err != nil {
			closeAll()
			return err
		}
		lns = append(lns, ln)
		if ready != nil {
			ready(l.Network, ln)
		}
	}
	var adm *admin
	if c.AdminListen != "" { // after the others, so lns[len(c.Listen)+i] is still the proxy's
		// 0600 always, never socket_mode: a group that may use the gateway may not add sessions
		ln, err := bind(config.Listener{Network: "unix", Addr: c.AdminListen}, 0o600)
		if err != nil {
			closeAll()
			return err
		}
		lns = append(lns, ln)
		if ready != nil {
			ready("unix", ln)
		}
		adm = newAdmin(c, al)
	}
	var socks *sockets
	if c.SessionDir != "" { // the config has an admin socket then: only a session added there gets sockets
		if err := os.Mkdir(c.SessionDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			closeAll()
			return err
		}
		if err := checkDir(c.SessionDir); err != nil {
			closeAll()
			return err
		}
		// a proxy of their own, so one session's tunnels never take the shared proxy's max_conns slots
		sp := &egress.Proxy{Allow: c.ProxyAllow, Dialer: d, Sessions: c.Sessions, RequireSession: true, Audit: al,
			MaxConns: c.SocketsConns, Idle: c.ProxyIdle, Vendors: config.VendorHosts, Metrics: m}
		// no bind changes the umask while another does: every bind above ends before the admin socket serves, and each
		// later one runs under socks.mu
		socks = &sockets{dir: c.SessionDir, uids: c.RelayUIDs, n: c.MaxConns, all: make(chan struct{}, c.SocketsConns),
			peer: peer, gw: gw, proxy: sp, c: c, al: al, open: map[string]*sessionSockets{}}
		adm.socks = socks
		log.Printf("session sockets under %s, for peer uids %v", c.SessionDir, c.RelayUIDs)
	}
	errs := make(chan error, len(lns))
	var srvs []*http.Server
	for i, l := range c.Listen {
		ln := lns[i]
		srv := httpServer(h, c)
		srvs = append(srvs, srv)
		go func() { errs <- srv.Serve(limit(ln, c.MaxConns)) }()
		log.Printf("gateway on %s:%s", l.Network, ln.Addr())
	}
	var p *egress.Proxy // the shared listeners' proxy, if any
	var proxies []*egress.Proxy
	if socks != nil {
		proxies = append(proxies, socks.proxy)
	}
	if len(c.ProxyListen) > 0 {
		p = &egress.Proxy{Allow: c.ProxyAllow, Dialer: d, Sessions: c.Sessions, RequireSession: c.RequireSession, Audit: al,
			MaxConns: c.MaxConns, Idle: c.ProxyIdle, Vendors: config.VendorHosts, Metrics: m}
		proxies = append(proxies, p)
		for i, l := range c.ProxyListen {
			ln := lns[len(c.Listen)+i]
			go func() { errs <- p.Serve(ln) }()
			log.Printf("proxy on %s:%s, %d entries", l.Network, ln.Addr(), len(c.ProxyAllow))
		}
	}
	for i, l := range c.MetricsListen { // capped as the model API's are: a local process holds at most max_conns fds through it
		ln := lns[len(c.Listen)+len(c.ProxyListen)+i]
		srv := httpServer(m, c)
		srvs = append(srvs, srv)
		go func() { errs <- srv.Serve(limit(ln, c.MaxConns)) }()
		log.Printf("metrics on %s:%s", l.Network, ln.Addr())
	}
	if adm != nil {
		ln := lns[len(lns)-1]
		go func() { errs <- adm.serve(ln) }()
		log.Printf("admin on unix:%s", c.AdminListen)
	}
	tctx, stopSweeps := context.WithCancel(ctx)
	defer stopSweeps()
	go func() { // the added sessions past their TTL, and the tombs past theirs, a reload's too
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-tctx.Done():
				return
			case <-t.C:
				if adm != nil {
					adm.sweep()
				} else {
					_, dropped := c.Sessions.Sweep()
					al.Unforbid(dropped...)
				}
			}
		}
	}()
	al.Write(map[string]any{"type": "start", "version": version, "listeners": len(c.Listen), "proxy_listeners": len(c.ProxyListen),
		"admin": adm != nil})
	// A listener that stops on its own takes no other with it. serve goes on until ctx ends or the last one stops, and
	// then returns the error, so the process does not exit 0. An accept error such as EMFILE stops none: it is retried.
	var failed error
	cur := c // the config in force: c, or the last one a reload applied
wait:
	for left := cap(errs); left > 0; {
		select {
		case <-ctx.Done():
			break wait
		case <-hup:
			// the audit log first, which an outside rotator may have moved (#19), so the reload's record is in the new file
			if err := al.Reopen(); err != nil {
				log.Printf("audit: reopen %s: %v; every record fails until it opens", c.AuditLog, err)
			}
			cur = reload(cur, al, gw, proxies)
		case err := <-errs:
			left--
			err = fmt.Errorf("listener stopped: %w", err)
			log.Print(err)
			failed = errors.Join(failed, err)
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// every listener, the proxy's too, stops taking connections before any server drains, and the servers drain at
	// once, so none keeps serving while another waits on a request in flight. A session's gw.sock is closed by its
	// server's Shutdown, at the start of that drain.
	// shortcut: a proxy connection accepted before this can still send its CONNECT during the drain; the exit cuts its
	// tunnel. Closing the proxy's open connections would need it to track them. The admin socket's connections are not
	// tracked either: they take no call after stop, and end with the process.
	closeAll()
	if socks != nil {
		srvs = append(srvs, socks.stop()...)
	}
	var wg sync.WaitGroup
	for _, s := range srvs {
		wg.Go(func() { s.Shutdown(sctx) })
	}
	wg.Wait()
	if adm != nil {
		adm.stop() // no admin record after the stop record
	}
	if socks != nil {
		socks.flush() // the session sockets' counts of suppressed records, as gw.Flush does for the shared listeners
	}
	gw.Flush() // the last second's count of suppressed refusals, before the stop record
	if p != nil {
		p.Flush() // and the proxy's
	}
	al.Write(map[string]any{"type": "stop"})
	return failed
}

// reload reads cur's file again, on SIGHUP (#17), and applies its sessions, their caps, its proxy allowlist and its
// other caps to the requests, tunnels and sessions that start after it, while those in flight keep their own, and its
// default policy, and the one each session names (#16), to every request whose body is in after it. The sessions the
// admin socket added stay, with the policy each was added with. A file that fails a check, or that changes anything
// else, which only a restart applies, policies too, is refused whole, and cur stays. It returns the config in force,
// whose Sessions is still the store that serves.
func reload(cur *config.Config, al *audit.Log, gw *gateway.Server, proxies []*egress.Proxy) *config.Config {
	n, err := config.Load(cur.Path, os.Getenv)
	if err == nil {
		err = cur.Reloadable(n)
	}
	if err == nil {
		var vals []string
		for _, s := range n.Sessions.All() {
			vals = append(vals, s.Secrets()...)
		}
		al.Forbid(vals...) // before the store can find them, as for an add; the counts keep the values held already
		var held []string
		if held, err = cur.Sessions.Reload(n.Sessions); err != nil {
			al.Unforbid(vals...)
		} else {
			al.Unforbid(held...)
		}
	}
	if err != nil {
		log.Printf("reload refused, and the config before it stays: %v", err)
		if err := al.Write(map[string]any{"type": "reload", "outcome": "refused"}); err != nil {
			log.Printf("reload: audit: %v", err)
		}
		return cur
	}
	gw.Reload(n.Policy, n.Caps)
	for _, p := range proxies {
		p.Reload(n.ProxyAllow, n.ProxyIdle)
	}
	sessions := len(n.Sessions.All())
	n.Sessions = cur.Sessions
	log.Printf("reloaded %s: %d sessions in the file, %d proxy entries", n.Path, sessions, len(n.ProxyAllow))
	if err := al.Write(map[string]any{"type": "reload", "outcome": "applied", "sessions": sessions,
		"proxy_entries": len(n.ProxyAllow)}); err != nil {
		log.Printf("reload: audit: %v", err)
	}
	return n
}

// httpServer serves h on one listener. ReadTimeout bounds a body no handler reads; readBody sets its own deadline and
// lifts it for the reply. No WriteTimeout: it would cut a long stream, and a refusal is a few hundred bytes the kernel
// buffers.
func httpServer(h http.Handler, c *config.Config) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second, ReadTimeout: c.Caps.BodyTimeout,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: log.New(os.Stderr, "http: ", log.LstdFlags|log.LUTC)}
}

// bind listens on l. A file already at a Unix socket's path is removed only if it is a stale socket: one that refuses a
// dial, so no process serves it. A live socket, or one whose dial fails otherwise, is left alone. The new one gets mode.
func bind(l config.Listener, mode os.FileMode) (net.Listener, error) {
	if l.Network == "tcp" {
		return listenLoopback(l.Addr)
	}
	if st, err := os.Lstat(l.Addr); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", l.Addr)
		}
		// shortcut: two serves started at once can both find the socket stale and race to replace it, and macOS refuses a
		// dial to a live socket whose backlog is full; a lock file next to the socket would settle both.
		c, err := net.DialTimeout("unix", l.Addr, time.Second)
		if err == nil {
			c.Close()
			return nil, fmt.Errorf("%s is in use: another listener serves it", l.Addr)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ENOENT) {
			return nil, fmt.Errorf("%s exists, and whether another listener serves it is unknown: %w", l.Addr, err)
		}
		os.Remove(l.Addr)
	}
	old := syscall.Umask(0o177) // the socket is never open to others, even before the chmod
	ln, err := net.Listen("unix", l.Addr)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(l.Addr, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// listenLoopback listens on a loopback address:port only.
func listenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("%s: only a loopback address:port", addr)
	}
	return net.Listen("tcp", addr)
}

// limit caps the connections ln serves at once: past n, Accept waits for one to close, or for Close.
func limit(ln net.Listener, n int) net.Listener {
	return &limited{Listener: ln, sem: make(chan struct{}, n), done: make(chan struct{})}
}

type limited struct {
	net.Listener
	sem  chan struct{}
	done chan struct{} // closed by Close, so http.Server.Shutdown never waits on a full cap for Serve to return
	once sync.Once
}

func (l *limited) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limited) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// forward relays each connection on ln to the Unix socket at path, as bytes.
func forward(ln net.Listener, path string) error {
	for {
		c, err := egress.Accept(ln)
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			up, err := net.Dial("unix", path)
			if err != nil {
				log.Printf("forward: %v", err)
				return
			}
			defer up.Close()
			done := make(chan struct{})
			go func() {
				io.Copy(up, c)
				if cw, ok := up.(interface{ CloseWrite() error }); ok {
					cw.CloseWrite()
				}
				close(done)
			}()
			io.Copy(c, up)
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
			<-done
		}()
	}
}
