// Session sockets (#82). Adapted from agentbox internal/broker/broker.go (register, revoke and httpServer) and
// internal/broker/conn.go (listener and closeAll) (github.com/dbabi/agentbox, Apache-2.0, same owner): each session the
// admin socket adds gets <session_dir>/<name>/gw.sock and proxy.sock, which take only that session's key, only from a
// peer whose SO_PEERCRED uid is in relay_uids, and one request per connection.

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/config"
	"github.com/dbabi/agent-gateway/internal/egress"
	"github.com/dbabi/agent-gateway/internal/gateway"
	"github.com/dbabi/agent-gateway/internal/session"
)

// denyBurst bounds the deny records of one session's two sockets: that many at once, then one a second. Their alerts,
// the wrong_session alerts and the records of canary refusals, get a bucket of the same size, apart, so the other
// refusals can't use up a key replay's or an exfiltration attempt's (#97).
const denyBurst = 10

// sockets are the session sockets: two for each live session the admin socket added.
type sockets struct {
	dir   string        // session_dir
	uids  []uint32      // relay_uids
	n     int           // max_conns: each socket's own cap
	all   chan struct{} // session_sockets_conns: the cap across every session socket
	peer  func(net.Conn) (uint32, error)
	gw    *gateway.Server
	proxy *egress.Proxy
	c     *config.Config
	al    *audit.Log // for the suppressed records

	mu   sync.Mutex // every bind after start runs under it, so no two change the umask at once
	open map[string]*sessionSockets
	done bool // serve is stopping: no more sockets
}

// sessionSockets are one session's two sockets, and the quotas both share on their records.
type sessionSockets struct {
	ss           *session.Session
	dir          string
	srv          *http.Server // gw's
	gw, prox     *peered
	deny, alerts *audit.Quota
}

// close unlinks both sockets, closes every connection they took, then removes the dir and writes the counts the
// quotas still hold.
func (o *sessionSockets) close() {
	o.srv.Close() // the gateway's listener, and every connection its server holds
	o.gw.closeAll()
	o.prox.closeAll()
	if err := os.Remove(o.dir); err != nil {
		log.Printf("session sockets: %v", err)
	}
	o.deny.Flush()
	o.alerts.Flush()
}

// ensure makes ss's two sockets and serves them, unless they are open already, as for a repeated add. It returns once
// both listen, so a dial after the admin socket's ack is taken.
func (s *sockets) ensure(ss *session.Session) error {
	if ss == nil {
		return errors.New("the session ended before they were made") // a TTL that ran out at once
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return errors.New("the gateway is stopping")
	}
	if o := s.open[ss.Name]; o != nil {
		if o.ss == ss {
			return nil
		}
		// an ended session of the same name: closed before the binds, so its listeners' unlink on close can't remove
		// the new sockets
		o.close()
		delete(s.open, ss.Name)
	}
	// the name is ^[a-z0-9-]{1,48}$ (session.Store.Add), and a dir left by a crash is used again
	dir := filepath.Join(s.dir, ss.Name)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := checkDir(dir); err != nil {
		return err
	}
	gl, err := s.listen(filepath.Join(dir, "gw.sock"))
	if err != nil {
		os.Remove(dir)
		return err
	}
	pl, err := s.listen(filepath.Join(dir, "proxy.sock"))
	if err != nil {
		gl.Close()
		os.Remove(dir)
		return err
	}
	deny := audit.NewQuota(denyBurst, 1, func(n int) { s.suppressed(ss.Name, "", n) })
	alerts := audit.NewQuota(denyBurst, 1, func(n int) { s.suppressed(ss.Name, "alerts", n) })
	srv := httpServer(s.gw.SessionHandler(ss, deny, alerts), s.c)
	// one request per connection, as agentbox's brokers serve: each request costs the relay a new connection, so its
	// rate of them bounds the gateway's requests and refusals too
	srv.SetKeepAlivesEnabled(false)
	s.open[ss.Name] = &sessionSockets{ss: ss, dir: dir, srv: srv, gw: gl, prox: pl, deny: deny, alerts: alerts}
	go func() {
		if err := srv.Serve(gl); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("session %s: gw.sock stopped: %v", ss.Name, err)
		}
	}()
	go func() {
		if err := s.proxy.ServeSession(pl, ss, deny, alerts); !errors.Is(err, net.ErrClosed) {
			log.Printf("session %s: proxy.sock stopped: %v", ss.Name, err)
		}
	}()
	return nil
}

// listen binds path, mode 0600 under bind's umask 0177, behind the peer check and both caps.
func (s *sockets) listen(path string) (*peered, error) {
	ln, err := bind(config.Listener{Network: "unix", Addr: path}, 0o600)
	if err != nil {
		return nil, err
	}
	return &peered{UnixListener: ln.(*net.UnixListener), path: path, uids: s.uids, peer: s.peer, own: make(chan struct{}, s.n),
		all: s.all, done: make(chan struct{}), conns: map[*peeredConn]bool{}}, nil
}

// suppressed writes how many records of session name's sockets their quota kept out: refusals, or, of "alerts",
// wrong_session alerts and canary refusals; one record and one log line a second while it lasts.
func (s *sockets) suppressed(name, of string, n int) {
	rec := map[string]any{"type": "suppressed", "socket": name, "n": n}
	what := "DENY suppressed=%d refusals on session %s's sockets, past %d at once and then 1 a second"
	if of != "" {
		rec["of"] = of
		what = "ALERT suppressed=%d alerts on session %s's sockets, past %d at once and then 1 a second"
	}
	if err := s.al.Write(rec); err != nil {
		log.Printf("audit: %v", err)
	}
	log.Printf(what, n, name, denyBurst)
}

// prune closes the sockets of each session that is no longer live: revoked, or past its TTL. Once stop has run, the
// shutdown has them.
func (s *sockets) prune(st *session.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return
	}
	for name, o := range s.open {
		if st.Find(o.ss.Key) != o.ss {
			o.close()
			delete(s.open, name)
		}
	}
}

// stop makes no more sockets, closes each proxy socket, and returns each gateway socket's server, for serve's shutdown,
// which drains their requests in flight with the shared listeners'. Tunnels end at exit, as the shared proxy's do, and
// the empty dirs stay, for the next add of each name.
func (s *sockets) stop() []*http.Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done = true
	var srvs []*http.Server
	for _, o := range s.open {
		o.prox.Close()
		srvs = append(srvs, o.srv)
	}
	return srvs
}

// flush writes the counts every session's quotas still hold: serve calls it once the shutdown has drained, before the
// stop record, since the process may exit before their timers fire.
func (s *sockets) flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.open {
		o.deny.Flush()
		o.alerts.Flush()
	}
}

// checkDir refuses dir unless it is a dir, not a symlink, owned by this process's uid, with no bits for its group or
// others: only root and this uid can reach a socket in it.
func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || !fi.IsDir() || st.Uid != uint32(os.Geteuid()) || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: want a dir, not a symlink, owned by this uid, mode 0700", dir)
	}
	return nil
}

// peered is a session socket's listener. It hands on only a connection whose peer uid is in uids, and only while it has
// a slot of its own cap and one of all, the cap across every session socket. It tracks the connections it handed on,
// for closeAll. Each is a *net.UnixConn still, so the proxy's tunnel can pass an EOF on with CloseWrite.
type peered struct {
	*net.UnixListener
	path      string
	uids      []uint32
	peer      func(net.Conn) (uint32, error)
	own, all  chan struct{}
	done      chan struct{} // closed by Close, so an Accept that waits for a slot ends
	closeOnce sync.Once
	mu        sync.Mutex
	conns     map[*peeredConn]bool
}

func (l *peered) Accept() (net.Conn, error) {
	// its own slot first, as limit takes one: a socket at its cap waits with none of the shared slots
	select {
	case l.own <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			<-l.own
			return nil, err
		}
		// only root and this uid can reach the 0700 dir, so these lines are not for a guest to flood
		uid, err := l.peer(c)
		switch {
		case err != nil: // uid means nothing then: log the error alone
			log.Printf("%s: refused a peer: %v", l.path, err)
		case !slices.Contains(l.uids, uid):
			log.Printf("%s: refused peer uid %d (want one of %v)", l.path, uid, l.uids)
		default:
			// a slot of all only once a connection came: taken before the accept, each idle socket would hold one, and
			// enough idle sockets would starve the rest
			select {
			case l.all <- struct{}{}:
			case <-l.done:
				c.Close()
				<-l.own
				return nil, net.ErrClosed
			}
			pc := &peeredConn{UnixConn: c, l: l}
			l.mu.Lock()
			l.conns[pc] = true
			l.mu.Unlock()
			select {
			case <-l.done: // closed meanwhile: closeAll may have run, and missed pc
				pc.Close()
				return nil, net.ErrClosed
			default:
				return pc, nil
			}
		}
		c.Close()
	}
}

// Close stops the listener and wakes an Accept that waits for a slot. The connections it handed on stay open, so a
// shutdown drains them.
func (l *peered) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.UnixListener.Close()
}

// closeAll closes the listener and every connection it handed on.
func (l *peered) closeAll() {
	l.Close()
	l.mu.Lock()
	cs := make([]*peeredConn, 0, len(l.conns))
	for c := range l.conns {
		cs = append(cs, c)
	}
	l.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

// peeredConn gives back its two slots, and leaves its listener's set, at its first Close.
type peeredConn struct {
	*net.UnixConn
	l    *peered
	once sync.Once
}

func (c *peeredConn) Close() error {
	err := c.UnixConn.Close()
	c.once.Do(func() {
		c.l.mu.Lock()
		delete(c.l.conns, c)
		c.l.mu.Unlock()
		<-c.l.all
		<-c.l.own
	})
	return err
}
