package egress

import (
	"bufio"
	"container/list"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/metrics"
	"github.com/dbabi/agent-gateway/internal/session"
)

// Proxy is the CONNECT proxy for package registries. It holds no secrets: a CONNECT to an allowlisted host:port is
// resolved and checked in-process, dialed only at the checked answers, and audited before any byte flows. The tunnel's
// first record must be a TLS ClientHello whose SNI is that host, and so must the second one that a HelloRetryRequest
// asks for, so a CDN that routes by SNI serves that host only; then it is relayed as bytes (no TLS interception).
// Anything else gets a refusal with an Agent-Gateway-Denial header.
type Proxy struct {
	Allow    []Entry // Reload changes it, and Idle, while the Proxy serves
	Dialer   *Dialer
	Sessions *session.Store
	// RequireSession refuses a CONNECT with no session key in Proxy-Authorization (407).
	RequireSession bool
	Audit          *audit.Log
	// MaxConns caps, box-wide, the connections whose session key checked out (a session's own cap is its TryConn),
	// and apart from them the ones with no key, which only RequireSession false lets through. Apart from both, it caps
	// the connections whose head has not come yet: past that, a new one closes the oldest.
	MaxConns int
	// Idle closes a tunnel that moved no byte either way for this long.
	Idle time.Duration
	// Vendors are the LLM API hosts, refused here: their traffic goes through the gateway, which injects the key.
	Vendors []string
	Metrics *metrics.Set // nil: none

	once    sync.Once
	slots   chan struct{} // for the connections whose session key checked out
	keyless chan struct{} // for the ones with no key
	pre     *audit.Quota  // on the records of refusals with no session, on a shared listener (#98)
	mu      sync.Mutex    // heads, and Allow and Idle
	heads   list.List     // the connections whose head has not come yet, oldest first
}

// Reload makes allow the allowlist, and idle the idle timeout, of each CONNECT that comes after it (#17). A tunnel
// open already keeps the timeout it opened with, and stays open though its entry is gone.
func (p *Proxy) Reload(allow []Entry, idle time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Allow, p.Idle = allow, idle
}

const (
	maxHead        = 16 << 10
	headTimeout    = 5 * time.Second // a client sends its CONNECT at once
	connectTimeout = 30 * time.Second
	helloTimeout   = 10 * time.Second // for a tunnel's first record, or Idle if that is shorter
)

// Accept is ln.Accept, but any error other than a closed listener, such as EMFILE when the process is out of file
// descriptors, is logged and tried again after a pause that doubles from 5 ms to 1 s, as net/http's Serve does for
// the errors it calls temporary: it delays a connection, and never ends an accept loop.
func Accept(ln net.Listener) (net.Conn, error) {
	var pause time.Duration
	for {
		c, err := ln.Accept()
		if err == nil || errors.Is(err, net.ErrClosed) {
			return c, err
		}
		pause = min(max(2*pause, 5*time.Millisecond), time.Second)
		log.Printf("%v; retrying in %v", err, pause)
		time.Sleep(pause)
	}
}

// Serve accepts on ln, a shared listener, until it is closed: the key of any live session is taken.
func (p *Proxy) Serve(ln net.Listener) error { return p.serve(ln, nil) }

// ServeSession accepts on ln, ss's own socket (#82), until it is closed: only ss's key is taken, and only while ss is
// live. Another session's key or canary, live or in its tomb, gets 403 wrong_session and an alert record. Any other
// key, or none, gets 407 proxy_auth, whatever RequireSession says. deny bounds the records of every refusal there, and
// alerts the wrong_session alerts and their ALERT lines, apart, so the refusals can't use up a key replay's (#97). The
// proxy scans no tunnel for canaries, so it has no canary refusal for alerts. A nil quota bounds nothing.
func (p *Proxy) ServeSession(ln net.Listener, ss *session.Session, deny, alerts *audit.Quota) error {
	return p.serve(ln, &own{ss, deny, alerts})
}

// own is a session's own socket: the session, and the quotas on the records made there.
type own struct {
	ss           *session.Session
	deny, alerts *audit.Quota
}

func (p *Proxy) serve(ln net.Listener, o *own) error {
	for {
		c, err := Accept(ln)
		if err != nil {
			return err
		}
		go p.serveConn(c, o)
	}
}

// serveConn answers one connection: one request, then a tunnel or a refusal. o is the session's own socket c came on,
// or nil.
func (p *Proxy) serveConn(c net.Conn, o *own) {
	defer c.Close()
	p.setup()
	w := p.awaitHead(c)
	lr := &io.LimitedReader{R: c, N: maxHead}
	br := bufio.NewReaderSize(lr, maxRecord) // room to peek a tunnel's first record
	c.SetReadDeadline(time.Now().Add(headTimeout))
	req, err := http.ReadRequest(br)
	if !p.headCame(w) || err != nil {
		return // no request, or a newer connection closed this one: nothing to answer
	}
	c.SetReadDeadline(time.Time{})
	k := proxyKey(req.Header.Get("Proxy-Authorization"))
	s := p.Sessions.Find(k)
	if o != nil && s != o.ss {
		if owner, live, ok := p.Sessions.Owner(k); ok && owner != o.ss.Name {
			// as from a template saved with another session's key; the 403 never names that session
			if o.alerts.Allow() {
				log.Printf("ALERT proxy: wrong_session: a key or canary of session %s (live %v) on session %s's proxy.sock", owner, live, o.ss.Name)
				p.Audit.Write(map[string]any{"type": "alert", "reason": "wrong_session", "where": "proxy.sock", "socket": o.ss.Name,
					"owner": owner, "live": live})
			}
			p.refuse(c, nil, o, "", 403, "wrong_session", "")
			return
		}
		p.refuse(c, nil, o, "", 407, "proxy_auth", "")
		return
	}
	if s == nil && p.RequireSession {
		p.refuse(c, nil, o, "", 407, "proxy_auth", "")
		return
	}
	slots := p.slots // a slot only now: a connection that sent no head never holds one
	if s == nil {
		slots = p.keyless // RequireSession is false: one with no key, or a wrong one, never takes a session's
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		p.refuse(c, s, o, "", 503, "too_many_conns", "")
		return
	}
	if req.Method != http.MethodConnect {
		p.refuse(c, s, o, "", 405, "plain_http", "")
		return
	}
	e, err := ParseEntry(req.RequestURI)
	if err != nil {
		p.refuse(c, s, o, "", 403, "not_allowlisted", "")
		return
	}
	if slices.Contains(p.Vendors, e.Host) {
		p.refuse(c, s, o, e.String(), 403, "llm_vendor", "")
		return
	}
	p.mu.Lock()
	allow, idle := p.Allow, p.Idle
	p.mu.Unlock()
	if !slices.Contains(allow, e) {
		p.refuse(c, s, o, e.String(), 403, "not_allowlisted", "")
		return
	}
	if s != nil {
		release, ok := s.TryConn()
		if !ok {
			p.refuse(c, s, o, e.String(), 429, "session_conns", "")
			return
		}
		defer release()
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	up, err := p.Dialer.Dial(ctx, e.Host, e.Port)
	cancel()
	if err != nil {
		var rf *Refused
		var de *DialError
		var logged bool // the log line takes its record's bound
		switch {
		case errors.As(err, &rf) && rf.Reason == NonPublic:
			logged = p.refuse(c, s, o, e.String(), 403, "non_public", "")
		case errors.As(err, &rf):
			logged = p.refuse(c, s, o, e.String(), 502, "resolve_failed", rf.Reason)
		case errors.As(err, &de):
			logged = p.refuse(c, s, o, e.String(), 502, "dial_failed", de.What)
		default:
			logged = p.refuse(c, s, o, e.String(), 502, "dial_failed", Blocked)
		}
		if logged {
			log.Printf("proxy: CONNECT %s: %v", e, err)
		}
		return
	}
	defer up.Close()
	start := time.Now()
	if err := p.Audit.Write(map[string]any{"type": "connect", "decision": "allow", "session": name(s), "entry": e.String(),
		"addr": up.RemoteAddr().String()}); err != nil {
		log.Printf("proxy: CONNECT %s: audit: %v", e, err)
		p.refuse(c, s, o, e.String(), 503, "audit_unavailable", "")
		return
	}
	p.Metrics.Tunnel(1) // before the 200, so a client that has it finds its tunnel counted
	defer p.Metrics.Tunnel(-1)
	if s != nil {
		s.Counts().Tunnels.Add(1)
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	lr.N = 1<<63 - 1 // the head limit is lifted: from here on these are tunnel bytes
	wait := helloTimeout
	if idle > 0 {
		wait = min(wait, idle) // no byte has moved yet: the tunnel is idle
	}
	// Each ClientHello is checked before it goes up, then the server's first record is peeked before it goes down: a
	// HelloRetryRequest asks for a second ClientHello (RFC 8446 4.1.4), and OpenSSL's server picks its site again by
	// that one's name.
	ub := bufio.NewReaderSize(up, maxRecord)
	var sent, got int64
	for retry := false; ; retry = true {
		c.SetReadDeadline(time.Now().Add(wait))
		if retry { // a ChangeCipherSpec may come before the second ClientHello (RFC 8446 D.4)
			if b, _ := br.Peek(len(changeCipherSpec)); string(b) == changeCipherSpec {
				k, err := io.CopyN(up, br, int64(len(b)))
				if sent += k; err != nil {
					return
				}
			}
		}
		rec := peekRecord(br) // peeked, not read: the record goes up as it came
		c.SetReadDeadline(time.Time{})
		sni, what := helloSNI(rec)
		// ASCII case folding only: at equal lengths, no Unicode fold (K, ſ) can match the ASCII host
		if what != "" || len(sni) != len(e.Host) || !strings.EqualFold(sni, e.Host) {
			p.refuse(c, s, o, e.String(), 403, "sni_mismatch", what) // in the tunnel: an HTTP client can read it, TLS fails
			return
		}
		k, err := io.CopyN(up, br, int64(len(rec)))
		if sent += k; err != nil {
			return
		}
		up.SetReadDeadline(time.Now().Add(wait))
		answer := peekRecord(ub)
		up.SetReadDeadline(time.Time{})
		hrr, ok := helloRetry(answer)
		if !ok { // the answer did not come in time, or is cut short: whether it asks for a retry is unknown
			p.refuse(c, s, o, e.String(), 403, "sni_mismatch", "not_tls")
			return
		}
		if !hrr {
			break
		}
		k, err = io.CopyN(c, ub, int64(len(answer)))
		if got += k; err != nil {
			return
		}
	}
	tsent, tgot := tunnel(c, br, up, ub, idle)
	p.Audit.Write(map[string]any{"type": "connect_end", "session": name(s), "entry": e.String(), "up": sent + tsent,
		"down": got + tgot, "ms": time.Since(start).Milliseconds()})
}

// setup makes the slots and the quota, once.
func (p *Proxy) setup() {
	p.once.Do(func() {
		n := max(p.MaxConns, 1)
		p.slots, p.keyless = make(chan struct{}, n), make(chan struct{}, n)
		// the model API's quota on refusals before a session is known (#28): any local process can make a 407 as fast as
		// it can connect, and each wrote a record
		p.pre = audit.NewQuota(audit.PreSessionPerSec, audit.PreSessionPerSec, func(n int) {
			p.Audit.Write(map[string]any{"type": "connect", "decision": "deny", "suppressed": n})
			log.Printf("proxy: DENY suppressed=%d refusals with no session, past %d a second", n, audit.PreSessionPerSec)
		})
	})
}

// Flush writes the count of refusals with no session that had no record of their own, now, not when its second is up.
// Call it once no connection is left and before the audit log closes: the process may exit before the timer fires.
func (p *Proxy) Flush() {
	p.setup()
	p.pre.Flush()
}

// awaitHead adds c to the connections whose head has not come yet. If MaxConns of them wait already, the one that has
// waited longest is closed: a client sends its head at once, so that one is likely to send none.
func (p *Proxy) awaitHead(c net.Conn) *list.Element {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.heads.Len() >= max(p.MaxConns, 1) {
		old := p.heads.Front()
		p.heads.Remove(old)
		old.Value.(net.Conn).Close()
		old.Value = nil // its headCame is false
	}
	return p.heads.PushBack(c)
}

// headCame takes w out of the connections whose head has not come yet. It is false if a newer one closed w's to make
// room.
func (p *Proxy) headCame(w *list.Element) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if w.Value == nil {
		return false
	}
	p.heads.Remove(w)
	return true
}

func name(s *session.Session) string {
	if s == nil {
		return ""
	}
	return s.Name
}

// proxyKey is the session key in a Proxy-Authorization header: Basic's password (or its user name when the password
// is empty, as some clients send a token), or a Bearer token.
func proxyKey(h string) string {
	scheme, v, _ := strings.Cut(h, " ")
	switch strings.ToLower(scheme) {
	case "bearer":
		return strings.TrimSpace(v)
	case "basic":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		if err != nil {
			return ""
		}
		u, pw, _ := strings.Cut(string(b), ":")
		if pw == "" {
			return u
		}
		return pw
	}
	return ""
}

// refuse writes the refusal and audits it. entry is the canonical host:port, or "" when the target did not parse: a
// refusal never echoes text the grammar did not check. Nor does its record hold an entry that holds a key or a canary
// (audit.Log.Holds), such as a key's hex in a host's labels: the record is written whole without it, as the model
// API's deny leaves out such request bytes. On a session's own socket (o), the record names the socket and is under its
// quota; on a shared listener, a refusal with no session is under p.pre, and one of a session is always written.
// refuse reports whether the record was written.
func (p *Proxy) refuse(c net.Conn, s *session.Session, o *own, entry string, status int, code, what string) bool {
	p.Metrics.ProxyDenial(code) // every one, under a quota or not
	rec := map[string]any{"type": "connect", "decision": "deny", "session": name(s), "code": code}
	if entry != "" && !p.Audit.Holds(entry) {
		rec["entry"] = entry
	}
	if what != "" {
		rec["what"] = what
	}
	var quota *audit.Quota // nil: none
	switch {
	case o != nil:
		rec["socket"], quota = o.ss.Name, o.deny
	case s == nil:
		quota = p.pre
	}
	ok := quota.Allow()
	if ok {
		p.Audit.Write(rec)
	}
	answer(c, status, code, what)
	return ok
}

// answer writes a refusal: an Agent-Gateway-Denial header, Proxy-Authenticate on a 407, and a JSON body.
func answer(c net.Conn, status int, code, what string) {
	body, _ := json.Marshal(map[string]any{"error": map[string]any{"type": "agent_gateway_denial", "code": code, "what": what,
		"message": "agent-gateway proxy: " + strings.TrimSuffix(code+" "+what, " ")}})
	h := "HTTP/1.1 " + strconv.Itoa(status) + " " + http.StatusText(status) + "\r\nAgent-Gateway-Denial: code=" + code
	if what != "" {
		h += " what=" + what
	}
	h += "\r\n"
	if status == 407 {
		h += "Proxy-Authenticate: Basic realm=\"agent-gateway\"\r\n"
	}
	h += "Content-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\nConnection: close\r\n\r\n"
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	c.Write(append([]byte(h), body...))
}

// tunnel relays both ways until both are done, reading c through cr and up through ur (which may hold peeked bytes),
// and returns the bytes sent up and down. An EOF half-closes the other side, so a client that finished sending still
// gets its answer; an error on either side closes both, and so does idle: no byte moved either way for that long. A
// deadline that runs out while bytes still move the other way is set again, so a long one-way download or upload is
// not cut.
func tunnel(c net.Conn, cr io.Reader, up net.Conn, ur io.Reader, idle time.Duration) (sent, got int64) {
	start := time.Now()
	var last atomic.Int64 // when a byte last moved, either way: ns after start, on the monotonic clock
	moved := func() { last.Store(int64(time.Since(start))) }
	// busy tells whether err is a deadline that ran out before the tunnel went idle, and if so sets it again to idle
	// past the last byte moved
	busy := func(err error, set func(time.Time) error) bool {
		end := start.Add(time.Duration(last.Load()) + idle)
		if idle <= 0 || !errors.Is(err, os.ErrDeadlineExceeded) || !time.Now().Before(end) {
			return false
		}
		set(end)
		return true
	}
	if idle > 0 {
		c.SetDeadline(start.Add(idle))
		up.SetDeadline(start.Add(idle))
	}
	var wg sync.WaitGroup
	pipe := func(dst net.Conn, src io.Reader, srcConn net.Conn, n *int64) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			k, err := src.Read(buf)
			if k > 0 {
				moved()
			}
			for w := 0; w < k; {
				m, werr := dst.Write(buf[w:k])
				w += m
				*n += int64(m)
				if m > 0 {
					moved()
				}
				if werr != nil && !busy(werr, dst.SetWriteDeadline) {
					c.Close()
					up.Close()
					return
				}
			}
			if errors.Is(err, io.EOF) {
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					cw.CloseWrite()
				}
				return
			}
			if err != nil && !busy(err, srcConn.SetReadDeadline) {
				c.Close()
				up.Close()
				return
			}
		}
	}
	wg.Add(2)
	go pipe(up, cr, c, &sent)
	pipe(c, ur, up, &got)
	wg.Wait()
	return sent, got
}
