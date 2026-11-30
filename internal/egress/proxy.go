package egress

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/session"
)

// Proxy is the CONNECT proxy for package registries. It holds no secrets: a CONNECT to an allowlisted host:port is
// resolved and checked in-process, dialed only at the checked answers, and audited before any byte flows. The tunnel's
// first record must be a TLS ClientHello whose SNI is that host, so a CDN that routes by SNI serves that host only;
// then it is relayed as bytes (no TLS interception). Anything else gets a refusal with an Agent-Gateway-Denial header.
type Proxy struct {
	Allow    []Entry
	Dialer   *Dialer
	Sessions *session.Store
	// RequireSession refuses a CONNECT with no session key in Proxy-Authorization (407).
	RequireSession bool
	Audit          *audit.Log
	// MaxConns caps the connections served at once, box-wide; a session's own cap is its TryConn.
	MaxConns int
	// Idle closes a tunnel that moved no byte either way for this long.
	Idle time.Duration
	// Vendors are the LLM API hosts, refused here: their traffic goes through the gateway, which injects the key.
	Vendors []string

	once  sync.Once
	slots chan struct{}
}

const (
	maxHead        = 16 << 10
	headTimeout    = 30 * time.Second
	connectTimeout = 30 * time.Second
	helloTimeout   = 10 * time.Second // for a tunnel's first record, or Idle if that is shorter
)

// Serve accepts on ln until it is closed.
func (p *Proxy) Serve(ln net.Listener) error {
	p.once.Do(func() { p.slots = make(chan struct{}, max(p.MaxConns, 1)) })
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		select {
		case p.slots <- struct{}{}:
			go func() {
				defer func() { <-p.slots }()
				p.ServeConn(c)
			}()
		default:
			go func() {
				p.refuse(c, nil, "", 503, "too_many_conns", "")
				c.Close()
			}()
		}
	}
}

// ServeConn answers one connection: one request, then a tunnel or a refusal.
func (p *Proxy) ServeConn(c net.Conn) {
	defer c.Close()
	lr := &io.LimitedReader{R: c, N: maxHead}
	br := bufio.NewReaderSize(lr, maxRecord) // room to peek a tunnel's first record
	c.SetReadDeadline(time.Now().Add(headTimeout))
	req, err := http.ReadRequest(br)
	if err != nil {
		return // no request: nothing to answer
	}
	c.SetReadDeadline(time.Time{})
	s := p.Sessions.Find(proxyKey(req.Header.Get("Proxy-Authorization")))
	if s == nil && p.RequireSession {
		p.refuse(c, nil, "", 407, "proxy_auth", "")
		return
	}
	if req.Method != http.MethodConnect {
		p.refuse(c, s, "", 405, "plain_http", "")
		return
	}
	e, err := ParseEntry(req.RequestURI)
	if err != nil {
		p.refuse(c, s, "", 403, "not_allowlisted", "")
		return
	}
	if slices.Contains(p.Vendors, e.Host) {
		p.refuse(c, s, e.String(), 403, "llm_vendor", "")
		return
	}
	if !slices.Contains(p.Allow, e) {
		p.refuse(c, s, e.String(), 403, "not_allowlisted", "")
		return
	}
	if s != nil {
		release, ok := s.TryConn()
		if !ok {
			p.refuse(c, s, e.String(), 429, "session_conns", "")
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
		switch {
		case errors.As(err, &rf) && rf.Reason == NonPublic:
			p.refuse(c, s, e.String(), 403, "non_public", "")
		case errors.As(err, &rf):
			p.refuse(c, s, e.String(), 502, "resolve_failed", rf.Reason)
		case errors.As(err, &de):
			p.refuse(c, s, e.String(), 502, "dial_failed", de.What)
		default:
			p.refuse(c, s, e.String(), 502, "dial_failed", Blocked)
		}
		log.Printf("proxy: CONNECT %s: %v", e, err)
		return
	}
	defer up.Close()
	start := time.Now()
	if err := p.Audit.Write(map[string]any{"type": "connect", "decision": "allow", "session": name(s), "entry": e.String(),
		"addr": up.RemoteAddr().String()}); err != nil {
		log.Printf("proxy: CONNECT %s: audit: %v", e, err)
		p.refuse(c, s, e.String(), 503, "audit_unavailable", "")
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	lr.N = 1<<63 - 1 // the head limit is lifted: from here on these are tunnel bytes
	wait := helloTimeout
	if p.Idle > 0 {
		wait = min(wait, p.Idle) // no byte has moved yet: the tunnel is idle
	}
	c.SetReadDeadline(time.Now().Add(wait))
	sni, what := helloSNI(peekRecord(br)) // peeked, not read: the tunnel forwards the record as it came
	c.SetReadDeadline(time.Time{})
	// ASCII case folding only: at equal lengths, no Unicode fold (K, ſ) can match the ASCII host
	if what != "" || len(sni) != len(e.Host) || !strings.EqualFold(sni, e.Host) {
		p.refuse(c, s, e.String(), 403, "sni_mismatch", what) // in the tunnel: an HTTP client can read it, TLS fails
		return
	}
	sent, got := tunnel(c, br, up, p.Idle)
	p.Audit.Write(map[string]any{"type": "connect_end", "session": name(s), "entry": e.String(), "up": sent, "down": got,
		"ms": time.Since(start).Milliseconds()})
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

// refuse writes the refusal and audits it. entry is the canonical host:port, or "" when the target did not parse:
// a refusal never echoes text the grammar did not check.
func (p *Proxy) refuse(c net.Conn, s *session.Session, entry string, status int, code, what string) {
	rec := map[string]any{"type": "connect", "decision": "deny", "session": name(s), "code": code}
	if entry != "" {
		rec["entry"] = entry
	}
	if what != "" {
		rec["what"] = what
	}
	p.Audit.Write(rec)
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

// tunnel relays both ways until both are done, and returns the bytes sent up and down. An EOF half-closes the other
// side, so a client that finished sending still gets its answer; an error or idle on either side closes both.
func tunnel(c net.Conn, br io.Reader, up net.Conn, idle time.Duration) (sent, got int64) {
	var wg sync.WaitGroup
	pipe := func(dst net.Conn, src io.Reader, srcConn net.Conn, n *int64) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			if idle > 0 {
				srcConn.SetReadDeadline(time.Now().Add(idle))
			}
			k, err := src.Read(buf)
			if k > 0 {
				if idle > 0 {
					dst.SetWriteDeadline(time.Now().Add(idle))
				}
				w, werr := dst.Write(buf[:k])
				*n += int64(w)
				if werr != nil {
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
			if err != nil {
				c.Close()
				up.Close()
				return
			}
		}
	}
	wg.Add(2)
	go pipe(up, br, c, &sent)
	pipe(c, up, up, &got)
	wg.Wait()
	return sent, got
}
