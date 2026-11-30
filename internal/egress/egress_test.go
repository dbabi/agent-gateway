package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/session"
)

func TestCheckAddr(t *testing.T) {
	for a, want := range map[string]string{
		"93.184.216.34": "", "2606:2800:220:1::1": "", "1.1.1.1": "",
		"127.0.0.1": "private4", "10.1.2.3": "private4", "169.254.169.254": "private4", "100.64.0.1": "private4",
		"192.168.1.1": "private4", "0.0.0.0": "private4", "224.0.0.1": "private4", "255.255.255.255": "private4",
		"::1": "private6", "fe80::1": "private6", "fd00::1": "private6", "::ffff:127.0.0.1": "private6", "ff02::1": "private6",
		"64:ff9b::7f00:1": "nat64_private", "64:ff9b::5db8:d822": "", "2002:7f00:1::": "6to4_private", "2002:5db8:d822::": "",
	} {
		if got := CheckAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %q, want %q", a, got, want)
		}
	}
	if CheckAddr(netip.MustParseAddr("fe80::1%eth0")) != "zoned" {
		t.Error("a zoned address passed")
	}
}

func TestParseEntry(t *testing.T) {
	for in, want := range map[string]string{"registry.npmjs.org:443": "registry.npmjs.org:443", "PyPI.org:443": "pypi.org:443",
		"a-b.c.example:8443": "a-b.c.example:8443"} {
		e, err := ParseEntry(in)
		if err != nil || e.String() != want {
			t.Errorf("%s: %v %v", in, e, err)
		}
	}
	for _, bad := range []string{"", "pypi.org", "localhost:443", "1.2.3.4:443", "[::1]:443", "pypi.org:0", "pypi.org:065",
		"pypi.org:70000", "*.pypi.org:443", "pypi.org.:443", "py_pi.org:443", "-a.org:443", "xn--bcher-kva.example:443x", "bücher.example:443",
		"0x7f.1:443", strings.Repeat("a", 64) + ".org:443"} {
		if e, err := ParseEntry(bad); err == nil {
			t.Errorf("%q: accepted as %v", bad, e)
		}
	}
}

// resolver answers from a map; a missing name is NXDOMAIN, "fail." a resolver error.
type resolver map[string][]string

func (r resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "fail.example" {
		return nil, errors.New("server misbehaving")
	}
	as, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var out []netip.Addr
	for _, a := range as {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

var names = resolver{
	"pub.example":    {"93.184.216.34", "::ffff:93.184.216.35", "93.184.216.34"},
	"mixed.example":  {"93.184.216.34", "10.0.0.1"},
	"rebind.example": {"127.0.0.1"},
	"meta.example":   {"169.254.169.254"},
	"empty.example":  {},
	"two.example":    {"93.184.216.1", "93.184.216.2"},
}

func TestAddrs(t *testing.T) {
	d := &Dialer{Resolver: names, Fixed: map[string][]netip.Addr{"stand-in.test": {netip.MustParseAddr("127.0.0.1")}}}
	as, err := d.Addrs(context.Background(), "pub.example")
	if err != nil || len(as) != 2 || as[0].String() != "93.184.216.34" || as[1].String() != "93.184.216.35" {
		t.Fatalf("pub: %v %v (want the answers unmapped and deduplicated, in order)", as, err)
	}
	for host, reason := range map[string]string{"mixed.example": NonPublic, "rebind.example": NonPublic, "meta.example": NonPublic,
		"none.example": NoSuchName, "empty.example": NoSuchName, "fail.example": Unresolved, "127.0.0.1": NonPublic, "::1": NonPublic} {
		_, err := d.Addrs(context.Background(), host)
		var rf *Refused
		if !errors.As(err, &rf) || rf.Reason != reason {
			t.Errorf("%s: %v, want %s", host, err, reason)
		}
	}
	if as, err := d.Addrs(context.Background(), "stand-in.test"); err != nil || as[0].String() != "127.0.0.1" {
		t.Errorf("a fixed name: %v %v", as, err)
	}
}

// Dial tries the checked answers in order and dials only IP literals.
func TestDial(t *testing.T) {
	var tried []string
	d := &Dialer{Resolver: names, dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		tried = append(tried, addr)
		if addr == "93.184.216.1:443" {
			return nil, syscall.ECONNREFUSED
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}
	c, err := d.Dial(context.Background(), "two.example", 443)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if strings.Join(tried, ",") != "93.184.216.1:443,93.184.216.2:443" {
		t.Fatalf("tried %v", tried)
	}
	d.dial = func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	var de *DialError
	if _, err := d.Dial(context.Background(), "two.example", 443); !errors.As(err, &de) || de.What != Reset {
		t.Fatalf("all refused: %v", err)
	}
	d.dial = func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.Dial(ctx, "pub.example", 443); !errors.As(err, &de) || de.What != Timeout {
		t.Fatalf("timeout: %v", err)
	}
	if _, err := d.DialContext(context.Background(), "udp", "pub.example:53"); err == nil {
		t.Fatal("udp dialed")
	}
	if _, err := d.DialContext(context.Background(), "tcp", "pub.example:x"); err == nil {
		t.Fatal("a bad port dialed")
	}
	var rf *Refused
	if _, err := d.DialContext(context.Background(), "tcp", "rebind.example:443"); !errors.As(err, &rf) {
		t.Fatalf("rebind: %v", err)
	}
}

// harness is a Proxy on a loopback listener whose dials all land on one echo server, whatever public address the check
// passed.
type harness struct {
	p    *Proxy
	addr string
	log  *lockedBuf
	key  string
	echo net.Listener
}

func newHarness(t *testing.T, mod func(*Proxy)) *harness {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	key := canary.Mint()
	st, _ := session.NewStore([]session.Session{{Name: "s1", Key: key}}, 4, 2)
	lb := &lockedBuf{}
	al := audit.New(lb)
	al.Forbid(key)
	d := &Dialer{Resolver: names, dial: func(ctx context.Context, n, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "93.184.216.1:") {
			return nil, syscall.ECONNREFUSED
		}
		return new(net.Dialer).DialContext(ctx, n, echo.Addr().String())
	}}
	allow := []Entry{{"pub.example", 443}, {"mixed.example", 443}, {"none.example", 443}, {"two.example", 443}, {"api.anthropic.com", 443}}
	p := &Proxy{Allow: allow, Dialer: d, Sessions: st, RequireSession: true, Audit: al, MaxConns: 8, Idle: 2 * time.Second,
		Vendors: []string{"api.anthropic.com", "api.openai.com"}}
	if mod != nil {
		mod(p)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(ln)
	t.Cleanup(func() { ln.Close(); echo.Close() })
	return &harness{p: p, addr: ln.Addr().String(), log: lb, key: key, echo: echo}
}

// lockedBuf is the audit log's sink, read while the proxy writes.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *lockedBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func basic(key string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("agent:"+key))
}

// connect sends one request head and returns the reply and the open conn.
func (h *harness) connect(t *testing.T, target, auth string) (*http.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	head := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if auth != "" {
		head += "Proxy-Authorization: " + auth + "\r\n"
	}
	c.Write([]byte(head + "\r\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	return resp, c, br
}

func TestProxyRefusals(t *testing.T) {
	h := newHarness(t, nil)
	for _, c := range []struct {
		name, target, auth string
		status             int
		code               string
	}{
		{"no session", "pub.example:443", "", 407, "proxy_auth"},
		{"a wrong key", "pub.example:443", basic(canary.Mint()), 407, "proxy_auth"},
		{"an IP literal", "93.184.216.34:443", basic(h.key), 403, "not_allowlisted"},
		{"a loopback literal", "127.0.0.1:22", basic(h.key), 403, "not_allowlisted"},
		{"an LLM vendor, even if allowlisted", "api.anthropic.com:443", basic(h.key), 403, "llm_vendor"},
		{"not on the list", "evil.example:443", basic(h.key), 403, "not_allowlisted"},
		{"a listed host on another port", "pub.example:80", basic(h.key), 403, "not_allowlisted"},
		{"a non-public answer", "mixed.example:443", basic(h.key), 403, "non_public"},
		{"no such name", "none.example:443", "Bearer " + h.key, 502, "resolve_failed"},
	} {
		resp, conn, _ := h.connect(t, c.target, c.auth)
		conn.Close()
		if resp.StatusCode != c.status || !strings.HasPrefix(resp.Header.Get("Agent-Gateway-Denial"), "code="+c.code) {
			t.Errorf("%s: %d %q, want %d %s", c.name, resp.StatusCode, resp.Header.Get("Agent-Gateway-Denial"), c.status, c.code)
		}
		if c.status == 407 && resp.Header.Get("Proxy-Authenticate") == "" {
			t.Errorf("%s: no Proxy-Authenticate", c.name)
		}
		var body struct {
			Error struct{ Code string }
		}
		if json.NewDecoder(resp.Body).Decode(&body) != nil || body.Error.Code != c.code {
			t.Errorf("%s: body code %q", c.name, body.Error.Code)
		}
	}
	// plain HTTP is not proxied
	c, _ := net.Dial("tcp", h.addr)
	c.Write([]byte("GET http://pub.example/ HTTP/1.1\r\nHost: pub.example\r\nProxy-Authorization: " + basic(h.key) + "\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 405 {
		t.Fatalf("plain GET: %v %v", resp, err)
	}
	c.Close()
	if strings.Contains(h.log.String(), h.key) {
		t.Fatalf("the audit log holds the session key: %s", h.log)
	}
	// a refused target is named only in its canonical, grammar-checked form
	if !strings.Contains(h.log.String(), `"entry":"evil.example:443"`) || strings.Contains(h.log.String(), "93.184.216.34") {
		t.Fatalf("audit entries: %s", h.log)
	}
	if n := strings.Count(h.log.String(), `"decision":"deny"`); n != 10 {
		t.Fatalf("%d deny records, want 10:\n%s", n, h.log)
	}
}

func TestProxyTunnel(t *testing.T) {
	h := newHarness(t, nil)
	resp, c, br := h.connect(t, "Pub.Example:443", basic(h.key))
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	c.Write([]byte("hello through the tunnel"))
	got := make([]byte, 24)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "hello through the tunnel" {
		t.Fatalf("echo %q %v", got, err)
	}
	c.(*net.TCPConn).CloseWrite()
	if rest, _ := io.ReadAll(br); len(rest) != 0 {
		t.Fatalf("after close: %q", rest)
	}
	c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(h.log.String(), "connect_end") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(h.log.String(), `"entry":"pub.example:443"`) || !strings.Contains(h.log.String(), `"up":24`) ||
		!strings.Contains(h.log.String(), `"down":24`) || !strings.Contains(h.log.String(), `"session":"s1"`) {
		t.Fatalf("audit: %s", h.log)
	}
	// the first answer refuses, the second takes it
	resp, c, _ = h.connect(t, "two.example:443", basic(h.key))
	c.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("fallback to the second answer: %d", resp.StatusCode)
	}
}

func TestProxyCaps(t *testing.T) {
	h := newHarness(t, func(p *Proxy) { p.Idle = 200 * time.Millisecond })
	// a session holds at most 2 tunnels
	_, c1, _ := h.connect(t, "pub.example:443", basic(h.key))
	_, c2, _ := h.connect(t, "pub.example:443", basic(h.key))
	resp, c3, _ := h.connect(t, "pub.example:443", basic(h.key))
	if resp.StatusCode != 429 {
		t.Fatalf("third tunnel: %d", resp.StatusCode)
	}
	c3.Close()
	// an idle tunnel is closed, and frees its slot
	c1.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := c1.Read(make([]byte, 1)); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("idle tunnel: %v after %v", err, time.Since(start))
	}
	c1.Close()
	c2.Close()
	time.Sleep(100 * time.Millisecond)
	resp, c4, _ := h.connect(t, "pub.example:443", basic(h.key))
	c4.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("after the idle close: %d", resp.StatusCode)
	}
	// the box-wide cap
	g := newHarness(t, func(p *Proxy) { p.MaxConns = 1; p.RequireSession = false })
	hold, err := net.Dial("tcp", g.addr) // holds the one slot: no request head yet
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	time.Sleep(50 * time.Millisecond)
	resp, c5, _ := g.connect(t, "pub.example:443", "")
	c5.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("over the box cap: %d", resp.StatusCode)
	}
	// a head over 16 KiB gets no answer
	c6, _ := net.Dial("tcp", h.addr)
	c6.Write([]byte("CONNECT pub.example:443 HTTP/1.1\r\nX: " + strings.Repeat("a", 20<<10) + "\r\n\r\n"))
	c6.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c6.Read(make([]byte, 1)); n != 0 {
		t.Fatal("an oversized head was answered")
	}
	c6.Close()
}

func TestProxyKey(t *testing.T) {
	for h, want := range map[string]string{
		"Bearer k1": "k1", "bearer  k2 ": "k2", basic("k3"): "k3",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("k4:")): "k4", "Basic !!!": "", "Digest x": "", "": "",
	} {
		if got := proxyKey(h); got != want {
			t.Errorf("%q: %q, want %q", h, got, want)
		}
	}
}
