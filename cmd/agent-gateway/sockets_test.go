package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/config"
)

// Session sockets (#82), through the whole binary: a gateway with an admin socket, session_dir and relay_uids, and no
// other listener. hello lists session_sockets. Each session.add acks once the session's gw.sock and proxy.sock listen,
// at mode 0600 in a 0700 dir. On wp-alpha's sockets, its key is served, one request per connection, and wp-bravo's key
// or canary gets 403 wrong_session; a minted key and the real key get 401, and 407 on the proxy. A peer outside
// relay_uids, or one whose uid can't be read, gets its connection closed with no byte, and the socket then serves the
// next peer. wp-alpha's revoke acks only once both sockets and the dir are gone, and its open tunnel and its request
// in flight are cut. Its key on wp-bravo's socket then gets 403 wrong_session, as a dead session's. A session with a
// TTL loses its sockets at the sweep after it. At the stop, wp-bravo's sockets are unlinked, and the audit log holds
// the alerts and no key.
func TestSessionSockets(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-") // a Unix socket path must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
	}))
	t.Cleanup(up.Close)
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "registry") }))
	t.Cleanup(reg.Close)
	regPort := reg.Listener.Addr().(*net.TCPAddr).Port
	uid := uint32(os.Getuid())
	// a peer to refuse: 1, one outside relay_uids; 2, one whose uid can't be read, though it comes with an allowed
	// one, as peerUID's error off Linux comes with uid 0. The admin connection is checked once, before any refusal.
	var refuse atomic.Int32
	fakePeer(t, func(net.Conn) (uint32, error) {
		switch refuse.Load() {
		case 1:
			return uid + 1, nil
		case 2:
			return uid, errors.New("no SO_PEERCRED")
		}
		return uid, nil
	})
	sdir := filepath.Join(dir, "s")
	c, err := config.Parse([]byte(fmt.Sprintf(`{"admin_listen":"unix:%s/admin.sock","admin_uids":[%d],"session_dir":"%s","relay_uids":[%d],
		"audit_log":"%s/audit.jsonl","upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
		"unsafe_test_hosts":{"upstream.test":["127.0.0.1"],"registry.test":["127.0.0.1"]},"proxy":{"allow":["registry.test:%d"]}}`,
		dir, uid, sdir, uid, dir, up.Listener.Addr().(*net.TCPAddr).Port, regPort)), func(string) string { return realKey })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	bound := make(chan struct{}, 1)
	go func() { done <- serve(ctx, c, func(string, net.Listener) { bound <- struct{}{} }) }()
	select {
	case <-bound:
	case err := <-done:
		t.Fatalf("serve: %v", err)
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Fatal("serve did not stop")
			}
		}
	}
	t.Cleanup(stop)
	sock := func(name, which string) string { return filepath.Join(sdir, name, which) }
	post := func(name, key string) (*http.Response, string) {
		t.Helper()
		cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", sock(name, "gw.sock"))
			}}}
		r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages", strings.NewReader(hi))
		r.Header.Set("X-Api-Key", key)
		resp, err := cl.Do(r)
		if err != nil {
			t.Fatalf("POST on %s's gw.sock: %v", name, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	// connect sends a CONNECT to the registry on name's proxy.sock. On a 200 it sends TLS that names the registry, and
	// returns the open tunnel.
	connect := func(name, key string) (int, string, net.Conn) {
		t.Helper()
		pc, err := net.Dial("unix", sock(name, "proxy.sock"))
		if err != nil {
			t.Fatal(err)
		}
		pc.SetDeadline(time.Now().Add(10 * time.Second))
		auth := base64.StdEncoding.EncodeToString([]byte("x:" + key))
		fmt.Fprintf(pc, "CONNECT registry.test:%d HTTP/1.1\r\nHost: registry.test\r\nProxy-Authorization: Basic %s\r\n\r\n", regPort, auth)
		br := bufio.NewReader(pc)
		resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if err != nil {
			t.Fatalf("CONNECT on %s's proxy.sock: %v", name, err)
		}
		if resp.StatusCode != 200 {
			pc.Close()
			return resp.StatusCode, resp.Header.Get("Agent-Gateway-Denial"), nil
		}
		tc := tls.Client(pc, &tls.Config{ServerName: "registry.test", InsecureSkipVerify: true}) // httptest's certificate
		io.WriteString(tc, "GET / HTTP/1.1\r\nHost: registry.test\r\n\r\n")
		r, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("TLS in the tunnel: %v %v", r, err)
		}
		io.Copy(io.Discard, r.Body)
		pc.SetDeadline(time.Time{})
		return 200, "", tc
	}
	a := dialAdmin(t, filepath.Join(dir, "admin.sock"))
	if got, want := a.call(t, `{"op":"hello"}`), `{"features":["admin","body_shares","own_addrs","session_sockets"],"ok":true,"proto":1,"test_hosts":2,"version":"`+version+`"}`; got != want {
		t.Fatalf("hello: %s, want %s", got, want)
	}
	ka, kb, db, kt := canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint()
	for _, add := range []string{`{"op":"session.add","name":"wp-alpha","key":"` + ka + `"}`,
		`{"op":"session.add","name":"wp-bravo","key":"` + kb + `","canaries":["` + db + `"]}`} {
		if got := a.call(t, add); got != `{"ok":true}` {
			t.Fatalf("session.add: %s", got)
		}
		name := strings.Split(add, `"`)[7]
		for _, which := range []string{"gw.sock", "proxy.sock"} { // the ack came once both listen
			pc, err := net.Dial("unix", sock(name, which))
			if err != nil {
				t.Fatalf("%s's %s right after the ack: %v", name, which, err)
			}
			pc.Close()
		}
		for path, mode := range map[string]os.FileMode{filepath.Join(sdir, name): 0o700 | os.ModeDir, sock(name, "gw.sock"): 0o600 | os.ModeSocket,
			sock(name, "proxy.sock"): 0o600 | os.ModeSocket} {
			if st, err := os.Lstat(path); err != nil || st.Mode() != mode {
				t.Errorf("%s: %v %v, want mode %v", path, st.Mode(), err, mode)
			}
		}
	}
	if got := a.call(t, `{"op":"session.add","name":"wp-alpha","key":"`+ka+`"}`); got != `{"ok":true}` { // the same again
		t.Fatalf("the same add again: %s", got)
	}
	if resp, _ := post("wp-alpha", ka); resp.StatusCode != 200 || !resp.Close {
		t.Fatalf("wp-alpha's key on its gw.sock: %d, Connection: close %v", resp.StatusCode, resp.Close)
	}
	// one request per connection: a second request on the connection gets no reply, only the close
	raw, err := net.Dial("unix", sock("wp-alpha", "gw.sock"))
	if err != nil {
		t.Fatal(err)
	}
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	req := fmt.Sprintf("POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nX-Api-Key: %s\r\nContent-Length: %d\r\n\r\n%s", ka, len(hi), hi)
	io.WriteString(raw, req+req)
	br := bufio.NewReader(raw)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("the first of two requests on one connection: %v %v", resp, err)
	} else {
		io.Copy(io.Discard, resp.Body)
	}
	if b, err := br.ReadByte(); err != io.EOF {
		t.Errorf("after the first reply on one connection: %q %v, want EOF", b, err)
	}
	raw.Close()
	for what, key := range map[string]string{"wp-bravo's key": kb, "wp-bravo's canary": db} {
		if resp, body := post("wp-alpha", key); resp.StatusCode != 403 || !strings.HasPrefix(resp.Header.Get("Agent-Gateway-Denial"), "what=wrong_session ") ||
			!resp.Close || strings.Contains(body, "wp-bravo") {
			t.Errorf("%s on wp-alpha's gw.sock: %d %q, Connection: close %v, names wp-bravo %v; want 403 wrong_session", what, resp.StatusCode,
				resp.Header.Get("Agent-Gateway-Denial"), resp.Close, strings.Contains(body, "wp-bravo"))
		}
	}
	for what, key := range map[string]string{"a minted key": canary.Mint(), "the real key": realKey} {
		if resp, _ := post("wp-alpha", key); resp.StatusCode != 401 {
			t.Errorf("%s on wp-alpha's gw.sock: %d, want 401", what, resp.StatusCode)
		}
	}
	for _, tc := range []struct {
		what, key string
		status    int
		denial    string
	}{{"wp-bravo's key", kb, 403, "code=wrong_session"}, {"a minted key", canary.Mint(), 407, "code=proxy_auth"}} {
		if status, denial, _ := connect("wp-alpha", tc.key); status != tc.status || denial != tc.denial {
			t.Errorf("%s on wp-alpha's proxy.sock: %d %q, want %d %q", tc.what, status, denial, tc.status, tc.denial)
		}
	}
	// a peer outside relay_uids, and one whose uid can't be read: closed with no byte back, and the socket serves the
	// next peer
	for r, who := range map[int32]string{1: "a peer outside relay_uids", 2: "a peer whose uid can't be read"} {
		refuse.Store(r)
		for _, which := range []string{"gw.sock", "proxy.sock"} {
			pc, err := net.Dial("unix", sock("wp-alpha", which))
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(pc, req) // it may fail: the gateway may have closed already
			pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, err := io.ReadAll(pc)
			var ne net.Error
			if len(b) != 0 || errors.As(err, &ne) && ne.Timeout() {
				t.Errorf("%s on %s: %d bytes back, %v; want the connection closed with none", who, which, len(b), err)
			}
			pc.Close()
		}
	}
	refuse.Store(0)
	if resp, _ := post("wp-alpha", ka); resp.StatusCode != 200 {
		t.Fatalf("wp-alpha's gw.sock after a refused peer: %d", resp.StatusCode)
	}
	// the revoke cuts a tunnel and a request in flight, and unlinks both sockets and the dir, before its ack
	status, _, tunnel := connect("wp-alpha", ka)
	if status != 200 {
		t.Fatalf("wp-alpha's CONNECT: %d", status)
	}
	defer tunnel.Close()
	held, err := net.Dial("unix", sock("wp-alpha", "gw.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	// a request whose body never comes: it waits in readBody
	fmt.Fprintf(held, "POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nX-Api-Key: %s\r\nContent-Length: 100\r\n\r\n", ka)
	time.Sleep(100 * time.Millisecond)
	t0 := time.Now()
	if got := a.call(t, `{"op":"session.revoke","name":"wp-alpha"}`); got != `{"ok":true}` {
		t.Fatalf("session.revoke: %s", got)
	}
	t.Logf("the revoke's ack, with a tunnel and a request open on wp-alpha's sockets, after %v", time.Since(t0).Round(time.Microsecond))
	for _, path := range []string{sock("wp-alpha", "gw.sock"), sock("wp-alpha", "proxy.sock"), filepath.Join(sdir, "wp-alpha")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s after the revoke's ack: %v, want it gone", path, err)
		}
	}
	for what, conn := range map[string]net.Conn{"the tunnel": tunnel, "the request in flight": held} {
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, err := conn.Read(make([]byte, 1))
		var ne net.Error
		if err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("%s after the revoke's ack: %v, want it closed", what, err)
		}
	}
	if resp, _ := post("wp-bravo", ka); resp.StatusCode != 403 || !strings.HasPrefix(resp.Header.Get("Agent-Gateway-Denial"), "what=wrong_session ") {
		t.Errorf("wp-alpha's revoked key on wp-bravo's gw.sock: %d %q, want 403 wrong_session", resp.StatusCode, resp.Header.Get("Agent-Gateway-Denial"))
	}
	// a TTL: the sweep after it closes the sockets
	if got := a.call(t, `{"op":"session.add","name":"wp-ttl","key":"`+kt+`","ttl_s":1}`); got != `{"ok":true}` {
		t.Fatalf("session.add with a TTL: %s", got)
	}
	t0 = time.Now()
	for _, err := os.Lstat(filepath.Join(sdir, "wp-ttl")); err == nil; _, err = os.Lstat(filepath.Join(sdir, "wp-ttl")) {
		if time.Since(t0) > 5*time.Second {
			t.Fatal("a session's sockets were still there 5 s into its TTL of 1 s")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("wp-ttl's sockets and dir gone %v after its add with ttl_s 1", time.Since(t0).Round(time.Millisecond))
	stop()
	for _, which := range []string{"gw.sock", "proxy.sock"} {
		if _, err := os.Lstat(sock("wp-bravo", which)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("wp-bravo's %s after the stop: %v, want it unlinked", which, err)
		}
	}
	recs, rawLog := records(t, dir)
	for _, k := range []string{ka, kb, db, kt, realKey} {
		if strings.Contains(string(rawLog), k) {
			t.Error("the audit log holds a key")
		}
	}
	var alerts []string
	for _, r := range recs {
		if r.Type == "alert" {
			alerts = append(alerts, fmt.Sprintf("%s %s %s %v", r.Where, r.Socket, r.Owner, r.Live))
		}
	}
	slices.Sort(alerts)
	want := []string{"gw.sock wp-alpha wp-bravo true", "gw.sock wp-alpha wp-bravo true", "gw.sock wp-bravo wp-alpha false",
		"proxy.sock wp-alpha wp-bravo true"}
	if !slices.Equal(alerts, want) || recs[len(recs)-1].Type != "stop" {
		t.Errorf("the audit log's alerts: %v, want %v; its last record %q, want stop", alerts, want, recs[len(recs)-1].Type)
	}
}

// The session sockets' caps (#82): each socket's own, max_conns, and one across every session socket,
// session_sockets_conns. A slot of the shared cap is taken only once a connection comes, so an idle socket holds none:
// with a shared cap of 1, the second of two idle sockets still takes a connection, though the first one's accept loop
// waited first. While that connection is held, one on the first socket waits, and its close lets that one through. A
// socket at its own cap holds no shared slot either: with its own cap of 1 and a shared cap of 2, its second
// connection waits while the other socket takes one.
func TestLimitShared(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	uid := uint32(os.Getuid())
	for _, tc := range []struct{ own, shared int }{{2, 1}, {1, 2}} {
		s := &sockets{uids: []uint32{uid}, n: tc.own, all: make(chan struct{}, tc.shared), peer: func(net.Conn) (uint32, error) { return uid, nil }}
		var paths []string
		var accepted []chan net.Conn
		for i := range 2 {
			paths = append(paths, filepath.Join(dir, fmt.Sprintf("%d-%d.sock", tc.own, i)))
			ln, err := s.listen(paths[i])
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ch := make(chan net.Conn, 4)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					ch <- c
				}
			}()
			accepted = append(accepted, ch)
			time.Sleep(100 * time.Millisecond) // the first socket's accept loop waits first
		}
		dial := func(i int) {
			c, err := net.Dial("unix", paths[i])
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
		}
		got := func(i int, within time.Duration) net.Conn {
			select {
			case c := <-accepted[i]:
				return c
			case <-time.After(within):
				return nil
			}
		}
		if tc.shared == 1 {
			dial(1)
			held := got(1, 2*time.Second)
			if held == nil {
				t.Fatal("shared cap 1: the second idle socket took no connection: the first one's idle accept held the shared slot")
			}
			dial(0)
			if c := got(0, 200*time.Millisecond); c != nil {
				c.Close()
				t.Fatal("shared cap 1: a connection on the other socket was taken while one was held")
			}
			held.Close()
			if c := got(0, 2*time.Second); c == nil {
				t.Fatal("shared cap 1: the held connection's close did not let the waiting one through")
			} else {
				c.Close()
			}
			continue
		}
		dial(0)
		first := got(0, 2*time.Second)
		if first == nil {
			t.Fatal("own cap 1: no connection taken")
		}
		defer first.Close()
		dial(0)
		if c := got(0, 200*time.Millisecond); c != nil {
			c.Close()
			t.Fatal("own cap 1: a second connection on the socket was taken")
		}
		dial(1)
		if c := got(1, 2*time.Second); c == nil {
			t.Fatal("own cap 1, shared cap 2: the other socket took no connection: the socket at its cap held a shared slot")
		} else {
			c.Close()
		}
	}
}
