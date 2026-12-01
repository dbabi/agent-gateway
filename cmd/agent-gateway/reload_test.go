package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/config"
)

// SIGHUP reloads the config file (#17), through the whole binary: its sessions, its policy, its caps and its proxy
// allowlist, while a stream and a tunnel opened before it run on, under the caps they started with. A session added
// over the admin socket stays, with its own sockets. A config that does not parse, one that changes a field only a
// restart applies, and one that names an added session's name are each refused whole, and the config before stays.
func TestReload(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-") // a Unix socket path must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// a SIGHUP must not end the test binary, whether or not serve takes it
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(hup) })
	release := make(chan struct{}) // the held stream's second event waits for it
	pad := strings.Repeat("a", 600)
	event := func(i int) string {
		return fmt.Sprintf("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"part%d %s\"}}\n\n", i, pad)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !bytes.Contains(b, []byte(`"stream":true`)) {
			io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, event(0))
		w.(http.Flusher).Flush()
		if bytes.Contains(b, []byte("hold")) {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		io.WriteString(w, event(1))
	}))
	t.Cleanup(up.Close)
	regs := map[string]int{}
	for _, name := range []string{"one", "two"} {
		reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "registry "+name) }))
		t.Cleanup(reg.Close)
		regs[name] = reg.Listener.Addr().(*net.TCPAddr).Port
	}
	uid := uint32(os.Getuid())
	fakePeer(t, func(net.Conn) (uint32, error) { return uid, nil })
	t.Setenv("AGW_TEST_KEY", realKey) // a reload reads the environment again, as serve's own config did
	gwSock, sdir, p := filepath.Join(dir, "gw.sock"), filepath.Join(dir, "s"), filepath.Join(dir, "gw.json")
	short := func() string { return "K" + canary.Mint()[len(canary.Prefix):][:31] } // fits in one JSON pointer segment
	k1, k2, k3, kw := short(), short(), canary.Mint(), canary.Mint()
	// write puts a config in the file: sessions and the rest of its fields as JSON members, and allow's registry
	write := func(sessions, rest, allow string) {
		t.Helper()
		cfg := fmt.Sprintf(`{"listen":["unix:%s"],"proxy_listen":["127.0.0.1:0"],"admin_listen":"unix:%s/admin.sock","admin_uids":[%d],
			"session_dir":"%s","relay_uids":[%d],"audit_log":"%s/audit.jsonl",
			"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
			"unsafe_test_hosts":{"upstream.test":["127.0.0.1"],"registry.test":["127.0.0.1"]},
			"sessions":[%s],%s"proxy":{"allow":["registry.test:%d"]}}`, gwSock, dir, uid, sdir, uid, dir,
			up.Listener.Addr().(*net.TCPAddr).Port, sessions, rest, regs[allow])
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	session := func(name, key string) string { return `{"name":"` + name + `","key":"` + key + `"}` }
	write(session("s1", k1), "", "one")
	c, err := config.Load(p, os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	bound := make(chan net.Listener, 3)
	go func() { done <- serve(ctx, c, func(_ string, ln net.Listener) { bound <- ln }) }()
	var proxy string
	for i := range 3 { // the gateway's, the proxy's, the admin socket
		select {
		case ln := <-bound:
			if i == 1 {
				proxy = ln.Addr().String()
			}
		case err := <-done:
			t.Fatalf("serve: %v", err)
		}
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
	client := func(sock string) *http.Client {
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", sock)
			}}}
	}
	shared, own := client(gwSock), client(filepath.Join(sdir, "wp-1", "gw.sock"))
	// post sends body with key and returns the status; a stream's body is read to its end
	post := func(cl *http.Client, key, body string) int {
		t.Helper()
		r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages", strings.NewReader(body))
		r.Header.Set("X-Api-Key", key)
		resp, err := cl.Do(r)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	urlImage := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}`
	big := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"` + strings.Repeat("b", 3000) + `"}]}`
	stream := func(prompt string) string {
		return `{"model":"claude-opus-5-5","max_tokens":1,"stream":true,"messages":[{"role":"user","content":"` + prompt + `"}]}`
	}
	// connect opens a tunnel to registry reg through the proxy at addr ("unix:" for a path) with key, and on a 200 sends a
	// GET through TLS; it returns the status and the open TLS connection
	connect := func(addr, key, reg string) (int, *tls.Conn, *bufio.Reader) {
		t.Helper()
		network := "tcp"
		if a, ok := strings.CutPrefix(addr, "unix:"); ok {
			network, addr = "unix", a
		}
		pc, err := net.Dial(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		pc.SetDeadline(time.Now().Add(10 * time.Second))
		auth := base64.StdEncoding.EncodeToString([]byte("x:" + key))
		fmt.Fprintf(pc, "CONNECT registry.test:%d HTTP/1.1\r\nHost: registry.test\r\nProxy-Authorization: Basic %s\r\n\r\n", regs[reg], auth)
		resp, err := http.ReadResponse(bufio.NewReader(pc), &http.Request{Method: "CONNECT"})
		if err != nil {
			t.Fatalf("CONNECT: %v", err)
		}
		if resp.StatusCode != 200 {
			return resp.StatusCode, nil, nil
		}
		tc := tls.Client(pc, &tls.Config{ServerName: "registry.test", InsecureSkipVerify: true}) // httptest's certificate
		br := bufio.NewReader(tc)
		get(t, tc, br, reg)
		pc.SetDeadline(time.Time{})
		return 200, tc, br
	}
	a := dialAdmin(t, filepath.Join(dir, "admin.sock"))
	if got := a.call(t, `{"op":"session.add","name":"wp-1","key":"`+kw+`"}`); got != `{"ok":true}` {
		t.Fatalf("session.add: %s", got)
	}
	for _, tc := range []struct {
		what string
		got  int
		want int
	}{
		{"s1's request", post(shared, k1, hi), 200}, {"s2's request", post(shared, k2, hi), 401},
		{"wp-1's request", post(shared, kw, hi), 200}, {"wp-1's request on its own gw.sock", post(own, kw, hi), 200},
		{"a URL image", post(shared, k1, urlImage), 403}, {"a 3 KB body", post(shared, k1, big), 200},
	} {
		if tc.got != tc.want {
			t.Fatalf("before the reload, %s: %d, want %d", tc.what, tc.got, tc.want)
		}
	}
	if status, _, _ := connect(proxy, k1, "two"); status != 403 {
		t.Fatalf("before the reload, a CONNECT to registry two: %d, want 403", status)
	}
	// a stream and a tunnel, open across the reloads
	r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages", strings.NewReader(stream("hold")))
	r.Header.Set("X-Api-Key", k1)
	held, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", gwSock)
	}}}).Do(r)
	if err != nil || held.StatusCode != 200 {
		t.Fatalf("the held stream: %v %v", held, err)
	}
	defer held.Body.Close()
	hb := bufio.NewReader(held.Body)
	first, err := hb.ReadString('}')
	if err != nil || !strings.Contains(first, "part0") {
		t.Fatalf("the held stream's first event: %q %v", first, err)
	}
	status, tunnel, tb := connect(proxy, k1, "one")
	if status != 200 {
		t.Fatalf("s1's tunnel: %d", status)
	}
	// reloads counts the reload records in the audit log
	reloads := func() (applied, refused int) {
		b, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
		for _, ln := range bytes.Split(b, []byte("\n")) {
			var rec struct{ Type, Outcome string }
			if json.Unmarshal(ln, &rec) == nil && rec.Type == "reload" {
				switch rec.Outcome {
				case "applied":
					applied++
				case "refused":
					refused++
				}
			}
		}
		return applied, refused
	}
	// sighup sends SIGHUP and waits until the audit log has as many reload records of each outcome as want
	sighup := func(wantApplied, wantRefused int) {
		t.Helper()
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		for t0 := time.Now(); ; time.Sleep(20 * time.Millisecond) {
			applied, refused := reloads()
			if applied == wantApplied && refused == wantRefused {
				return
			}
			if time.Since(t0) > 5*time.Second {
				t.Fatalf("5 s after SIGHUP, the audit log has %d applied and %d refused reloads, want %d and %d: the config "+
					"file was not read again", applied, refused, wantApplied, wantRefused)
			}
		}
	}
	// s1 out, s2 in, URL images allowed, a body of at most 2000 bytes and a reply of at most 1000, registry two only
	write(session("s2", k2), `"policy":{"url_images":true},"caps":{"max_body_bytes":2000,"max_reply_bytes":1000},`, "two")
	sighup(1, 0)
	after := func(when string) {
		t.Helper()
		for _, tc := range []struct {
			what string
			got  int
			want int
		}{
			{"s1's request", post(shared, k1, hi), 401}, {"s2's request", post(shared, k2, hi), 200},
			{"wp-1's request", post(shared, kw, hi), 200}, {"wp-1's request on its own gw.sock", post(own, kw, hi), 200},
			{"a URL image", post(shared, k2, urlImage), 200}, {"a 3 KB body", post(shared, k2, big), 413},
		} {
			if tc.got != tc.want {
				t.Errorf("%s, %s: %d, want %d", when, tc.what, tc.got, tc.want)
			}
		}
		for _, tc := range []struct {
			what, addr, key, reg string
			want                 int
		}{
			{"s1's CONNECT", proxy, k1, "two", 407}, {"s2's CONNECT to registry one", proxy, k2, "one", 403},
			{"s2's CONNECT to registry two", proxy, k2, "two", 200},
			{"wp-1's CONNECT to registry two on its own proxy.sock", "unix:" + filepath.Join(sdir, "wp-1", "proxy.sock"), kw, "two", 200},
		} {
			if status, _, _ := connect(tc.addr, tc.key, tc.reg); status != tc.want {
				t.Errorf("%s, %s: %d, want %d", when, tc.what, status, tc.want)
			}
		}
		// a new stream gets the new reply cap: its 1.3 KB are cut
		r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages", strings.NewReader(stream("go")))
		r.Header.Set("X-Api-Key", k2)
		resp, err := shared.Do(r)
		if err != nil {
			t.Fatalf("%s, a new stream: %v", when, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil || strings.Contains(string(b), "part1") {
			t.Errorf("%s, a new stream of 1.3 KB past the reply cap of 1000 bytes: %d bytes, %v; want it cut", when, len(b), err)
		}
	}
	after("after the reload")
	// in the audit log, s2's key is forbidden from the reload on, and s1's stays forbidden while its tomb lasts: a refusal
	// at a field named after either records no ptr
	for what, f := range map[string]string{"s2's key": k2, "s1's ended key": k1} {
		if got := post(shared, kw, hi[:len(hi)-1]+`,"`+f+`":1}`); got != 400 {
			t.Errorf("wp-1's request with a field named after %s: %d, want 400", what, got)
		}
	}
	// refused whole: no JSON; a fixed field (max_conns) changed along with a new session; an added session's name
	for i, bad := range []struct{ sessions, rest string }{
		{`{"name":`, ""},
		{session("s2", k2) + "," + session("s3", k3), `"policy":{"url_images":true},"caps":{"max_body_bytes":2000,"max_reply_bytes":1000,"max_conns":3},`},
		{session("s2", k2) + "," + session("wp-1", k3), `"policy":{"url_images":true},"caps":{"max_body_bytes":2000,"max_reply_bytes":1000},`},
	} {
		write(bad.sessions, bad.rest, "two")
		sighup(1, i+1)
		if got := post(shared, k3, hi); got != 401 {
			t.Errorf("after refused reload %d, the key it would add: %d, want 401", i+1, got)
		}
		after(fmt.Sprintf("after refused reload %d", i+1))
	}
	if got := a.call(t, `{"op":"session.list"}`); got != `{"ok":true,"sessions":[{"name":"wp-1"}]}` {
		t.Errorf("session.list after the reloads: %s", got)
	}
	// the stream and the tunnel from before the first reload run on: the stream to its end, past the reply cap of 1000
	// bytes that the reload set, and a second request in the tunnel to registry one, which the reload took off the list
	close(release)
	rest, err := io.ReadAll(hb)
	if err != nil || !bytes.Contains(rest, []byte("part1")) {
		t.Errorf("the held stream after the reloads: %d more bytes, %v; want its second event and a clean end", len(rest), err)
	}
	get(t, tunnel, tb, "one")
	stop()
	_, raw := records(t, dir)
	for _, k := range []string{k1, k2, k3, kw, realKey} {
		if bytes.Contains(raw, []byte(k)) {
			t.Error("the audit log holds a key")
		}
	}
}

// get sends a GET through the tunnel's TLS and wants registry reg's answer.
func get(t *testing.T, tc *tls.Conn, br *bufio.Reader, reg string) {
	t.Helper()
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	defer tc.SetDeadline(time.Time{})
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: registry.test\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("a GET in the tunnel: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "registry "+reg {
		t.Fatalf("a GET in the tunnel: %d %q, want registry %s", resp.StatusCode, b, reg)
	}
}
