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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/config"
)

const realKey = "sk-ant-api03-REALfakeKEYforTHEserveTEST0123456789"

// The whole binary: a config file, the gateway on a Unix socket and loopback TCP, the proxy, the audit log, and the
// forwarder in front of the socket. Every refusal is counted in the audit log before its stop record (#28).
func TestServe(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-") // a Unix socket path must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	var gotKey string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Api-Key")
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
	}))
	defer up.Close()
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "registry") }))
	defer reg.Close()
	upPort := up.Listener.Addr().(*net.TCPAddr).Port
	regPort := reg.Listener.Addr().(*net.TCPAddr).Port
	key := canary.Mint()
	sock := filepath.Join(dir, "gw.sock")
	cfg := fmt.Sprintf(`{"listen":["unix:%s","127.0.0.1:0"],"proxy_listen":["127.0.0.1:0"],"audit_log":"%s/audit.jsonl",
		"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
		"unsafe_test_hosts":{"upstream.test":["127.0.0.1"],"registry.test":["127.0.0.1"]},
		"sessions":[{"name":"s1","key":"%s"}],"proxy":{"allow":["registry.test:%d"]}}`, sock, dir, upPort, key, regPort)
	p := filepath.Join(dir, "gw.json")
	os.WriteFile(p, []byte(cfg), 0o600)
	var b bytes.Buffer
	if err := run([]string{"check", "-config", p}, &b); err != nil || !strings.Contains(b.String(), "config ok") {
		t.Fatalf("check: %v %s", err, b.String())
	}
	c, err := config.Load(p, func(string) string { return realKey })
	if err != nil {
		t.Fatal(err)
	}
	addrs := map[string][]string{}
	ready := make(chan struct{}, 3)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() {
		done <- serve(ctx, c, func(n string, ln net.Listener) { addrs[n] = append(addrs[n], ln.Addr().String()); ready <- struct{}{} })
	}()
	for range 3 {
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("serve: %v", err)
		}
	}
	if st, err := os.Stat(sock); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", st.Mode(), err)
	}
	msg := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`
	post := func(client *http.Client, u string) *http.Response {
		r, _ := http.NewRequest("POST", u, strings.NewReader(msg))
		r.Header.Set("X-Api-Key", key)
		resp, err := client.Do(r)
		if err != nil {
			t.Fatalf("POST %s: %v", u, err)
		}
		return resp
	}
	unix := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", sock)
	}}}
	if resp := post(unix, "http://gw/anthropic/v1/messages"); resp.StatusCode != 200 || gotKey != realKey {
		t.Fatalf("over the socket: %d, upstream key ok: %v", resp.StatusCode, gotKey == realKey)
	}
	tcp := addrs["tcp"][0]
	if resp := post(http.DefaultClient, "http://"+tcp+"/anthropic/v1/messages"); resp.StatusCode != 200 {
		t.Fatalf("over TCP: %d", resp.StatusCode)
	}
	// the forwarder: loopback TCP in a container with no network, relayed to the socket
	fl, _ := listenLoopback("127.0.0.1:0")
	go forward(fl, sock)
	if resp := post(http.DefaultClient, "http://"+fl.Addr().String()+"/anthropic/v1/messages"); resp.StatusCode != 200 {
		t.Fatalf("through the forwarder: %d", resp.StatusCode)
	}
	fl.Close()
	// the proxy, through a CONNECT with the session key, then TLS that names the host
	pc, err := net.Dial("tcp", addrs["tcp"][1])
	if err != nil {
		t.Fatal(err)
	}
	auth := base64.StdEncoding.EncodeToString([]byte("x:" + key))
	fmt.Fprintf(pc, "CONNECT registry.test:%d HTTP/1.1\r\nHost: registry.test\r\nProxy-Authorization: Basic %s\r\n\r\n", regPort, auth)
	resp, err := http.ReadResponse(bufio.NewReader(pc), &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	tc := tls.Client(pc, &tls.Config{ServerName: "registry.test", InsecureSkipVerify: true}) // the stand-in's certificate is httptest's
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: registry.test\r\n\r\n")
	resp, err = http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("TLS in the tunnel: %v %v", resp, err)
	}
	pc.Close()
	// 30 refusals before a session, past the 10 a second that get a record each: the count of the rest is written
	// before the stop record, not by a timer that never fires once serve returns
	for range 30 {
		conn, err := net.Dial("tcp", tcp)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "GET /x HTTP/1.1\r\nHost: gw\r\n\r\n")
		if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
			t.Fatalf("GET /x: %v", err)
		}
		conn.Close()
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
	log, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	for _, s := range []string{`"type":"start"`, `"type":"llm"`, `"type":"connect"`, `"type":"stop"`} {
		if !bytes.Contains(log, []byte(s)) {
			t.Errorf("audit log has no %s", s)
		}
	}
	if bytes.Contains(log, []byte(key)) || bytes.Contains(log, []byte(realKey)) {
		t.Error("the audit log holds a key")
	}
	counted := 0
	for _, ln := range bytes.Split(log, []byte("\n")) {
		var r struct {
			Type, Decision, Session string
			Suppressed              int
		}
		json.Unmarshal(ln, &r)
		if r.Type == "stop" {
			break
		}
		if r.Type == "llm" && r.Decision == "deny" && r.Session == "" {
			counted += max(r.Suppressed, 1)
		}
	}
	if counted != 30 {
		t.Errorf("the audit log counts %d refusals before a session ahead of its stop record, want 30", counted)
	}
}

// A client that sends its headers and holds back the body never pins a connection slot (#37): a refusal before the
// body is read closes the connection at once. A long stream still outlives the server's ReadTimeout.
func TestWithheldBodyFreesSlot(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range 3 { // 1.8 s in all, past the 1 s ReadTimeout
			fmt.Fprintf(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"part%d\"}}\n\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(600 * time.Millisecond)
		}
	}))
	defer up.Close()
	key := canary.Mint()
	c, err := config.Parse([]byte(fmt.Sprintf(`{"listen":["127.0.0.1:0"],"audit_log":"%s/audit.jsonl",
		"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
		"unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},"sessions":[{"name":"s1","key":"%s"}],
		"caps":{"max_conns":2,"body_timeout_s":1}}`, dir, up.Listener.Addr().(*net.TCPAddr).Port, key)), func(string) string { return realKey })
	if err != nil {
		t.Fatal(err)
	}
	addr := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, c, func(_ string, ln net.Listener) { addr <- ln.Addr().String() }) }()
	gw := <-addr
	defer func() { cancel(); <-done }()
	for range 2 { // every slot: a keyless POST with a Content-Length, and no body
		conn, err := net.Dial("tcp", gw)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nContent-Length: 100\r\n\r\n")
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("a withheld body got no refusal: %v", err)
		}
		if resp.StatusCode != 401 || !resp.Close {
			t.Fatalf("a withheld body: %d, Connection: close %v", resp.StatusCode, resp.Close)
		}
	}
	r, _ := http.NewRequest("POST", "http://"+gw+"/anthropic/v1/messages",
		strings.NewReader(`{"model":"claude-opus-5-5","max_tokens":1,"stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	r.Header.Set("X-Api-Key", key)
	start := time.Now()
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(r)
	if err != nil {
		t.Fatalf("a valid request while withheld bodies held the slots: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("the valid request: %d, %d bytes in %v", resp.StatusCode, len(b), time.Since(start).Round(time.Millisecond))
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(b), "part2") {
		t.Fatalf("the stream: %d, %v, %d bytes", resp.StatusCode, err, len(b))
	}
}

// A listener that stops on its own takes no other listener with it, and serve then returns an error, so the process
// does not exit 0 (#48).
func TestListenerStops(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
	}))
	defer up.Close()
	key := canary.Mint()
	c, err := config.Parse([]byte(fmt.Sprintf(`{"listen":["127.0.0.1:0"],"proxy_listen":["127.0.0.1:0"],"audit_log":"%s/audit.jsonl",
		"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
		"unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},"sessions":[{"name":"s1","key":"%s"}]}`,
		dir, up.Listener.Addr().(*net.TCPAddr).Port, key)), func(string) string { return realKey })
	if err != nil {
		t.Fatal(err)
	}
	bound := make(chan net.Listener, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, c, func(_ string, ln net.Listener) { bound <- ln }) }()
	var lns []net.Listener // the gateway's, then the proxy's
	for range 2 {
		select {
		case ln := <-bound:
			lns = append(lns, ln)
		case err := <-done:
			t.Fatalf("serve: %v", err)
		}
	}
	lns[1].Close() // the proxy's listener stops, and serve did not stop it
	select {
	case err := <-done:
		t.Fatalf("serve returned %v when the proxy's listener stopped, and took the gateway down with it", err)
	case <-time.After(200 * time.Millisecond):
	}
	r, _ := http.NewRequest("POST", "http://"+lns[0].Addr().String()+"/anthropic/v1/messages",
		strings.NewReader(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`))
	r.Header.Set("X-Api-Key", key)
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("the gateway after the proxy's listener stopped: %v %v", resp, err)
	}
	resp.Body.Close()
	cancel()
	select {
	case err := <-done:
		t.Logf("serve: %v", err)
		if err == nil {
			t.Fatal("serve returned nil after a listener stopped on its own: the process would exit 0")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
}

func TestRun(t *testing.T) {
	var b bytes.Buffer
	if err := run([]string{"mint"}, &b); err != nil || !canary.Valid(strings.TrimSpace(b.String())) {
		t.Fatalf("mint: %v %q", err, b.String())
	}
	b.Reset()
	if err := run([]string{"version"}, &b); err != nil || !strings.HasPrefix(b.String(), "agent-gateway ") {
		t.Fatalf("version: %v %q", err, b.String())
	}
	for _, args := range [][]string{nil, {"nope"}, {"serve"}, {"check", "-config", "/nonexistent"}, {"forward", "-to", "tcp:x"},
		{"forward", "-listen", "0.0.0.0:0", "-to", "unix:/tmp/x.sock"}} {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

func TestBind(t *testing.T) {
	dir, _ := os.MkdirTemp("/tmp", "agent-gateway-test-")
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "file")
	os.WriteFile(f, nil, 0o600)
	if _, err := bind(config.Listener{Network: "unix", Addr: f}, 0o600); err == nil {
		t.Fatal("bound over a regular file")
	}
	s := filepath.Join(dir, "s.sock")
	ln, err := bind(config.Listener{Network: "unix", Addr: s}, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	ln, err = bind(config.Listener{Network: "unix", Addr: s}, 0o660) // a stale socket is replaced
	if err != nil {
		t.Fatalf("rebind over a stale socket: %v", err)
	}
	defer ln.Close()
	if st, _ := os.Stat(s); st.Mode().Perm() != 0o660 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if _, err := listenLoopback("0.0.0.0:0"); err == nil {
		t.Fatal("listened off loopback")
	}
}

// limit holds the n+1th connection until one closes.
func TestLimit(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	l := limit(ln, 1)
	defer l.Close()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	c1, _ := net.Dial("tcp", ln.Addr().String())
	c2, _ := net.Dial("tcp", ln.Addr().String())
	defer c1.Close()
	defer c2.Close()
	a := <-accepted
	select {
	case <-accepted:
		t.Fatal("a second connection was accepted over the cap")
	case <-time.After(100 * time.Millisecond):
	}
	a.Close()
	select {
	case b := <-accepted:
		b.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("the slot was not freed")
	}
}
