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
	// 30 refusals before a session on the gateway, and 30 with no session on the proxy (#98), past the 10 at once that
	// get a record each: the count of the rest is written before the stop record, not by a timer that never fires once
	// serve returns
	for _, req := range []struct{ addr, head string }{{tcp, "GET /x HTTP/1.1\r\nHost: gw\r\n\r\n"},
		{addrs["tcp"][1], "CONNECT registry.test:443 HTTP/1.1\r\nHost: registry.test:443\r\n\r\n"}} {
		for range 30 {
			conn, err := net.Dial("tcp", req.addr)
			if err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(conn, req.head)
			if _, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: strings.Fields(req.head)[0]}); err != nil {
				t.Fatalf("%s: %v", strings.Fields(req.head)[0], err)
			}
			conn.Close()
		}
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
	counted := map[string]int{}
	for _, ln := range bytes.Split(log, []byte("\n")) {
		var r struct {
			Type, Decision, Session string
			Suppressed              int
		}
		json.Unmarshal(ln, &r)
		if r.Type == "stop" {
			break
		}
		if r.Decision == "deny" && r.Session == "" {
			counted[r.Type] += max(r.Suppressed, 1)
		}
	}
	if counted["llm"] != 30 || counted["connect"] != 30 {
		t.Errorf("the audit log counts %d refusals before a session and %d proxy refusals with no session ahead of its stop "+
			"record, want 30 each", counted["llm"], counted["connect"])
	}
}

// A client that sends its headers and holds back the body never pins a connection slot (#37): a refusal before the
// body is read closes the connection at once. A long stream still outlives the server's ReadTimeout. The slots are
// serve's: while two idle connections hold max_conns 2, a third is not served until one of them closes.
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
	var held []net.Conn // two idle connections, which take both slots in the order they come, then a probe
	for range 3 {
		conn, err := net.Dial("tcp", gw)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		held = append(held, conn)
	}
	probe := bufio.NewReader(held[2])
	io.WriteString(held[2], "HEAD /anthropic/api/hello HTTP/1.1\r\nHost: gw\r\n\r\n")
	held[2].SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := probe.Peek(1); err == nil {
		t.Fatal("a third connection was served while two held max_conns 2")
	}
	held[0].Close()
	held[2].SetReadDeadline(time.Now().Add(5 * time.Second))
	if resp, err := http.ReadResponse(probe, &http.Request{Method: "HEAD"}); err != nil {
		t.Fatalf("the probe, once an idle connection closed: %v", err)
	} else if resp.StatusCode != 200 {
		t.Fatalf("the probe, once an idle connection closed: %d", resp.StatusCode)
	}
	held[1].Close()
	held[2].Close()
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

// A path whose socket a listener still serves is never taken over (#52). bind removed any socket file at its path, so
// a second bind of it took the running listener's path, and a second serve with the same config, whose later listener
// failed, then unlinked it outright: the first gateway ran on, cut off from its agents, with no error of its own.
func TestBindLiveSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	taken, err := listenLoopback("127.0.0.1:0") // a TCP port another listener holds
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	for _, tc := range []struct {
		name   string
		second func(path string) error
	}{
		{"bind", func(path string) error {
			ln, err := bind(config.Listener{Network: "unix", Addr: path}, 0o600)
			if err == nil {
				ln.Close()
			}
			return err
		}},
		{"serve", func(path string) error { // the same socket, then the taken port
			c, err := config.Parse([]byte(fmt.Sprintf(`{"listen":["unix:%s","%s"],"audit_log":"%s/audit.jsonl",
				"upstreams":{"anthropic":{"key_env":"AGW_TEST_KEY"}},"sessions":[{"name":"s1","key":"%s"}]}`,
				path, taken.Addr(), dir, canary.Mint())), func(string) string { return realKey })
			if err != nil {
				t.Fatal(err)
			}
			return serve(context.Background(), c, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".sock")
			first, err := bind(config.Listener{Network: "unix", Addr: path}, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			if err := tc.second(path); err == nil || !strings.Contains(err.Error(), path+" is in use") {
				t.Errorf("a second %s on a live socket's path: %v, want an in-use error", tc.name, err)
			}
			c, err := net.Dial("unix", path)
			if err != nil {
				t.Fatalf("after a second %s, the first listener's socket: %v", tc.name, err)
			}
			c.Close()
			first.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
			if c, err = first.Accept(); err != nil { // the dial reached the first listener, not a new one at its path
				t.Fatalf("after a second %s, the first listener: %v", tc.name, err)
			}
			c.Close()
		})
	}
}

// Shutdown keeps its budget while every connection slot is held (#53). limited.Accept waited for a slot before it
// called Accept, and Close did not wake it. http.Server.Shutdown waits for Serve to return before it closes idle
// connections or reads its context, so it waited for a held connection to close: 2 minutes for an idle keep-alive one.
func TestShutdownHonorsBudget(t *testing.T) {
	ln, err := listenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	srv := &http.Server{IdleTimeout: time.Minute, Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			<-release
		}
	})}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(limit(ln, 2)) }()
	// both slots: a keep-alive connection, idle after one request, and one whose request is still being answered
	var conns []net.Conn
	for _, path := range []string{"/idle", "/hold"} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: gw\r\n\r\n", path)
	}
	c := conns[0]
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.Close {
		t.Fatalf("the keep-alive request: %v %v", resp, err)
	}
	time.Sleep(100 * time.Millisecond) // the /hold request reaches its handler, and Serve waits for a slot
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	shut := make(chan error, 1)
	go func() { shut <- srv.Shutdown(ctx) }()
	select {
	case err := <-shut:
		t.Logf("Shutdown with a 500 ms budget and both slots held: %v after %v", err, time.Since(start).Round(time.Millisecond))
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("Shutdown took %v, past its 500 ms budget", d)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("Shutdown with a 500 ms budget had not returned after 5 s")
		close(release) // free the slots, so Shutdown and Serve can end
		for _, c := range conns {
			c.Close()
		}
		<-shut
		return
	}
	close(release)
	for _, c := range conns {
		c.Close()
	}
	if err := <-served; err != http.ErrServerClosed {
		t.Errorf("Serve: %v", err)
	}
}

// Shutdown stops every listener at once (#53). serve shut its servers down one at a time and closed the proxy's
// listeners only after the last, so while the first server drained a request, the other listeners took new
// connections and CONNECTs, and the second server's idle keep-alive connection still answered.
func TestShutdownStopsEveryListener(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	key := canary.Mint()
	c, err := config.Parse([]byte(fmt.Sprintf(`{"listen":["127.0.0.1:0","127.0.0.1:0"],"proxy_listen":["127.0.0.1:0"],
		"audit_log":"%s/audit.jsonl","upstreams":{"anthropic":{"key_env":"AGW_TEST_KEY"}},"sessions":[{"name":"s1","key":"%s"}],
		"proxy":{"allow":["registry.test:443"]}}`, dir, key)), func(string) string { return realKey })
	if err != nil {
		t.Fatal(err)
	}
	addrs := make(chan string, 3)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, c, func(_ string, ln net.Listener) { addrs <- ln.Addr().String() }) }()
	first, second, proxy := <-addrs, <-addrs, <-addrs
	// the first listener: a request in flight until the test closes it, since its body never comes
	held, err := net.Dial("tcp", first)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	fmt.Fprintf(held, "POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nX-Api-Key: %s\r\nContent-Length: 100\r\n\r\n", key)
	// the second: a keep-alive connection, idle after one request
	idle, err := net.Dial("tcp", second)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	io.WriteString(idle, "HEAD /anthropic/api/hello HTTP/1.1\r\nHost: gw\r\n\r\n")
	br := bufio.NewReader(idle)
	if resp, err := http.ReadResponse(br, &http.Request{Method: "HEAD"}); err != nil || resp.StatusCode != 200 || resp.Close {
		t.Fatalf("the keep-alive request: %v %v", resp, err)
	}
	time.Sleep(100 * time.Millisecond) // the held request reaches its handler
	cancel()
	deadline := time.Now().Add(time.Second)
	for _, l := range []struct{ name, addr string }{{"the second listener", second}, {"the proxy listener", proxy}} {
		for {
			c, err := net.Dial("tcp", l.addr)
			if err != nil {
				break
			}
			c.Close()
			if time.Now().After(deadline) {
				t.Errorf("%s still takes connections 1 s into the first listener's drain", l.name)
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	idle.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Errorf("the second listener's idle keep-alive connection, during the first listener's drain: %v, want it closed", err)
	}
	select {
	case <-done:
		t.Fatal("serve returned with a request still in flight: there was no drain to test")
	default:
	}
	held.Close() // the request ends, and so does the drain
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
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
