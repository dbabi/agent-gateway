package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/config"
)

const hi = `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`

// fakePeer swaps peer for the test's life. serve reads it once, before any connection, so set it before serve.
func fakePeer(t *testing.T, f func(net.Conn) (uint32, error)) {
	prev := peer
	peer = f
	t.Cleanup(func() { peer = prev })
}

// adminEnv is a config with an admin socket and no sessions: the model API on a Unix socket of mode 0660, the proxy
// on loopback, a stand-in vendor that keeps the key it got, and a stand-in registry. Off Linux, which has no
// SO_PEERCRED here, every peer is this process's uid.
type adminEnv struct {
	dir, cfg, gw, admin string
	regPort             int
	gotKey              atomic.Value
	client              *http.Client
}

func newAdminEnv(t *testing.T) *adminEnv {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-") // a Unix socket path must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e := &adminEnv{dir: dir, cfg: filepath.Join(dir, "gw.json"), gw: filepath.Join(dir, "gw.sock"), admin: filepath.Join(dir, "admin.sock")}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.gotKey.Store(r.Header.Get("X-Api-Key"))
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
	}))
	t.Cleanup(up.Close)
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "registry") }))
	t.Cleanup(reg.Close)
	e.regPort = reg.Listener.Addr().(*net.TCPAddr).Port
	e.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", e.gw)
		}}}
	if runtime.GOOS != "linux" {
		fakePeer(t, func(net.Conn) (uint32, error) { return uint32(os.Getuid()), nil })
	}
	cfg := fmt.Sprintf(`{"listen":["unix:%s"],"socket_mode":"0660","proxy_listen":["127.0.0.1:0"],
		"admin_listen":"unix:%s","admin_uids":[%d],"audit_log":"%s/audit.jsonl",
		"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
		"unsafe_test_hosts":{"upstream.test":["127.0.0.1"],"registry.test":["127.0.0.1"]},"proxy":{"allow":["registry.test:%d"]}}`,
		e.gw, e.admin, os.Getuid(), dir, up.Listener.Addr().(*net.TCPAddr).Port, e.regPort)
	if err := os.WriteFile(e.cfg, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// serve loads the config file and serves it until stop. It returns the proxy's address.
func (e *adminEnv) serve(t *testing.T) (proxy string, stop func()) {
	t.Helper()
	c, err := config.Load(e.cfg, func(string) string { return realKey })
	if err != nil {
		t.Fatal(err)
	}
	bound := make(chan net.Listener, 3)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, c, func(_ string, ln net.Listener) { bound <- ln }) }()
	var lns []net.Listener // the gateway's, the proxy's, the admin socket
	for range 3 {
		select {
		case ln := <-bound:
			lns = append(lns, ln)
		case err := <-done:
			t.Fatalf("serve: %v", err)
		}
	}
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("serve did not stop")
		}
	}
	t.Cleanup(stop)
	return lns[1].Addr().String(), stop
}

// post sends body to the model API with key and returns the status and the reply.
func (e *adminEnv) post(t *testing.T, key, body string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages", strings.NewReader(body))
	r.Header.Set("X-Api-Key", key)
	resp, err := e.client.Do(r)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	return resp.StatusCode, string(b)
}

// connect sends a CONNECT to the registry with key and returns the status. On a 200 it sends TLS that names the
// registry through the tunnel, as TestServe does.
func (e *adminEnv) connect(t *testing.T, proxy, key string) int {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte("x:" + key))
	fmt.Fprintf(c, "CONNECT registry.test:%d HTTP/1.1\r\nHost: registry.test\r\nProxy-Authorization: Basic %s\r\n\r\n", e.regPort, auth)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil {
		t.Fatalf("CONNECT: %v", err)
	}
	if resp.StatusCode == 200 {
		tc := tls.Client(c, &tls.Config{ServerName: "registry.test", InsecureSkipVerify: true}) // the stand-in's certificate is httptest's
		io.WriteString(tc, "GET / HTTP/1.1\r\nHost: registry.test\r\n\r\n")
		if r, err := http.ReadResponse(bufio.NewReader(tc), nil); err != nil || r.StatusCode != 200 {
			t.Fatalf("TLS in the tunnel: %v %v", r, err)
		}
	}
	return resp.StatusCode
}

// adminClient is one connection to the admin socket.
type adminClient struct {
	c  net.Conn
	br *bufio.Reader
}

func dialAdmin(t *testing.T, path string) *adminClient {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &adminClient{c, bufio.NewReader(c)}
}

// call sends one request line and returns the reply line. A failure never quotes the request: it may hold a key.
func (a *adminClient) call(t *testing.T, req string) string {
	t.Helper()
	a.c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(a.c, req+"\n"); err != nil {
		t.Fatalf("admin: %v", err)
	}
	line, err := a.br.ReadString('\n')
	if err != nil {
		t.Fatalf("admin: %v", err)
	}
	return strings.TrimSuffix(line, "\n")
}

// rec is the audit record fields these tests read.
type rec struct {
	Type, Decision, Session, What, Code, Ptr string
	Policy                                   any    // a session_add's: its policy's name, or none
	ServerTools                              any    `json:"server_tools"` // an allow's
	Reason, Where, Socket, Owner, Of         string // an alert's, and a suppressed record's
	Status, UID, N, Suppressed               int
	Admin, Live                              bool
	TS                                       string
}

func records(t *testing.T, dir string) ([]rec, []byte) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []rec
	for _, ln := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		var r rec
		if err := json.Unmarshal(ln, &r); err != nil {
			t.Fatalf("an audit line is no JSON: %v", err)
		}
		out = append(out, r)
	}
	return out, b
}

// The admin socket (#15), through the whole binary: a gateway that starts with no session gets two at run time, lists
// them, serves one on the model API and the proxy, and revokes it, after which its key gets what an unknown key gets.
// No added key reaches the audit log, not even in a refusal's ptr: wp-1 sends a body with an unknown field named after
// wp-2's key, and the Forbid at add keeps that ptr out of the record (and out of wp-1's refusal).
func TestAdmin(t *testing.T) {
	e := newAdminEnv(t)
	var b bytes.Buffer
	if err := run([]string{"check", "-config", e.cfg}, &b); err != nil || !strings.Contains(b.String(), ", an admin socket\n") {
		t.Fatalf("check: %v %s", err, b.String())
	}
	proxy, stop := e.serve(t)
	for path, mode := range map[string]os.FileMode{e.gw: 0o660, e.admin: 0o600} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != mode {
			t.Errorf("%s: mode %v, want %v (the admin socket is 0600 whatever socket_mode is)", filepath.Base(path), st.Mode().Perm(), mode)
		}
	}
	a := dialAdmin(t, e.admin)
	if got, want := a.call(t, `{"op":"hello"}`), `{"features":["admin","body_shares","own_addrs"],"ok":true,"proto":1,"test_hosts":2,"version":"`+version+`"}`; got != want {
		t.Fatalf("hello: %s, want %s", got, want)
	}
	k1, k2 := canary.Mint(), "K"+canary.Mint()[len(canary.Prefix):][:31] // k2 fits in one JSON pointer segment
	for _, req := range []string{
		`{"op":"session.add","name":"wp-1","key":"` + k1 + `"}`,
		`{"op":"session.add","name":"wp-2","key":"` + k2 + `","canaries":[],"ttl_s":0}`,
		`{"op":"session.add","name":"wp-1","key":"` + k1 + `"}`, // the same again: acked, and no record
	} {
		if got := a.call(t, req); got != `{"ok":true}` {
			t.Fatalf("session.add: %s", got)
		}
	}
	if got := a.call(t, `{"op":"session.add","name":"wp-1","key":"`+canary.Mint()+`"}`); got != `{"error":"session wp-1: the name is taken","ok":false}` {
		t.Errorf("another key for wp-1: %s", got)
	}
	if got := a.call(t, `{"op":"session.list"}`); got != `{"ok":true,"sessions":[{"name":"wp-1"},{"name":"wp-2"}]}` {
		t.Errorf("session.list: %s", got)
	}
	if got, _ := e.post(t, k1, hi); got != 200 || e.gotKey.Load() != realKey {
		t.Fatalf("wp-1's request: %d, the real key upstream: %v", got, e.gotKey.Load() == realKey)
	}
	if got := e.connect(t, proxy, k1); got != 200 {
		t.Fatalf("wp-1's CONNECT: %d", got)
	}
	got, reply := e.post(t, k1, hi[:len(hi)-1]+`,"`+k2+`":1}`)
	if got != 400 {
		t.Errorf("wp-1's request with wp-2's key as a field: %d, want 400", got)
	}
	if strings.Contains(reply, k2) {
		t.Error("wp-1's refusal holds wp-2's key")
	}
	for req, want := range map[string]string{
		`not JSON`:                        `{"error":"bad request","ok":false}`,
		`{"op":"hello","ky":1}`:           `{"error":"bad request","ok":false}`,
		`{"op":"hello"} {"op":"hello"}`:   `{"error":"bad request","ok":false}`,
		`{"op":"session.mint"}`:           `{"error":"unknown op","ok":false}`,
		`{"op":"session.add","ttl_s":-1}`: `{"error":"ttl_s: want 0 (no expiry) to 2592000","ok":false}`,
	} {
		if got := a.call(t, req); got != want {
			t.Errorf("%s: %s, want %s", req, got, want)
		}
	}
	if got := a.call(t, `{"op":"session.revoke","name":"wp-1"}`); got != `{"ok":true}` {
		t.Fatalf("session.revoke: %s", got)
	}
	if got := a.call(t, `{"op":"session.list"}`); got != `{"ok":true,"sessions":[{"name":"wp-2"}]}` {
		t.Errorf("session.list after the revoke: %s", got)
	}
	if got, _ := e.post(t, k1, hi); got != 401 {
		t.Errorf("the revoked key's request: %d, want 401", got)
	}
	if got := e.connect(t, proxy, k1); got != 407 {
		t.Errorf("the revoked key's CONNECT: %d, want 407", got)
	}
	stop()
	recs, raw := records(t, e.dir)
	for _, k := range []string{k1, k2, realKey} {
		if bytes.Contains(raw, []byte(k)) {
			t.Error("the audit log holds a key")
		}
	}
	var adds, revokes, fields int
	var llm401, proxyAuth bool
	for _, r := range recs {
		switch {
		case r.Type == "start" && !r.Admin:
			t.Error(`the start record has no "admin": true`)
		case r.Type == "session_add" || r.Type == "session_revoke":
			if r.UID != os.Getuid() {
				t.Errorf("a %s record has uid %d, want %d", r.Type, r.UID, os.Getuid())
			}
			if r.Type == "session_add" {
				adds++
			} else {
				revokes++
			}
		case r.Type == "llm" && r.Decision == "deny" && r.What == "field":
			if fields++; r.Session != "wp-1" || r.Ptr != "" {
				t.Errorf("the field refusal's record: session %q, ptr %v, want wp-1 and no ptr", r.Session, r.Ptr != "")
			}
		case revokes > 0 && r.Type == "llm" && r.Decision == "deny" && r.Status == 401:
			llm401 = true
		case revokes > 0 && r.Type == "connect" && r.Decision == "deny" && r.Code == "proxy_auth":
			proxyAuth = true
		}
	}
	if adds != 2 || revokes != 1 || fields != 1 || !llm401 || !proxyAuth {
		t.Errorf("the audit log: %d session_add, %d session_revoke, %d field refusals, then a 401 %v and a proxy_auth %v; "+
			"want 2, 1, 1, true and true", adds, revokes, fields, llm401, proxyAuth)
	}
}

// A gateway restart loses every added session, so a key is refused until its caller adds it again, as warmpool does
// when it reconnects: that add is then a new one, with its own session_add record.
func TestAdminRestart(t *testing.T) {
	e := newAdminEnv(t)
	k := canary.Mint()
	add := `{"op":"session.add","name":"wp-1","key":"` + k + `"}`
	_, stop := e.serve(t)
	a := dialAdmin(t, e.admin)
	if got := a.call(t, add); got != `{"ok":true}` {
		t.Fatalf("session.add: %s", got)
	}
	if got, _ := e.post(t, k, hi); got != 200 {
		t.Fatalf("wp-1's request: %d", got)
	}
	stop()
	a.c.Close()
	_, stop = e.serve(t)
	if got, _ := e.post(t, k, hi); got != 401 {
		t.Fatalf("wp-1's request after a restart, before the add: %d, want 401", got)
	}
	a = dialAdmin(t, e.admin)
	if got := a.call(t, add); got != `{"ok":true}` {
		t.Fatalf("session.add after a restart: %s", got)
	}
	if got, _ := e.post(t, k, hi); got != 200 {
		t.Fatalf("wp-1's request after the add again: %d", got)
	}
	stop()
	recs, raw := records(t, e.dir)
	adds := 0
	for _, r := range recs {
		if r.Type == "session_add" && r.Session == "wp-1" {
			adds++
		}
	}
	if adds != 2 || bytes.Contains(raw, []byte(k)) {
		t.Errorf("the audit log: %d session_add records, want 2; holds the key: %v", adds, bytes.Contains(raw, []byte(k)))
	}
}

// A policy per session (#16), through the whole binary: session.add may name one of the config's policies, which then
// applies to that session's requests alone, and a session added with none gets the default. A name that is not one of
// them is refused, and the reply quotes it not. The same add with another policy, or none, is refused as a taken name;
// with the same policy it is a no-op. The session_add record names the policy, and only when there is one.
func TestAdminPolicy(t *testing.T) {
	e := newAdminEnv(t)
	cfg, err := os.ReadFile(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg = bytes.Replace(cfg, []byte(`"proxy":{`), []byte(`"policies":{"search":{"server_tools":["web_search"]}},"proxy":{`), 1)
	if err := os.WriteFile(e.cfg, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	_, stop := e.serve(t)
	a := dialAdmin(t, e.admin)
	ks, kd, unknown := canary.Mint(), canary.Mint(), canary.Mint()
	for _, c := range []struct{ name, req, want string }{
		{"wp-search with search", `{"op":"session.add","name":"wp-search","key":"` + ks + `","policy":"search"}`, `{"ok":true}`},
		{"wp-default with none", `{"op":"session.add","name":"wp-default","key":"` + kd + `"}`, `{"ok":true}`},
		{"wp-search with search again", `{"op":"session.add","name":"wp-search","key":"` + ks + `","policy":"search"}`, `{"ok":true}`},
		{"wp-search with none", `{"op":"session.add","name":"wp-search","key":"` + ks + `"}`,
			`{"error":"session wp-search: the name is taken","ok":false}`},
		{"wp-default with search", `{"op":"session.add","name":"wp-default","key":"` + kd + `","policy":"search"}`,
			`{"error":"session wp-default: the name is taken","ok":false}`},
		{"wp-x with an unknown policy", `{"op":"session.add","name":"wp-x","key":"` + canary.Mint() + `","policy":"` + unknown + `"}`,
			`{"error":"policy: want the name of one of the config's policies","ok":false}`},
	} {
		if got := a.call(t, c.req); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want) // never the request: it holds a key
		}
	}
	tool := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`
	if got, _ := e.post(t, ks, tool); got != 200 {
		t.Errorf("wp-search's web_search: %d, want 200", got)
	}
	if got, reply := e.post(t, kd, tool); got != 403 || !strings.Contains(reply, `"what":"server_tool"`) {
		t.Errorf("wp-default's web_search: %d %s, want 403 server_tool", got, reply)
	}
	if got := a.call(t, `{"op":"session.list"}`); got != `{"ok":true,"sessions":[{"name":"wp-default"},{"name":"wp-search"}]}` {
		t.Errorf("session.list: %s", got)
	}
	stop()
	recs, raw := records(t, e.dir)
	if bytes.Contains(raw, []byte(ks)) || bytes.Contains(raw, []byte(kd)) || bytes.Contains(raw, []byte(unknown)) {
		t.Error("the audit log holds a key, or the unknown policy name")
	}
	adds := map[string]any{}
	allowed := 0
	for _, r := range recs {
		switch {
		case r.Type == "session_add":
			adds[r.Session] = r.Policy
		case r.Type == "llm" && r.Decision == "allow" && r.Session == "wp-search":
			allowed++
			if fmt.Sprint(r.ServerTools) != "[web_search]" {
				t.Errorf("wp-search's allow record: server_tools %v, want [web_search]", r.ServerTools)
			}
		}
	}
	if fmt.Sprint(adds) != "map[wp-default:<nil> wp-search:search]" || allowed != 1 {
		t.Errorf("the audit log: session_add policies %v, want search for wp-search alone; %d allow records for wp-search, want 1", adds, allowed)
	}
}

// A peer whose uid is not in admin_uids, or whose uid can't be read, gets no reply: its connection closes with no
// byte back, and the next allowed peer is served. The fake decides by an atomic count of its calls, so it is set once,
// before serve, and no connection's goroutine races a swap. The peer error comes with a uid in admin_uids, so only the
// error refuses it: off Linux, peerUID fails with uid 0 for every peer, and admin_uids [0] must serve none of them.
func TestAdminPeer(t *testing.T) {
	e := newAdminEnv(t)
	var n atomic.Int32
	fakePeer(t, func(net.Conn) (uint32, error) {
		switch n.Add(1) {
		case 1:
			return uint32(os.Getuid()) + 1, nil
		case 2:
			return uint32(os.Getuid()), errors.New("no SO_PEERCRED")
		}
		return uint32(os.Getuid()), nil
	})
	e.serve(t)
	for _, who := range []string{"a uid outside admin_uids", "a peer error"} {
		c, err := net.Dial("unix", e.admin)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, `{"op":"hello"}`+"\n") // it may fail: the gateway may have closed already
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		var ne net.Error
		if len(b) != 0 || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("%s: %d reply bytes, %v; want the connection closed with none", who, len(b), err)
		}
		c.Close()
	}
	if got := dialAdmin(t, e.admin).call(t, `{"op":"hello"}`); !strings.Contains(got, `"ok":true`) {
		t.Errorf("the allowed peer after two refused ones: %s", got)
	}
}
