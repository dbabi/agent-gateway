package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/config"
)

// hello lists deny_bounds (#97) only when the session sockets' records are bounded and so is the log: with
// session_dir and audit_max_bytes both. session_sockets comes with session_dir alone.
func TestHelloFeatures(t *testing.T) {
	for _, tc := range []struct {
		edit string
		want []string
	}{
		{``, []string{"admin", "body_shares", "own_addrs"}},
		{`"audit_max_bytes":1048576,"audit_keep":1,`, []string{"admin", "body_shares", "own_addrs"}},
		{`"session_dir":"/tmp/s","relay_uids":[0],`, []string{"admin", "body_shares", "own_addrs", "session_sockets"}},
		{`"session_dir":"/tmp/s","relay_uids":[0],"audit_max_bytes":1048576,"audit_keep":1,`,
			[]string{"admin", "body_shares", "own_addrs", "session_sockets", "deny_bounds"}},
	} {
		c, err := config.Parse([]byte(`{"admin_listen":"unix:/tmp/admin.sock","admin_uids":[0],`+tc.edit+`"audit_log":"/tmp/a"}`),
			func(string) string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		if got := newAdmin(c, nil).hello["features"].([]string); !slices.Equal(got, tc.want) {
			t.Errorf("%s: features %v, want %v", tc.edit, got, tc.want)
		}
	}
}

// lockedBuf is the process log while a test reads it.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// Deny bounds (#97), through the whole binary. Eight clients flood wp-alpha's gw.sock and proxy.sock for 5 s with no
// key, then for 5 s with wp-bravo's key, one request per connection. Its refusals write denyBurst records, and DENY
// lines, then one a second; its wrong_session alerts, apart, denyBurst and then one a second, so the 401s before them
// hide none; and each second with refusals past either quota has a suppressed record that counts them.
// Every refusal is in a record or a count. Meanwhile wp-alpha's own key gets 200 on gw.sock, and a tunnel on
// proxy.sock, each within 1 s.
func TestSessionDenyBounds(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-") // a Unix socket path must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	stderr := &lockedBuf{}
	prev := log.Writer()
	log.SetOutput(stderr)
	t.Cleanup(func() { log.SetOutput(prev) })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
	}))
	t.Cleanup(up.Close)
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "registry") }))
	t.Cleanup(reg.Close)
	regPort := reg.Listener.Addr().(*net.TCPAddr).Port
	uid := uint32(os.Getuid())
	fakePeer(t, func(net.Conn) (uint32, error) { return uid, nil })
	sdir := filepath.Join(dir, "s")
	c, err := config.Parse([]byte(fmt.Sprintf(`{"admin_listen":"unix:%s/admin.sock","admin_uids":[%d],"session_dir":"%s","relay_uids":[%d],
		"audit_log":"%s/audit.jsonl","audit_max_bytes":67108864,"audit_keep":8,
		"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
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
	a := dialAdmin(t, filepath.Join(dir, "admin.sock"))
	if got, want := a.call(t, `{"op":"hello"}`), `"features":["admin","body_shares","own_addrs","session_sockets","deny_bounds"]`; !strings.Contains(got, want) {
		t.Errorf("hello: %s, want %s", got, want)
	}
	ka, kb := canary.Mint(), canary.Mint()
	for _, add := range []string{`{"op":"session.add","name":"wp-alpha","key":"` + ka + `"}`, `{"op":"session.add","name":"wp-bravo","key":"` + kb + `"}`} {
		if got := a.call(t, add); got != `{"ok":true}` {
			t.Fatalf("session.add: %s", got)
		}
	}
	gwSock, proxySock := filepath.Join(sdir, "wp-alpha", "gw.sock"), filepath.Join(sdir, "wp-alpha", "proxy.sock")
	// once makes one request on a new connection and returns its status
	once := func(path, req string) (int, error) {
		conn, err := net.Dial("unix", path)
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, req); err != nil {
			return 0, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: strings.Fields(req)[0]})
		if err != nil {
			return 0, err
		}
		return resp.StatusCode, nil
	}
	served := func() (time.Duration, error) { // wp-alpha's own key: a model request, then a tunnel
		t0 := time.Now()
		r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages", strings.NewReader(hi))
		r.Header.Set("X-Api-Key", ka)
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", gwSock)
			}}}
		resp, err := cl.Do(r)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return 0, fmt.Errorf("its model request: %d", resp.StatusCode)
		}
		pc, err := net.Dial("unix", proxySock)
		if err != nil {
			return 0, err
		}
		defer pc.Close()
		pc.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(pc, "CONNECT registry.test:%d HTTP/1.1\r\nHost: registry.test\r\nProxy-Authorization: Basic %s\r\n\r\n", regPort,
			base64.StdEncoding.EncodeToString([]byte("x:"+ka)))
		if resp, err := http.ReadResponse(bufio.NewReader(pc), &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
			return 0, fmt.Errorf("its CONNECT: %v %v", resp, err)
		}
		tc := tls.Client(pc, &tls.Config{ServerName: "registry.test", InsecureSkipVerify: true}) // httptest's certificate
		io.WriteString(tc, "GET / HTTP/1.1\r\nHost: registry.test\r\n\r\n")
		if resp, err := http.ReadResponse(bufio.NewReader(tc), nil); err != nil || resp.StatusCode != 200 {
			return 0, fmt.Errorf("TLS in its tunnel: %v %v", resp, err)
		}
		return time.Since(t0), nil
	}
	refused := map[string]int64{}
	var slowest time.Duration
	for _, phase := range []struct {
		name, gwAuth, proxyAuth string
		gwStatus, proxyStatus   int
	}{
		{"no key", "", "", 401, 407},
		{"wp-bravo's key", "Authorization: Bearer " + kb + "\r\n",
			"Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+kb)) + "\r\n", 403, 403},
	} {
		gwReq := "GET /openai/v1/models HTTP/1.1\r\nHost: gw\r\n" + phase.gwAuth + "\r\n"
		proxyReq := fmt.Sprintf("CONNECT registry.test:%d HTTP/1.1\r\nHost: registry.test\r\n%s\r\n", regPort, phase.proxyAuth)
		var n, odd atomic.Int64
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 8 {
			path, req, want := gwSock, gwReq, phase.gwStatus
			if i%2 == 1 {
				path, req, want = proxySock, proxyReq, phase.proxyStatus
			}
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					if status, err := once(path, req); err != nil || status != want {
						odd.Add(1)
					} else {
						n.Add(1)
					}
				}
			})
		}
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
			took, err := served()
			if err != nil {
				t.Errorf("%s flood: wp-alpha's own key: %v", phase.name, err)
				continue
			}
			slowest = max(slowest, took)
		}
		close(stop)
		wg.Wait()
		refused[phase.name] = n.Load()
		t.Logf("%s: %d refusals in 5 s, %d other outcomes", phase.name, n.Load(), odd.Load())
		if odd.Load() != 0 {
			t.Errorf("%s flood: %d requests got no refusal, or another one", phase.name, odd.Load())
		}
	}
	t.Logf("wp-alpha's own key during the floods: served in at most %v", slowest.Round(time.Millisecond))
	if slowest > time.Second {
		t.Errorf("wp-alpha's own key during the floods took up to %v, want at most 1 s", slowest)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
	recs, raw := records(t, dir)
	var denies, alerts, global, gwDenies int
	var counted [2]int // refusals, then alerts, past their quotas
	var supTimes [2][]time.Time
	for _, r := range recs {
		switch {
		case r.Decision == "deny" && r.Socket == "wp-alpha":
			if denies++; r.Type == "llm" {
				gwDenies++
			}
		case r.Type == "alert" && r.Socket == "wp-alpha":
			alerts++
		case r.Type == "suppressed" && r.Socket == "wp-alpha":
			i := 0
			if r.Reason == "wrong_session" {
				i = 1
			}
			counted[i] += r.N
			ts, _ := time.Parse(time.RFC3339Nano, r.TS)
			supTimes[i] = append(supTimes[i], ts)
		case r.Suppressed > 0:
			global++
		}
	}
	gaps := [2]time.Duration{}
	for i, ts := range supTimes {
		for j := 1; j < len(ts); j++ {
			gaps[i] = max(gaps[i], ts[j].Sub(ts[j-1]))
		}
	}
	lines := strings.Count(stderr.String(), "DENY gw_")
	alertLines := strings.Count(stderr.String(), "ALERT gw_") + strings.Count(stderr.String(), "ALERT proxy: wrong_session")
	t.Logf("the audit log: %d deny records (%d of gw.sock, with %d DENY lines), %d suppressed records counting %d more, at most "+
		"%v apart; %d alerts (%d ALERT lines), %d suppressed records counting %d more, at most %v apart; %d bytes in all",
		denies, gwDenies, lines, len(supTimes[0]), counted[0], gaps[0].Round(time.Millisecond), alerts, alertLines, len(supTimes[1]),
		counted[1], gaps[1].Round(time.Millisecond), len(raw))
	total := refused["no key"] + refused["wp-bravo's key"]
	if int64(denies+counted[0]) != total || int64(alerts+counted[1]) != refused["wp-bravo's key"] {
		t.Errorf("%d refusals, %d of them wrong_session: %d deny records plus %d counted, %d alerts plus %d counted; want every one",
			total, refused["wp-bravo's key"], denies, counted[0], alerts, counted[1])
	}
	// about one a second, with room for a slow timer on a busy host
	if denies < denyBurst+8 || denies > denyBurst+11 || len(supTimes[0]) < 8 || len(supTimes[0]) > 12 || lines != gwDenies {
		t.Errorf("10 s of refusals: %d deny records, %d suppressed records and %d DENY lines for %d gw.sock records; want %d to %d, "+
			"8 to 12, and one a record", denies, len(supTimes[0]), lines, gwDenies, denyBurst+8, denyBurst+11)
	}
	if alerts < denyBurst+3 || alerts > denyBurst+6 || len(supTimes[1]) < 3 || len(supTimes[1]) > 7 || alertLines != alerts {
		t.Errorf("5 s of wrong_session after 5 s of 401s: %d alerts, %d suppressed records, %d ALERT lines; want %d to %d, 3 to 7, "+
			"and one an alert", alerts, len(supTimes[1]), alertLines, denyBurst+3, denyBurst+6)
	}
	if gaps[0] > 2500*time.Millisecond || gaps[1] > 2500*time.Millisecond || global != 0 {
		t.Errorf("suppressed records at most %v and %v apart, want one each second with refusals past the quota; %d of the shared "+
			"listeners' suppressed records, want none", gaps[0], gaps[1], global)
	}
	for _, k := range []string{ka, kb, realKey} {
		if bytes.Contains(raw, []byte(k)) {
			t.Error("the audit log holds a key")
		}
	}
}
