package main

import (
	"bytes"
	"context"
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

// SIGHUP reopens the audit log (#19), as logrotate's postrotate asks once it has moved the file: the records before the
// SIGHUP stay in the moved file, and the ones after it go to a new file at audit_log's path: the reload's record, which
// the same SIGHUP makes, a request's, and the stop record.
func TestHangupReopensAuditLog(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-") // a Unix socket path must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	hup := make(chan os.Signal, 1) // a SIGHUP must not end the test binary, whether or not serve takes it
	signal.Notify(hup, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(hup) })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
	}))
	t.Cleanup(up.Close)
	t.Setenv("AGW_TEST_KEY", realKey)
	sock, logPath, key := filepath.Join(dir, "gw.sock"), filepath.Join(dir, "audit.jsonl"), canary.Mint()
	p := filepath.Join(dir, "gw.json")
	if err := os.WriteFile(p, fmt.Appendf(nil, `{"listen":["unix:%s"],"audit_log":"%s",
		"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
		"unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},"sessions":[{"name":"s1","key":"%s"}]}`,
		sock, logPath, up.Listener.Addr().(*net.TCPAddr).Port, key), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p, os.Getenv)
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
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("serve did not stop")
		}
	}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", sock)
		}}}
	post := func(model string) {
		t.Helper()
		r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages",
			strings.NewReader(`{"model":"`+model+`","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`))
		r.Header.Set("X-Api-Key", key)
		resp, err := cl.Do(r)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("POST %s: %d", model, resp.StatusCode)
		}
	}
	post("claude-opus-5-5")
	moved := logPath + ".1"
	if err := os.Rename(logPath, moved); err != nil { // as logrotate does, before its postrotate sends SIGHUP
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	for t0 := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(logPath); err == nil {
			break
		}
		if time.Since(t0) > 5*time.Second {
			stop()
			old, _ := os.ReadFile(moved)
			t.Fatalf("5 s after SIGHUP there is no file at audit_log's path: the gateway still writes the moved one, which "+
				"now holds %d records", bytes.Count(old, []byte("\n")))
		}
	}
	post("claude-sonnet-4-6")
	stop()
	old, err := os.ReadFile(moved)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file    string
		b       []byte
		in, out []string
	}{
		{"the moved file", old, []string{`"type":"start"`, `"model":"claude-opus-5-5"`},
			[]string{`"type":"reload"`, `"model":"claude-sonnet-4-6"`, `"type":"stop"`}},
		{"the new file", cur, []string{`"type":"reload"`, `"model":"claude-sonnet-4-6"`, `"type":"stop"`},
			[]string{`"type":"start"`, `"model":"claude-opus-5-5"`}},
	} {
		for _, s := range tc.in {
			if !bytes.Contains(tc.b, []byte(s)) {
				t.Errorf("%s has no %s", tc.file, s)
			}
		}
		for _, s := range tc.out {
			if bytes.Contains(tc.b, []byte(s)) {
				t.Errorf("%s has %s", tc.file, s)
			}
		}
	}
	if st, err := os.Stat(logPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the new file: %v %v, want mode 0600", st.Mode(), err)
	}
	// the records are one hash chain across the reopen (#20)
	var out bytes.Buffer
	if err := run([]string{"audit", "verify", moved, logPath}, &out); err != nil || !strings.HasPrefix(out.String(), "audit verify: ok: ") {
		t.Errorf("audit verify of the moved file and the new one: %v %q", err, out.String())
	}
}
