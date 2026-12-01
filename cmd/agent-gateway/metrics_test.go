package main

import (
	"context"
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

// The metrics through the whole binary (#18): metrics_listen serves a Unix socket, at socket_mode, and a loopback port.
// Each answers GET /metrics in Prometheus's text format, with the request the gateway served counted, by session too,
// and with no key in it; any other path gets 404.
func TestServeMetrics(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "agent-gateway-test-") // a Unix socket path must stay under 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"hi"}]}`)
	}))
	defer up.Close()
	key := canary.Mint()
	gwSock, metricsSock := filepath.Join(dir, "gw.sock"), filepath.Join(dir, "metrics.sock")
	cfg := fmt.Sprintf(`{"listen":["unix:%s"],"metrics_listen":["unix:%s","127.0.0.1:0"],"audit_log":"%s/audit.jsonl",
		"upstreams":{"anthropic":{"base_url":"http://upstream.test:%d","key_env":"AGW_TEST_KEY"}},
		"unsafe_test_hosts":{"upstream.test":["127.0.0.1"]},"sessions":[{"name":"s1","key":"%s"}]}`,
		gwSock, metricsSock, dir, up.Listener.Addr().(*net.TCPAddr).Port, key)
	p := filepath.Join(dir, "gw.json")
	os.WriteFile(p, []byte(cfg), 0o600)
	c, err := config.Load(p, func(string) string { return realKey })
	if err != nil {
		t.Fatal(err)
	}
	var tcp string
	ready := make(chan struct{}, 3)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, c, func(n string, ln net.Listener) {
			if n == "tcp" {
				tcp = ln.Addr().String()
			}
			ready <- struct{}{}
		})
	}()
	for range 3 {
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("serve: %v", err)
		}
	}
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("serve did not stop")
		}
	}()
	over := func(path string) *http.Client {
		return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", path)
		}}}
	}
	r, _ := http.NewRequest("POST", "http://gw/anthropic/v1/messages",
		strings.NewReader(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`))
	r.Header.Set("X-Api-Key", key)
	resp, err := over(gwSock).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("a request over the socket: %d", resp.StatusCode)
	}
	if st, err := os.Stat(metricsSock); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the metrics socket's mode: %v, want socket_mode's default 0600", err)
	}
	for _, k := range []struct {
		name   string
		client *http.Client
		base   string
	}{{"the metrics socket", over(metricsSock), "http://metrics"}, {"the metrics port", http.DefaultClient, "http://" + tcp}} {
		resp, err := k.client.Get(k.base + "/metrics")
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		text := string(b)
		if strings.Contains(text, key) || strings.Contains(text, realKey) {
			t.Fatalf("%s: the metrics hold a key", k.name)
		}
		t.Logf("%s: %d %s\n%s", k.name, resp.StatusCode, resp.Header.Get("Content-Type"), text)
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
			t.Errorf("%s: %d %q", k.name, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		for _, want := range []string{`agent_gateway_requests_total{vendor="anthropic",endpoint="/v1/messages"} 1`,
			`agent_gateway_upstream_seconds_count{vendor="anthropic",status="200"} 1`,
			`agent_gateway_session_requests_total{session="s1"} 1`, "agent_gateway_tunnels_open 0"} {
			if !strings.Contains(text, want+"\n") {
				t.Errorf("%s: no %s", k.name, want)
			}
		}
		resp, err = k.client.Get(k.base + "/anthropic/v1/messages")
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s: GET /anthropic/v1/messages: %d, want 404", k.name, resp.StatusCode)
		}
	}
}
