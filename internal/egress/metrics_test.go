package egress

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/metrics"
)

// TestProxyMetrics: the proxy counts its refusals by code, the tunnels open now, and each session's tunnels by its name
// (#18). No label holds a key or a value the CONNECT chose: the refusals put a wrong key, and a marker in the host and
// in the TLS server name.
func TestProxyMetrics(t *testing.T) {
	var m *metrics.Set
	h := newHarness(t, func(p *Proxy) { m = metrics.New(p.Sessions, p.Audit); p.Metrics = m })
	has := func(line string) bool { return strings.Contains(string(m.Text()), line+"\n") }
	until := func(line string) {
		for deadline := time.Now().Add(5 * time.Second); !has(line); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("after 5 s, the metrics have no %s:\n%s", line, m.Text())
			}
		}
	}
	resp, c, br := h.connect(t, "pub.example:443", basic(h.key))
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %d", resp.StatusCode)
	}
	if !has("agent_gateway_tunnels_open 1") { // counted before its 200
		t.Errorf("a tunnel is open, and the metrics say:\n%s", m.Text())
	}
	hello := record(sni("pub.example"))
	c.Write(hello)
	if _, err := io.ReadFull(br, make([]byte, len(hello))); err != nil {
		t.Fatalf("the echo: %v", err)
	}
	c.Close()
	until("agent_gateway_tunnels_open 0")
	const marker = "marker-0123456789abcdef"
	for _, k := range []struct {
		target, auth string
		status       int
		first        []byte
	}{
		{"pub.example:443", "", 407, nil},
		{"pub.example:443", basic(marker + "-" + marker), 407, nil},
		{marker + ".example:443", basic(h.key), 403, nil},
		{"api.anthropic.com:443", basic(h.key), 403, nil},
		{"pub.example:443", basic(h.key), 200, record(sni(marker + ".example"))}, // then refused in the tunnel
	} {
		resp, c, _ := h.connect(t, k.target, k.auth, k.first...)
		c.Close()
		if resp.StatusCode != k.status {
			t.Errorf("CONNECT %s: %d, want %d", k.target, resp.StatusCode, k.status)
		}
	}
	until(`agent_gateway_proxy_denials_total{code="sni_mismatch"} 1`)
	until("agent_gateway_tunnels_open 0")
	text := string(m.Text())
	if strings.Contains(text, h.key) || strings.Contains(text, marker) || h.p.Audit.Holds(text) {
		t.Fatal("the metrics hold a key or a value the CONNECT chose")
	}
	t.Logf("the metrics:\n%s", text)
	for _, want := range []string{
		`agent_gateway_proxy_denials_total{code="llm_vendor"} 1`,
		`agent_gateway_proxy_denials_total{code="not_allowlisted"} 1`,
		`agent_gateway_proxy_denials_total{code="proxy_auth"} 2`,
		`agent_gateway_session_tunnels_total{session="s1"} 2`, // each CONNECT answered 200, the one refused in its tunnel too
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("the metrics have no %s", want)
		}
	}
}
