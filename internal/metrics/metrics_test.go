package metrics

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/session"
)

// sample is a line of the text exposition format that is no comment: a name, its labels, each value escaped, and a
// value.
var sample = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*` +
	`(\{[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*"(?:,[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*")*\})?` +
	` (?:-?[0-9]+(?:\.[0-9]+)?|\+Inf)$`)

// TestText: the text is Prometheus's exposition format, version 0.0.4 (#18). Each family has its HELP and TYPE lines
// before its samples, which are sorted by their labels. A histogram's bucket counts every observation up to its le,
// that le included, in increasing le, and +Inf counts them all, as _count does. A label value has its backslash, double
// quote and line feed escaped. Each live session has its three counts, by its name, and a session whose name holds a
// value the audit log forbids is left out, with a log line that names no value. A nil Set counts nothing.
func TestText(t *testing.T) {
	k1, k2, k3 := canary.Mint(), canary.Mint(), canary.Mint()
	st, err := session.NewStore([]session.Session{{Name: "s1", Key: k1}, {Name: "q\"a\\b\nc", Key: k2}, {Name: "x-" + k1, Key: k3}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	al := audit.New(io.Discard)
	al.Forbid(k1, k2, k3)
	var stderr bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&stderr)
	t.Cleanup(func() { log.SetOutput(prev) })
	m := New(st, al)
	m.Request("openai", "/v1/responses")
	m.Request("anthropic", "/v1/messages")
	m.Request("anthropic", "/v1/messages")
	m.Denial("anthropic", "canary")
	for _, v := range []float64{0.25, 0.5, 400} { // two on a bound, which counts in that bound's bucket, and one past every bound
		m.observe(upstream, v, "anthropic", "200")
	}
	m.Upstream("openai", 503, time.Now().Add(-90*time.Second))
	m.ReplyBytes("anthropic", 1234)
	m.ReplyBytes("anthropic", 1)
	m.SlotWait("share", time.Now().Add(-time.Second))
	m.ProxyDenial("proxy_auth")
	m.Tunnel(1)
	m.Tunnel(1)
	m.Tunnel(-1)
	c := st.Find(k1).Counts()
	c.Requests.Add(3)
	c.Denials.Add(2)
	c.Tunnels.Add(1)
	text := string(m.Text())
	for _, k := range []string{k1, k2, k3} {
		if strings.Contains(text, k) || strings.Contains(stderr.String(), k) {
			t.Fatal("the text or its log line holds a session's key")
		}
	}
	t.Logf("the text:\n%s", text)
	for _, want := range []string{
		"# TYPE agent_gateway_requests_total counter\n" +
			`agent_gateway_requests_total{vendor="anthropic",endpoint="/v1/messages"} 2` + "\n" +
			`agent_gateway_requests_total{vendor="openai",endpoint="/v1/responses"} 1` + "\n",
		"# TYPE agent_gateway_denials_total counter\n" + `agent_gateway_denials_total{vendor="anthropic",what="canary"} 1` + "\n",
		"# TYPE agent_gateway_upstream_seconds histogram\n" +
			`agent_gateway_upstream_seconds_bucket{vendor="anthropic",status="200",le="0.005"} 0` + "\n",
		`agent_gateway_upstream_seconds_bucket{vendor="anthropic",status="200",le="0.1"} 0` + "\n" +
			`agent_gateway_upstream_seconds_bucket{vendor="anthropic",status="200",le="0.25"} 1` + "\n" +
			`agent_gateway_upstream_seconds_bucket{vendor="anthropic",status="200",le="0.5"} 2` + "\n" +
			`agent_gateway_upstream_seconds_bucket{vendor="anthropic",status="200",le="1"} 2` + "\n",
		`agent_gateway_upstream_seconds_bucket{vendor="anthropic",status="200",le="300"} 2` + "\n" +
			`agent_gateway_upstream_seconds_bucket{vendor="anthropic",status="200",le="+Inf"} 3` + "\n" +
			`agent_gateway_upstream_seconds_sum{vendor="anthropic",status="200"} 400.75` + "\n" +
			`agent_gateway_upstream_seconds_count{vendor="anthropic",status="200"} 3` + "\n" +
			`agent_gateway_upstream_seconds_bucket{vendor="openai",status="503",le="0.005"} 0` + "\n",
		`agent_gateway_upstream_seconds_bucket{vendor="openai",status="503",le="60"} 0` + "\n" +
			`agent_gateway_upstream_seconds_bucket{vendor="openai",status="503",le="120"} 1` + "\n",
		`agent_gateway_upstream_seconds_count{vendor="openai",status="503"} 1` + "\n",
		"# TYPE agent_gateway_reply_bytes_total counter\n" + `agent_gateway_reply_bytes_total{vendor="anthropic"} 1235` + "\n",
		"# TYPE agent_gateway_slot_wait_seconds histogram\n",
		`agent_gateway_slot_wait_seconds_bucket{slot="share",le="1"} 0` + "\n" +
			`agent_gateway_slot_wait_seconds_bucket{slot="share",le="2.5"} 1` + "\n",
		`agent_gateway_slot_wait_seconds_count{slot="share"} 1` + "\n",
		"# TYPE agent_gateway_proxy_denials_total counter\n" + `agent_gateway_proxy_denials_total{code="proxy_auth"} 1` + "\n",
		"# TYPE agent_gateway_tunnels_open gauge\nagent_gateway_tunnels_open 1\n",
		"# TYPE agent_gateway_session_requests_total counter\n" +
			`agent_gateway_session_requests_total{session="q\"a\\b\nc"} 0` + "\n" +
			`agent_gateway_session_requests_total{session="s1"} 3` + "\n",
		`agent_gateway_session_denials_total{session="s1"} 2` + "\n",
		"# TYPE agent_gateway_session_tunnels_total counter\n" +
			`agent_gateway_session_tunnels_total{session="q\"a\\b\nc"} 0` + "\n" +
			`agent_gateway_session_tunnels_total{session="s1"} 1` + "\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text has no\n%s", want)
		}
	}
	if !strings.Contains(stderr.String(), "metrics: sessions left out, since each one's name holds a secret value: 1") {
		t.Errorf("no log line for the session whose name holds a key: %q", stderr.String())
	}
	// the format: a TYPE line once a family, before its samples, and every other line a HELP line or a sample
	typ := map[string]string{}
	for _, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if f, ok := strings.CutPrefix(l, "# TYPE "); ok {
			name, kind, _ := strings.Cut(f, " ")
			if typ[name] != "" || !slices.Contains([]string{"counter", "gauge", "histogram"}, kind) {
				t.Errorf("a second TYPE line, or an unknown type: %q", l)
			}
			typ[name] = kind
			continue
		}
		if strings.HasPrefix(l, "# HELP ") {
			continue
		}
		if !sample.MatchString(l) {
			t.Errorf("not a sample line: %q", l)
			continue
		}
		name := l[:strings.IndexAny(l, "{ ")]
		base := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, "_bucket"), "_sum"), "_count")
		if typ[name] == "" && typ[base] != "histogram" {
			t.Errorf("a sample before its family's TYPE line: %q", l)
		}
	}
	var none *Set // a Server or a Proxy with no metrics
	none.Request("anthropic", "/v1/messages")
	none.Denial("anthropic", "canary")
	none.Upstream("anthropic", 200, time.Now())
	none.ReplyBytes("anthropic", 1)
	none.SlotWait("body", time.Now())
	none.ProxyDenial("proxy_auth")
	none.Tunnel(1)
}

// ServeHTTP answers GET /metrics with the text and its type, and anything else with 404.
func TestServeHTTP(t *testing.T) {
	st, err := session.NewStore([]session.Session{{Name: "s1", Key: canary.Mint()}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	m := New(st, audit.New(io.Discard))
	m.Request("anthropic", "/v1/messages")
	srv := httptest.NewServer(m)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" || !bytes.Equal(b, m.Text()) {
		t.Errorf("GET /metrics: %d %q\n%s", resp.StatusCode, resp.Header.Get("Content-Type"), b)
	}
	for _, r := range []struct{ method, path string }{{"GET", "/"}, {"GET", "/metrics/x"}, {"POST", "/metrics"}} {
		req, _ := http.NewRequest(r.method, srv.URL+r.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s %s: %d, want 404", r.method, r.path, resp.StatusCode)
		}
	}
}
