package metrics

import (
	"bytes"
	"fmt"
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
// value the audit log forbids is left out, with a log line that names no value: a name that holds it, one that holds
// it only as the text writes it, where a line feed is a backslash and an n, and one that holds it only as it is, since
// that n would come between its parts. A nil Set counts nothing.
func TestText(t *testing.T) {
	k1, k2, k3, k4, k5 := canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint()
	st, err := session.NewStore([]session.Session{{Name: "s1", Key: k1}, {Name: "q\"a\\b\nc", Key: k2}, {Name: "x-" + k1, Key: k3},
		{Name: strings.Replace(k1, "n", "\n", 1), Key: k4},         // k1 with its first n a line feed: k1 once escaped
		{Name: strings.Replace(k1, "n", "n\n", 1), Key: k5}}, 1, 1) // k1 with a line feed after its first n: k1 as it is
	if err != nil {
		t.Fatal(err)
	}
	al := audit.New(io.Discard)
	al.Forbid(k1, k2, k3, k4, k5)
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
	for _, k := range []string{k1, k2, k3, k4, k5} {
		if strings.Contains(text, k) || strings.Contains(stderr.String(), k) {
			t.Fatal("the text or its log line holds a session's key")
		}
	}
	if al.Holds(text) {
		t.Fatal("the audit log's check finds a forbidden value in the text")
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
	if !strings.Contains(stderr.String(), "metrics: sessions left out, since each one's name holds a secret value: 3") {
		t.Errorf("no log line for the three sessions whose names hold a key: %q", stderr.String())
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

// stall is a writer whose Write tells in it has begun, then waits for out to close: an audit Write in it holds the
// log's lock until then.
type stall struct{ in, out chan struct{} }

func (w stall) Write(p []byte) (int, error) {
	w.in <- struct{}{}
	<-w.out
	return len(p), nil
}

// A scrape checks a session's name against the audit log at its first scrape and after each change to the forbidden
// values, not at every scrape (#18). The check takes the log's lock, which every request's records wait on, and costs
// a scan of every forbidden value for each name, so a loop of scrapes, which need no key, slowed every request. Here a
// scrape returns while a record's write holds that lock, and a value forbidden or freed after a scrape counts at the
// next one.
func TestTextChecksNamesOnce(t *testing.T) {
	later := canary.Mint() // a value forbidden only after the first scrape
	st, err := session.NewStore([]session.Session{{Name: "s1", Key: canary.Mint()}, {Name: "x-" + later, Key: canary.Mint()}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	w := stall{make(chan struct{}, 1), make(chan struct{})}
	al := audit.New(w)
	for _, s := range st.All() {
		al.Forbid(s.Secrets()...)
	}
	m := New(st, al)
	listed := func() bool { return strings.Contains(string(m.Text()), `{session="x-`) }
	if !listed() {
		t.Fatal("a session whose name holds no forbidden value is left out")
	}
	al.Forbid(later)
	if listed() {
		t.Fatal("a session whose name holds a value forbidden since the last scrape is listed")
	}
	go al.Write(map[string]any{"type": "llm_end"})
	<-w.in // the write holds the log's lock
	done := make(chan bool, 1)
	go func() { done <- listed() }()
	select {
	case l := <-done:
		if l {
			t.Error("with the forbidden values unchanged, a session whose name holds one is listed")
		}
	case <-time.After(2 * time.Second):
		t.Error("with the forbidden values unchanged, a scrape waited 2 s for the audit log's lock")
	}
	close(w.out)
	al.Unforbid(later)
	if !listed() {
		t.Error("a session whose name holds a value freed since the last scrape is still left out")
	}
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

// BenchmarkText is a scrape with 64 live sessions and 128 tombs (session.MaxTombs), each with a key and a canary, all
// forbidden in the audit log, as warmpool's egress may run.
func BenchmarkText(b *testing.B) {
	st, err := session.NewStore(nil, 1, 1)
	if err != nil {
		b.Fatal(err)
	}
	al := audit.New(io.Discard)
	for i := range 64 + session.MaxTombs {
		s := session.Session{Name: fmt.Sprintf("warmpool-%04d", i), Key: canary.Mint(), Canaries: []string{canary.Mint()}}
		if _, err := st.Add(s, 0); err != nil {
			b.Fatal(err)
		}
		al.Forbid(s.Secrets()...)
		if i >= 64 {
			st.Revoke(s.Name)
		}
	}
	m := New(st, al)
	for b.Loop() {
		m.Text()
	}
}
