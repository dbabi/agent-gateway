package gateway

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/metrics"
	"github.com/dbabi/agent-gateway/internal/schema"
)

// TestMetrics: the metrics count each request to an endpoint, each refusal by its what, each stream cut after its 200
// by its alert's reason, each upstream answer by its status with the time to its head, the reply bytes the agent got,
// each wait for a body slot, and each session's requests and refusals, its cut streams too, by its name (#18). No
// label holds a key, a canary or a value the request chose: the requests put the session key, a decoy and a marker in
// the path, the query, the key header, a beta, the model and the body, and every label's value must be one of that
// label's closed set.
func TestMetrics(t *testing.T) {
	var m *metrics.Set
	e := newEnv(t, func(s *Server) {
		m = metrics.New(s.Sessions, s.Audit)
		s.Metrics = m
		s.Caps.MaxBodies = 2 // a share of 1: the session's second body at once waits for its share
	})
	const marker = "marker-0123456789abcdef" // in the vendors' grammar, so a refusal's record may name it
	read := func(resp *http.Response) (status, n int) {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, len(b)
	}
	got := map[string]int{} // the reply bytes each vendor's agent got
	for _, k := range []struct {
		path, body string
		status     int
	}{
		{"/anthropic/v1/messages", msg("hi"), 200},
		{"/anthropic/v1/messages", stream(msg("MODE:stream")), 200},
		{"/anthropic/v1/messages", stream(msg("MODE:cut-stream")), 200}, // broken upstream: the bytes before the break count
		{"/anthropic/v1/messages", msg("MODE:status-429"), 429},         // the upstream's own answer, passed on: no refusal
		{"/openai/v1/responses", openai("/openai/v1/responses", "hi"), 200},
		// cut after the 200, for a decoy and for the real key: refusals too, though no header names them
		{"/anthropic/v1/messages", stream(msg("MODE:canary-decoy-stream")), 200},
		{"/openai/v1/chat/completions", stream(openai("/openai/v1/chat/completions", "MODE:chat-content-key-stream")), 200},
	} {
		status, n := read(e.post(t, k.path, k.body, nil))
		if status != k.status {
			t.Fatalf("%s %.40s: %d, want %d", k.path, k.body, status, k.status)
		}
		got[vendorOf(k.path)] += n
	}
	for _, k := range []struct {
		path, body string
		hdr        map[string]string
		what       string
	}{
		{"/anthropic/v1/messages", msg("token " + e.decoy), nil, "canary"},
		{"/anthropic/v1/messages", strings.Replace(msg("hi"), "claude-opus-5-5", marker, 1), nil, "model"},
		{"/anthropic/v1/messages", msg("hi"), map[string]string{"Anthropic-Beta": marker}, "beta_header"},
		{"/anthropic/v1/" + e.key, msg("hi"), nil, "endpoint"},
		{"/anthropic/v1/messages?" + marker, msg("hi"), nil, "endpoint"},
		{"/anthropic/v1/messages", msg("hi"), map[string]string{"X-Api-Key": marker + "-" + marker}, "session"},
	} {
		if _, what, _ := denial(t, e.post(t, k.path, k.body, k.hdr)); what != k.what {
			t.Fatalf("refusal %s: what %q, want %q", k.what, what, k.what)
		}
	}
	// a wait for a body slot: the first body holds the session's share, all but its last byte sent, and the second waits
	b := msg("hi")
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	results := make(chan [2]int, 2)
	send := func(body io.Reader) {
		r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", body)
		r.Header.Set("X-Api-Key", e.key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			results <- [2]int{}
			return
		}
		status, n := read(resp)
		results <- [2]int{status, n}
	}
	until := func(what string, ok func() bool) {
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("after 5 s: %s", what)
			}
		}
	}
	go send(pr)
	pw.Write([]byte(b[:len(b)-1]))
	until("the first body holds no body slot", func() bool { return len(e.server.bodies) == 1 })
	go send(strings.NewReader(b))
	// s1's twelfth request: the 7 above, the 3 refusals of s1, and these two
	until("the second request has not come", func() bool {
		return strings.Contains(string(m.Text()), `agent_gateway_session_requests_total{session="s1"} 12`+"\n")
	})
	time.Sleep(100 * time.Millisecond) // it waits for the share now
	pw.Write([]byte(b[len(b)-1:]))
	pw.Close()
	for range 2 {
		r := <-results
		if r[0] != 200 {
			t.Errorf("a request that waited for a body slot, or held one: %d", r[0])
		}
		got["anthropic"] += r[1]
	}
	text := string(m.Text())
	for _, v := range []string{e.key, e.decoy, realAnthropic, realOpenAI, marker} {
		if strings.Contains(text, v) {
			t.Fatalf("the metrics hold a key, a canary or a value the request chose (%d bytes)", len(v))
		}
	}
	if e.server.Audit.Holds(text) {
		t.Fatal("the audit log's check finds a forbidden value in the metrics")
	}
	t.Logf("the metrics:\n%s", text)
	for _, want := range []string{
		`agent_gateway_requests_total{vendor="anthropic",endpoint="/v1/messages"} 11`, // the 404s are refusals, not requests
		`agent_gateway_requests_total{vendor="openai",endpoint="/v1/chat/completions"} 1`,
		`agent_gateway_requests_total{vendor="openai",endpoint="/v1/responses"} 1`,
		`agent_gateway_denials_total{vendor="anthropic",what="beta_header"} 1`,
		`agent_gateway_denials_total{vendor="anthropic",what="canary"} 1`,
		`agent_gateway_denials_total{vendor="anthropic",what="canary_reply"} 1`,
		`agent_gateway_denials_total{vendor="anthropic",what="endpoint"} 2`,
		`agent_gateway_denials_total{vendor="anthropic",what="model"} 1`,
		`agent_gateway_denials_total{vendor="anthropic",what="session"} 1`,
		`agent_gateway_denials_total{vendor="openai",what="reflect"} 1`,
		`agent_gateway_upstream_seconds_count{vendor="anthropic",status="200"} 6`,
		`agent_gateway_upstream_seconds_count{vendor="anthropic",status="429"} 1`,
		`agent_gateway_upstream_seconds_count{vendor="openai",status="200"} 2`,
		fmt.Sprintf(`agent_gateway_reply_bytes_total{vendor="anthropic"} %d`, got["anthropic"]),
		fmt.Sprintf(`agent_gateway_reply_bytes_total{vendor="openai"} %d`, got["openai"]),
		`agent_gateway_slot_wait_seconds_count{slot="share"} 1`,
		`agent_gateway_session_requests_total{session="s1"} 12`,
		`agent_gateway_session_denials_total{session="s1"} 5`, // the 2 cuts; the 401 and the 404s are no session's
		`agent_gateway_session_tunnels_total{session="s1"} 0`,
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("the metrics have no %s", want)
		}
	}
	paths := map[string]bool{}
	for _, ep := range schema.Endpoints {
		paths[ep.Path] = true
	}
	word := regexp.MustCompile(`^[a-z_]{1,32}$`).MatchString
	closed := map[string]func(string) bool{
		"vendor":   func(v string) bool { return v == "anthropic" || v == "openai" },
		"endpoint": func(v string) bool { return paths[v] },
		"what":     word,
		"status":   regexp.MustCompile(`^[1-5][0-9]{2}$`).MatchString,
		"slot":     func(v string) bool { return v == "share" || v == "body" },
		"le":       regexp.MustCompile(`^(\+Inf|[0-9]+(\.[0-9]+)?)$`).MatchString,
		"code":     word,
		"session":  func(v string) bool { return v == "s1" },
	}
	pair := regexp.MustCompile(`([a-z_]+)="((?:[^"\\]|\\.)*)"`)
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		for _, p := range pair.FindAllStringSubmatch(l, -1) {
			if ok := closed[p[1]]; ok == nil || !ok(p[2]) {
				t.Errorf("a %s label holds a value outside its closed set (%d bytes)", p[1], len(p[2]))
			}
		}
	}
}
