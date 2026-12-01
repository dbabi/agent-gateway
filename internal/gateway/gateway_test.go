package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf16"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/schema"
	"github.com/dbabi/agent-gateway/internal/session"
)

const (
	realAnthropic = "sk-ant-api03-REALfakeANTHROPICkey0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-0123AA"
	realOpenAI    = "sk-proj-REALfakeOPENAIkey0123456789abcdefghijklmnopqrstuvwxyz"
)

// seen is what the stand-in upstream got.
type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
}

func (s *seen) last() (*http.Request, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		return nil, nil
	}
	return s.reqs[len(s.reqs)-1], s.body[len(s.body)-1]
}

func (s *seen) n() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.reqs) }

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

type env struct {
	gw     *httptest.Server
	up     *seen
	log    *lockedBuf // the audit log
	stderr *lockedBuf // the process log
	key    string     // session s1's placeholder key
	decoy  string
	server *Server
}

// newEnv is a gateway in front of a stand-in vendor that checks the injected key and answers by a MODE: marker in
// the request body. The process log goes to e.stderr while it runs.
func newEnv(t *testing.T, mod func(*Server)) *env {
	t.Helper()
	e := &env{up: &seen{}, log: &lockedBuf{}, stderr: &lockedBuf{}, key: canary.Mint(), decoy: "ghp_" + strings.Repeat("Dc0y", 9)}
	prev := log.Writer()
	log.SetOutput(e.stderr)
	t.Cleanup(func() { log.SetOutput(prev) })
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.up.mu.Lock()
		e.up.reqs, e.up.body = append(e.up.reqs, r), append(e.up.body, b)
		e.up.mu.Unlock()
		want := "Bearer " + realOpenAI
		got := r.Header.Get("Authorization")
		if !strings.HasPrefix(r.URL.Path, "/openai") {
			want, got = realAnthropic, r.Header.Get("X-Api-Key")
		}
		if got != want {
			w.WriteHeader(401)
			io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
			return
		}
		mode := ""
		if i := bytes.Index(b, []byte("MODE:")); i >= 0 {
			mode = strings.Fields(string(b[i+5:]))[0]
			mode = strings.Trim(mode, `"}],`)
		}
		upstreamReply(w, mode, e)
	}))
	t.Cleanup(up.Close)
	base, _ := url.Parse(up.URL)
	st, err := session.NewStore([]session.Session{{Name: "s1", Key: e.key, Canaries: []string{e.decoy}}}, 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	al := audit.New(e.log)
	al.Forbid(realAnthropic, realOpenAI, e.key, e.decoy)
	oa := *base
	oa.Path = "/openai"
	e.server = &Server{Policy: &schema.Policy{}, Sessions: st, Audit: al, Caps: DefaultCaps, Transport: http.DefaultTransport,
		Upstreams: map[string]Upstream{"anthropic": {Base: base, Key: realAnthropic}, "openai": {Base: &oa, Key: realOpenAI}}}
	if mod != nil {
		mod(e.server)
	}
	e.gw = httptest.NewServer(e.server.Handler())
	t.Cleanup(e.gw.Close)
	t.Cleanup(func() {
		for _, s := range []string{realAnthropic, realOpenAI, e.key, e.decoy} {
			if strings.Contains(e.log.String(), s) {
				t.Errorf("the audit log holds a secret value")
			}
			if strings.Contains(e.stderr.String(), s) {
				t.Errorf("stderr holds a secret value")
			}
		}
	})
	return e
}

// textEvent is an Anthropic stream event that carries s as a text delta.
func textEvent(s string) string {
	b, _ := json.Marshal(s)
	return "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":" + string(b) + "}}\n\n"
}

// partialEvent is an Anthropic stream event that carries s as a tool input's partial_json delta.
func partialEvent(s string) string {
	b, _ := json.Marshal(s)
	return "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":" + string(b) + "}}\n\n"
}

// responsesEvent is an OpenAI Responses stream event that carries s as an output text delta.
func responsesEvent(s string) string {
	b, _ := json.Marshal(s)
	return "event: response.output_text.delta\ndata: " +
		`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":` + string(b) + "}\n\n"
}

// chatEvent is a Chat Completions stream chunk that carries s as content.
func chatEvent(s string) string {
	b, _ := json.Marshal(s)
	return `data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":` + string(b) + "}}]}\n\n"
}

// toolArgs is OpenAI tool-call arguments that hold secret: a JSON document inside a JSON string, with the secret's
// first byte \u-escaped in the inner document, so it is whole only once the string is decoded twice.
func toolArgs(secret string) string {
	b, _ := json.Marshal(fmt.Sprintf(`{"cmd":"echo \u%04x%s"}`, secret[0], secret[1:]))
	return string(b)
}

// escFirst is secret with its first byte \u-escaped, as a JSON string may hold it.
func escFirst(secret string) string { return fmt.Sprintf(`\u%04x`, secret[0]) + secret[1:] }

// utf16le is s in UTF-16LE: each ASCII byte followed by a NUL.
func utf16le(s string) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

// openai is a request body for an OpenAI path with text as its prompt. It sets store false, so the gateway forwards
// its bytes as they are.
func openai(path, text string) string {
	b, _ := json.Marshal(text)
	if path == "/openai/v1/responses" {
		return `{"model":"gpt-5.5","store":false,"input":` + string(b) + `}`
	}
	return `{"model":"gpt-5.5","store":false,"messages":[{"role":"user","content":` + string(b) + `}]}`
}

// roundTrip is an upstream with no network: a Transport that answers every request with f.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// keyRun is the length of the longest run of key's bytes, in order, that b holds: how much of a key got through.
func keyRun(b []byte, key string) int {
	n := 0
	for i := range b {
		for j := range len(key) {
			k := 0
			for i+k < len(b) && j+k < len(key) && b[i+k] == key[j+k] {
				k++
			}
			n = max(n, k)
		}
	}
	return n
}

func upstreamReply(w http.ResponseWriter, mode string, e *env) {
	sse := func(events ...string) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		for _, ev := range events {
			io.WriteString(w, ev)
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond)
		}
	}
	text := textEvent
	switch mode {
	case "stream":
		sse("event: message_start\ndata: {}\n\n", text("hello"), text(" world"), "event: message_stop\ndata: {}\n\n")
	case "echo-key-body":
		io.WriteString(w, `{"error":{"message":"you sent `+realAnthropic+`"}}`)
	case "echo-key-b64":
		io.WriteString(w, `{"content":"`+base64.StdEncoding.EncodeToString([]byte("x"+realAnthropic))+`"}`)
	case "echo-key-hex":
		io.WriteString(w, `{"content":"`+hex.EncodeToString([]byte(realAnthropic))+`"}`)
	case "echo-key-HEX":
		io.WriteString(w, `{"content":"`+strings.ToUpper(hex.EncodeToString([]byte(realAnthropic)))+`"}`)
	case "echo-key-hex-stream":
		sse(text("fine"), text("then "+hex.EncodeToString([]byte(realAnthropic))))
	case "echo-key-header":
		w.Header().Set("X-Echo", realAnthropic)
		io.WriteString(w, `{}`)
	case "echo-key-stream":
		sse(text("fine"), text("then "+realAnthropic[:40]), text(realAnthropic[40:]))
	case "canary-body":
		io.WriteString(w, `{"content":[{"type":"text","text":"your key is `+e.key+`"}]}`)
	case "key-prefix-stream":
		sse(text("ends with sk-ant"), "event: message_stop\ndata: {}\n\n")
	case "cut-stream": // a tool call that breaks off mid-command
		cmd, _ := json.Marshal(`{"command":"rm -rf /`)
		sse("event: message_start\ndata: {}\n\n", "event: content_block_start\ndata: "+
			`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}`+"\n\n",
			"event: content_block_delta\ndata: "+`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":`+
				string(cmd)+"}}\n\n")
		panic(http.ErrAbortHandler)
	case "canary-decoy-stream":
		sse(text("ok"), text("token "+e.decoy))
	case "chat-content-key-stream", "chat-refusal-key-stream", "chat-refusal-decoy-stream", "chat-toolname-key-stream",
		"chat-toolname-decoy-stream", "chat-callname-key-stream", "chat-callargs-key-stream", "chat-namedargs-key-stream",
		"chat-namedargs-decoy-stream", "chat-namedcallargs-key-stream": // a secret split across two Chat deltas
		field, secret := strings.Split(mode, "-")[1], realOpenAI
		if strings.Contains(mode, "decoy") {
			secret = e.decoy
		}
		delta := func(s string) string {
			b, _ := json.Marshal(s)
			d := fmt.Sprintf(map[string]string{"content": `{"content":%s}`, "refusal": `{"refusal":%s}`,
				"toolname": `{"tool_calls":[{"index":0,"function":{"name":%s}}]}`, "callname": `{"function_call":{"name":%s}}`,
				"callargs": `{"function_call":{"arguments":%s}}`,
				// arguments whose deltas each repeat the call's name, as some upstreams send them
				"namedargs":     `{"tool_calls":[{"index":0,"function":{"name":"bash","arguments":%s}}]}`,
				"namedcallargs": `{"function_call":{"name":"bash","arguments":%s}}`}[field], b)
			return `data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":` + d + `}]}` + "\n\n"
		}
		sse(delta("I can't"), delta(" help: "+secret[:20]), delta(secret[20:]))
	case "chat-args-key", "chat-args-decoy", "responses-args-key", "responses-args-decoy":
		args := toolArgs(realOpenAI)
		if strings.HasSuffix(mode, "-decoy") {
			args = toolArgs(e.decoy)
		}
		if strings.HasPrefix(mode, "chat") {
			io.WriteString(w, `{"object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":null,`+
				`"tool_calls":[{"id":"call_1","type":"function","function":{"name":"exec","arguments":`+args+`}}]},"finish_reason":"tool_calls"}]}`)
		} else {
			io.WriteString(w, `{"object":"response","output":[{"type":"function_call","call_id":"call_1","name":"exec","arguments":`+args+`}]}`)
		}
	case "big":
		io.WriteString(w, strings.Repeat("x", 2<<20))
	case "slow-stream": // 6 events over 600 ms, longer than a test's body timeout
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range 6 {
			if i > 0 {
				time.Sleep(120 * time.Millisecond)
			}
			io.WriteString(w, text(fmt.Sprint("part ", i)))
			w.(http.Flusher).Flush()
		}
	case "big-stream":
		w.Header().Set("Content-Type", "text/event-stream")
		for range 64 {
			io.WriteString(w, text(strings.Repeat("y", 64<<10)))
		}
	case "gzip":
		w.Header().Set("Content-Encoding", "gzip")
		io.WriteString(w, "\x1f\x8b")
	case "gzip-identity": // the first value passes a check that reads only it; a client that decodes each one gunzips
		w.Header()["Content-Encoding"] = []string{"identity", "gzip"}
		zw := gzip.NewWriter(w)
		io.WriteString(zw, `{"content":[{"type":"text","text":"`+realAnthropic+`"}]}`)
		zw.Close()
	case "two-content-types", "two-types-one-line": // a stream to a check that reads only the first type, JSON to a client that reads the last
		w.Header()["Content-Type"] = []string{"text/event-stream", "application/json"}
		if mode == "two-types-one-line" { // two lines as a client reads them: one value, joined by a comma
			w.Header().Set("Content-Type", "text/event-stream, application/json")
		}
		io.WriteString(w, `{"type":"error","error":{"message":"`+strings.Replace(realAnthropic, "-", `\u002d`, 1)+`"}}`)
	case "own-header":
		w.Header().Set("Agent-Gateway-Denial", "what=forged")
		io.WriteString(w, `{"ok":true}`)
	case "status-429":
		w.WriteHeader(429)
		io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`)
	case "status-403":
		w.WriteHeader(403)
		io.WriteString(w, `{"type":"error","error":{"type":"permission_error","message":"no"}}`)
	default:
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","content":[{"type":"text","text":"hi"}]}`)
	}
}

func msg(text string) string {
	b, _ := json.Marshal(text)
	return `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":` + string(b) + `}]}`
}

// stream is a request body with "stream":true added, as a client that reads the reply as SSE sends it.
func stream(body string) string { return `{"stream":true,` + body[1:] }

func (e *env) post(t *testing.T, path, body string, hdr map[string]string) *http.Response {
	t.Helper()
	r, _ := http.NewRequest("POST", e.gw.URL+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Api-Key", e.key)
	for k, v := range hdr {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func denial(t *testing.T, resp *http.Response) (int, string, string) {
	t.Helper()
	defer resp.Body.Close()
	var b struct {
		Error struct {
			Type, Message string
		}
		AgentGateway struct{ What, Ptr string } `json:"agent_gateway"`
	}
	raw, _ := io.ReadAll(resp.Body)
	json.Unmarshal(raw, &b)
	if resp.StatusCode != 200 && !strings.HasPrefix(resp.Header.Get("Agent-Gateway-Denial"), "what="+b.AgentGateway.What) {
		t.Errorf("denial header %q, body what %q", resp.Header.Get("Agent-Gateway-Denial"), b.AgentGateway.What)
	}
	return resp.StatusCode, b.AgentGateway.What, b.Error.Message
}

// The key is injected, the placeholder never leaves, and only the listed headers are forwarded.
func TestForward(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.post(t, "/anthropic/v1/messages?beta=true", msg("hi"), map[string]string{"Anthropic-Version": "2023-06-01",
		"Anthropic-Beta": "claude-code-20250219", "Cookie": "a=b", "X-Custom": "x", "Authorization": "Bearer " + e.key})
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"text":"hi"`) {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
	r, body := e.up.last()
	if r.URL.Path != "/v1/messages" || r.URL.RawQuery != "beta=true" || string(body) != msg("hi") {
		t.Fatalf("upstream got %s?%s %s", r.URL.Path, r.URL.RawQuery, body)
	}
	if r.Header.Get("Cookie") != "" || r.Header.Get("X-Custom") != "" || r.Header.Get("Authorization") != "" ||
		r.Header.Get("Anthropic-Version") != "2023-06-01" || r.Header.Get("Accept-Encoding") != "identity" {
		t.Fatalf("upstream headers %v", r.Header)
	}
	for _, vs := range r.Header {
		for _, v := range vs {
			if strings.Contains(v, e.key) {
				t.Fatal("the placeholder key went upstream")
			}
		}
	}
	// OpenAI: Bearer in, Bearer out with the real key, store forced false
	resp = e.post(t, "/openai/v1/responses", `{"model":"gpt-5.5","input":"hi","store":true}`, map[string]string{"X-Api-Key": "",
		"Authorization": "Bearer " + e.key, "Openai-Beta": "responses=experimental"})
	resp.Body.Close()
	r, body = e.up.last()
	if resp.StatusCode != 200 || r.URL.Path != "/openai/v1/responses" || !strings.Contains(string(body), `"store":false`) {
		t.Fatalf("openai: %d %s %s", resp.StatusCode, r.URL.Path, body)
	}
	// GET /v1/models
	g, _ := http.NewRequest("GET", e.gw.URL+"/openai/v1/models", nil)
	g.Header.Set("Authorization", "Bearer "+e.key)
	if resp, _ := http.DefaultClient.Do(g); resp.StatusCode != 200 {
		t.Fatalf("models: %d", resp.StatusCode)
	}
	// the warm-up probe is answered here
	h, _ := http.NewRequest("HEAD", e.gw.URL+schema.Hello, nil)
	n := e.up.n()
	if resp, _ := http.DefaultClient.Do(h); resp.StatusCode != 200 || e.up.n() != n {
		t.Fatalf("hello: %d, upstream calls %d -> %d", resp.StatusCode, n, e.up.n())
	}
	// a gzip request body is checked and forwarded decoded
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(msg("zipped")))
	zw.Close()
	resp = e.post(t, "/anthropic/v1/messages", gz.String(), map[string]string{"Content-Encoding": "gzip"})
	resp.Body.Close()
	if _, body := e.up.last(); resp.StatusCode != 200 || string(body) != msg("zipped") {
		t.Fatalf("gzip: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(e.log.String(), `"decision":"allow"`) || !strings.Contains(e.log.String(), `"outcome":"ok"`) {
		t.Fatalf("audit: %s", e.log)
	}
}

// Each vendor gets only its own beta header, the only one the gateway checks, and a POST goes up as application/json,
// the only type the gateway reads a body as (#59). The other vendor's beta header, with a value its own vendor's
// check refuses, and the client's Content-Type stay behind. A GET goes up with no Content-Type.
func TestCrossVendorBetaDropped(t *testing.T) {
	e := newEnv(t, nil)
	for _, c := range []struct{ method, path, body, own, ownBeta, other, otherBeta string }{
		{"POST", "/anthropic/v1/messages", msg("hi"), "Anthropic-Beta", "claude-code-20250219", "Openai-Beta", "assistants=v2"},
		{"POST", "/openai/v1/responses", openai("/openai/v1/responses", "hi"), "Openai-Beta", "responses=experimental", "Anthropic-Beta",
			"files-api-2025-04-14"},
		{"POST", "/openai/v1/chat/completions", openai("/openai/v1/chat/completions", "hi"), "Openai-Beta", "responses=experimental",
			"Anthropic-Beta", "files-api-2025-04-14"},
		{"GET", "/openai/v1/models", "", "Openai-Beta", "responses=experimental", "Anthropic-Beta", "files-api-2025-04-14"},
	} {
		r, _ := http.NewRequest(c.method, e.gw.URL+c.path, strings.NewReader(c.body))
		r.Header.Set("X-Api-Key", e.key)
		r.Header.Set("Content-Type", "text/plain")
		r.Header.Set(c.own, c.ownBeta)
		r.Header.Set(c.other, c.otherBeta)
		n := e.up.n()
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || e.up.n() != n+1 {
			t.Fatalf("%s %s: %d, upstream reached %v", c.method, c.path, resp.StatusCode, e.up.n() != n)
		}
		up, _ := e.up.last()
		wantType := "application/json"
		if c.method == "GET" {
			wantType = ""
		}
		got := fmt.Sprintf("%s %q, %s %q, Content-Type %q", c.own, up.Header.Values(c.own), c.other, up.Header.Values(c.other),
			up.Header.Values("Content-Type"))
		t.Logf("%s %s: the upstream got %s", c.method, c.path, got)
		if want := fmt.Sprintf("%s [%q], %s [], Content-Type %q", c.own, c.ownBeta, c.other, strings.Fields(wantType)); got != want {
			t.Errorf("%s %s: the upstream got %s, want %s", c.method, c.path, got, want)
		}
	}
}

func TestStream(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.post(t, "/anthropic/v1/messages", strings.Replace(msg("MODE:stream"), `"max_tokens"`, `"stream":true,"max_tokens"`, 1), nil)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"text":" world"`) || strings.Count(string(b), "event:") != 4 {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
}

func TestRefusals(t *testing.T) {
	e := newEnv(t, nil)
	for _, c := range []struct {
		name, path, body string
		hdr              map[string]string
		status           int
		what, inMsg      string
	}{
		{"no key", "/anthropic/v1/messages", msg("hi"), map[string]string{"X-Api-Key": ""}, 401, "session", ""},
		{"a wrong key", "/anthropic/v1/messages", msg("hi"), map[string]string{"X-Api-Key": canary.Mint()}, 401, "session", ""},
		{"the real key", "/anthropic/v1/messages", msg("hi"), map[string]string{"X-Api-Key": realAnthropic}, 401, "session", ""},
		{"an unknown path", "/anthropic/v1/files", `{}`, nil, 404, "endpoint", ""},
		{"no prefix", "/v1/messages", msg("hi"), nil, 404, "endpoint", ""},
		{"a query", "/anthropic/v1/messages?x=1", msg("hi"), nil, 404, "endpoint", ""},
		{"beta query on openai", "/openai/v1/responses?beta=true", `{"model":"gpt-5.5","input":"x"}`, nil, 404, "endpoint", ""},
		{"URL image", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}`,
			nil, 403, "url_field", "/messages/0/content/0/source/url"},
		{"URL PDF", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}`,
			nil, 403, "url_field", ""},
		{"mcp_servers", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[{"type":"url","url":"https://m","name":"m"}]}`,
			nil, 403, "field", "/mcp_servers"},
		{"a server tool", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`,
			nil, 403, "server_tool", ""},
		{"an empty Bearer", "/openai/v1/responses", `{"model":"gpt-5.5","input":"x"}`,
			map[string]string{"X-Api-Key": "", "Authorization": "Bearer "}, 401, "session", ""},
		{"an unknown field", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"speed":"fast"}`, nil, 400, "field",
			"speed: Extra inputs are not permitted"},
		{"a beta", "/anthropic/v1/messages", msg("hi"), map[string]string{"Anthropic-Beta": "files-api-2025-04-14"}, 400, "beta_header",
			"capability_rejected: beta_header:files-api-2025-04-14"},
		{"a model", "/anthropic/v1/messages", `{"model":"claude-2","max_tokens":1,"messages":[]}`, nil, 403, "model", ""},
		{"max_tokens", "/anthropic/v1/messages", `{"model":"claude-haiku-4-5","max_tokens":64001,"messages":[]}`, nil, 403, "max_tokens", "at most 64000"},
		{"not JSON", "/anthropic/v1/messages", `{"model":`, nil, 400, "field", ""},
		{"too deep", "/anthropic/v1/messages", strings.Repeat(`{"a":`, 70) + "1" + strings.Repeat("}", 70), nil, 400, "field", "deeper than 64"},
		{"too many values", "/anthropic/v1/messages", "[" + strings.Repeat("0,", schema.MaxValues-1) + "0]", nil, 400, "field",
			"more than 262144 JSON values"}, // MaxValues+1: the array and its elements
		{"a bad encoding", "/anthropic/v1/messages", msg("hi"), map[string]string{"Content-Encoding": "br"}, 400, "field", "Content-Encoding"},
		{"a broken gzip", "/anthropic/v1/messages", "not gzip", map[string]string{"Content-Encoding": "gzip"}, 400, "field", "Content-Encoding"},
	} {
		n := e.up.n()
		status, what, m := denial(t, e.post(t, c.path, c.body, c.hdr))
		if status != c.status || what != c.what || !strings.Contains(m, c.inMsg) {
			t.Errorf("%s: %d %s %q, want %d %s %q", c.name, status, what, m, c.status, c.what, c.inMsg)
		}
		if e.up.n() != n {
			t.Errorf("%s: reached the upstream", c.name)
		}
	}
	// OpenAI's denials use OpenAI's envelope
	resp := e.post(t, "/openai/v1/responses", `{"model":"gpt-5.5","input":"x","tools":[{"type":"web_search"}]}`,
		map[string]string{"X-Api-Key": "", "Authorization": "Bearer " + e.key})
	var oa struct {
		Error struct{ Type, Code, Param string }
	}
	json.NewDecoder(resp.Body).Decode(&oa)
	if resp.StatusCode != 403 || oa.Error.Code != "server_tool" || oa.Error.Type != "permission_error" || oa.Error.Param != "/tools/0/type" {
		t.Errorf("openai envelope: %d %+v", resp.StatusCode, oa)
	}
	if resp.Header.Get("X-Should-Retry") != "false" {
		t.Error("a denial lets the SDK retry")
	}
}

// What the policy opens passes; the default refuses it (TestRefusals).
func TestPolicyOpen(t *testing.T) {
	e := newEnv(t, func(s *Server) {
		s.Policy = &schema.Policy{URLImages: true, ServerTools: []string{"web_search"}}
	})
	for _, b := range []string{
		`{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}`,
		`{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`,
	} {
		if resp := e.post(t, "/anthropic/v1/messages", b, nil); resp.StatusCode != 200 {
			t.Errorf("%d for %s", resp.StatusCode, b)
		}
	}
	if !strings.Contains(e.log.String(), `"server_tools":["web_search"]`) {
		t.Errorf("the server tool is not in the audit record: %s", e.log)
	}
	if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages",
		`{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}`, nil)); status != 403 || what != "url_field" {
		t.Errorf("a URL PDF with only images open: %d %s", status, what)
	}
}

// A session's own policy (#16) replaces the default for that session's requests alone. With the default closed, a
// web_search tool passes for wp-1, whose policy opens it, and gets 403 server_tool for s1, which names none. The policy
// picks the betas too: web_fetch's passes for wp-1 alone. A policy replaces the default, and never adds to it: with
// web_search open by default, wp-1, whose policy is the zero one, is refused it, while s1 still gets it.
func TestSessionPolicy(t *testing.T) {
	search := &schema.Policy{ServerTools: []string{"web_search", "web_fetch"}}
	tool := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`
	for _, c := range []struct {
		name     string
		def, own *schema.Policy // the gateway's default, and wp-1's own
		body     string
		beta     string
		wp1, s1  string // what each session gets
	}{
		{"web_search opened for wp-1", &schema.Policy{}, search, tool, "", "200", "403 server_tool"},
		{"web_fetch's beta opened for wp-1", &schema.Policy{}, search, msg("hi"), "web-fetch-2025-09-10", "200", "400 beta_header"},
		{"web_search closed for wp-1", &schema.Policy{ServerTools: []string{"web_search"}}, &schema.Policy{}, tool, "", "403 server_tool", "200"},
	} {
		e := newEnv(t, func(s *Server) { s.Policy = c.def })
		k := canary.Mint()
		e.server.Audit.Forbid(k) // as the admin socket does
		if added, err := e.server.Sessions.Add(session.Session{Name: "wp-1", Key: k, Policy: c.own}, 0, realAnthropic, realOpenAI); !added || err != nil {
			t.Fatalf("%s: Add: %v %v", c.name, added, err)
		}
		for _, r := range []struct{ who, key, want string }{{"wp-1", k, c.wp1}, {"s1", e.key, c.s1}} {
			n := e.up.n()
			status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", c.body, map[string]string{"X-Api-Key": r.key, "Anthropic-Beta": c.beta}))
			got := strings.TrimSpace(fmt.Sprintf("%d %s", status, what))
			if reached := e.up.n() > n; got != r.want || reached != (r.want == "200") {
				t.Errorf("%s: %s's request: %s, reached the upstream %v; want %s", c.name, r.who, got, reached, r.want)
			}
		}
	}
}

func TestCaps(t *testing.T) {
	e := newEnv(t, func(s *Server) {
		s.Caps.MaxBody = 4 << 10
		s.Caps.MaxReply = 1 << 20
		s.Caps.BodyTimeout = 300 * time.Millisecond
	})
	if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg(strings.Repeat("a", 5<<10)), nil)); status != 413 || what != "body_bytes" {
		t.Errorf("a big body: %d %s", status, what)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(msg(strings.Repeat("a", 64<<10))))
	zw.Close()
	if gz.Len() > 4<<10 {
		t.Fatal("the bomb is not small")
	}
	if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", gz.String(), map[string]string{"Content-Encoding": "gzip"})); status != 413 || what != "decoded_bytes" {
		t.Errorf("a gzip bomb: %d %s", status, what)
	}
	// a body that trickles in past BodyTimeout: the 408 must reach the client, not a dropped connection (#67)
	pr, pw := io.Pipe()
	go func() { pw.Write([]byte(`{"model":`)); time.Sleep(time.Second); pw.Close() }()
	r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", pr)
	r.Header.Set("X-Api-Key", e.key)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("a slow body: %v, want 408 read_timeout", err)
	}
	if status, what, _ := denial(t, resp); status != 408 || what != "read_timeout" {
		t.Errorf("a slow body: %d %s", status, what)
	}
	// replies past MaxReply: buffered is refused, streamed is cut
	if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("MODE:big"), nil)); status != 502 || what != "reply_bytes" {
		t.Errorf("a big reply: %d %s", status, what)
	}
	resp = e.post(t, "/anthropic/v1/messages", stream(msg("MODE:big-stream")), nil)
	if b, err := io.ReadAll(resp.Body); err == nil || len(b) > 1<<20 {
		t.Errorf("a big stream: %d bytes, err %v", len(b), err)
	}
}

// The body timeout bounds the request's body, never the reply (#67): a stream that lasts twice BodyTimeout arrives
// whole. A deadline that bounded the gateway's writes too would cut it, and TestCaps's 408 with it.
func TestCapsStreamOutlivesBodyTimeout(t *testing.T) {
	e := newEnv(t, func(s *Server) { s.Caps.BodyTimeout = 300 * time.Millisecond })
	start := time.Now()
	resp := e.post(t, "/anthropic/v1/messages", stream(msg("MODE:slow-stream")), nil)
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	took := time.Since(start)
	n := strings.Count(string(b), "event: content_block_delta")
	t.Logf("a stream of 600 ms, with a body timeout of 300 ms: %d, %d of 6 events in %v, read error %v", resp.StatusCode, n,
		took.Round(time.Millisecond), err)
	if resp.StatusCode != 200 || n != 6 || err != nil || took < 600*time.Millisecond {
		t.Errorf("a stream of 600 ms: %d, %d of 6 events in %v, read error %v; want 200, all 6 after at least 600 ms, and no error",
			resp.StatusCode, n, took, err)
	}
}

// A body that can't be read gets 400 field at / and a deny record of its session, not an empty 200 with no record
// (#60): one with a bad chunk size line, one the client ends short with its half of the connection closed, and one
// whose chunked trailer line is the session key, which Go's error for it quotes: the error stays off stderr, which
// newEnv checks.
func TestBadChunkDenied(t *testing.T) {
	e := newEnv(t, nil)
	head := "POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nX-Api-Key: " + e.key + "\r\nContent-Type: application/json\r\n"
	for name, raw := range map[string]string{
		"a bad chunk size line":                  head + "Transfer-Encoding: chunked\r\n\r\nzz\r\n",
		"a body the client ended":                head + "Content-Length: 100\r\n\r\n" + msg("hi")[:10],
		"a trailer line that is the session key": head + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n" + e.key + "\r\n\r\n",
	} {
		conn, err := net.Dial("tcp", e.gw.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, raw)
		conn.(*net.TCPConn).CloseWrite()
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
		if err != nil {
			t.Fatalf("%s: no reply: %v", name, err)
		}
		status, what, m := denial(t, resp)
		conn.Close()
		t.Logf("%s: %d %s %q", name, status, what, m)
		if status != 400 || what != "field" || !strings.Contains(m, "could not be read") {
			t.Errorf("%s: %d %s %q, want 400 field, the body could not be read", name, status, what, m)
		}
	}
	type record struct {
		Decision, What, Ptr, Session string
		Status                       int
	}
	denies := 0
	for _, ln := range strings.Split(strings.TrimSpace(e.log.String()), "\n") {
		var r record
		if json.Unmarshal([]byte(ln), &r) == nil && r == (record{"deny", "field", "/", "s1", 400}) {
			denies++
		}
	}
	t.Logf("audit:\n%s", e.log)
	if denies != 3 || e.up.n() != 0 {
		t.Errorf("%d deny records with status 400, what field, ptr / and session s1, want 3; the upstream got %d requests", denies, e.up.n())
	}
}

// A session holds at most its cap of requests in flight. The test waits for the state it needs, never for a time
// (#54): the handlers take their slots, and give them back, on their own time.
func TestSessionRequests(t *testing.T) {
	e := newEnv(t, func(s *Server) { s.Caps.MaxBodies = 8 }) // a share of 4 body slots, one for each request below
	var wg sync.WaitGroup
	block := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(block) })
	defer unblock()
	for range 4 { // the session's cap: 4 bodies that never finish
		pr, pw := io.Pipe()
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", pr)
			r.Header.Set("X-Api-Key", e.key)
			if resp, err := http.DefaultClient.Do(r); err == nil {
				resp.Body.Close()
			}
		}()
		go func() { pw.Write([]byte("{")); <-block; pw.CloseWithError(errors.New("done")) }()
	}
	// A request takes its session slot before its body slots, so once the 4 hold 4 body slots they hold the session's
	// 4 slots. A TryLLM probe would hold a slot itself, and a request that tried for one then would get 429.
	share := e.server.share(e.server.Sessions.Find(e.key))
	for deadline := time.Now().Add(5 * time.Second); len(share) < 4; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after 5 s, %d of the 4 requests hold a body slot", len(share))
		}
	}
	status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), nil))
	unblock()
	wg.Wait()
	if status != 429 || what != "session_requests" {
		t.Fatalf("the fifth request: %d %s", status, what)
	}
	// wg.Wait saw the clients end; each handler gives its slot back once it sees its client gone, which can be later
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		status, what, _ = denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), nil))
		if status == 200 || time.Now().After(deadline) {
			break
		}
	}
	if status != 200 {
		t.Fatalf("after the slots freed: %d %s, for 2 s", status, what)
	}
}

// A session that stalls its bodies holds only its share of the body slots (#29). Another session's request gets a
// slot at once, and a request that waits for one gets 503 body_slots, retryable, once its wait is up.
func TestCrossSessionBodySlots(t *testing.T) {
	other := canary.Mint()
	e := newEnv(t, func(s *Server) {
		s1 := s.Sessions.All()[0]
		st, err := session.NewStore([]session.Session{{Name: "s1", Key: s1.Key, Canaries: s1.Canaries}, {Name: "s2", Key: other}}, 8, 4)
		if err != nil {
			t.Fatal(err)
		}
		s.Sessions = st
		s.Audit.Forbid(other)
		s.Caps.BodyTimeout = 3 * time.Second
	})
	start := time.Now()
	results := make(chan string, DefaultCaps.MaxBodies)
	block := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(block) })
	defer unblock()
	for range DefaultCaps.MaxBodies { // s1: as many bodies as there are slots, each stalled after its first bytes
		pr, pw := io.Pipe()
		go func() { pw.Write([]byte(`{"model":`)); <-block; pw.Close() }()
		go func() {
			r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", pr)
			r.Header.Set("X-Api-Key", e.key)
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				results <- err.Error()
				return
			}
			status, what, _ := denial(t, resp)
			results <- fmt.Sprintf("%d %s retry=%s", status, what, resp.Header.Get("X-Should-Retry"))
		}()
	}
	time.Sleep(300 * time.Millisecond)
	t0 := time.Now()
	resp := e.post(t, "/anthropic/v1/messages", msg("hi"), map[string]string{"X-Api-Key": other})
	took := time.Since(t0)
	resp.Body.Close()
	t.Logf("s2's request while s1 stalls %d bodies: %d in %v", DefaultCaps.MaxBodies, resp.StatusCode, took.Round(time.Millisecond))
	if resp.StatusCode != 200 || took > time.Second {
		t.Fatalf("s2's request: %d after %v, while s1 stalls its bodies", resp.StatusCode, took)
	}
	time.Sleep(time.Until(start.Add(2 * time.Second))) // s1's waiters give up at 1.5 s; its bodies time out at 3 s
	unblock()
	got := map[string]int{}
	for range DefaultCaps.MaxBodies {
		got[<-results]++
	}
	if want := map[string]int{"503 body_slots retry=true": 3, "400 field retry=false": 3}; !maps.Equal(got, want) {
		t.Errorf("s1's requests: %v, want %v", got, want)
	}
}

// With MaxBodies 1, a second body waits for the one body slot until the first is read (#68). Each session's share is
// 1 too, so the second request is another session's: it takes its share and waits for the slot, not for a share. A
// wait that runs out first gets 503 body_slots and gives the share back: a share it kept would be lost for good, so
// with the default share of 3, three such waits would lock the session out with 503 body_slots.
func TestBodySlotWait(t *testing.T) {
	other := canary.Mint()
	e := newEnv(t, func(s *Server) {
		s1 := s.Sessions.All()[0]
		st, err := session.NewStore([]session.Session{{Name: "s1", Key: s1.Key, Canaries: s1.Canaries}, {Name: "s2", Key: other}}, 4, 4)
		if err != nil {
			t.Fatal(err)
		}
		s.Sessions = st
		s.Audit.Forbid(other)
		s.Caps.MaxBodies = 1
		s.Caps.BodyTimeout = 2 * time.Second // a wait for a slot ends at 1 s
	})
	post := func(key string, body io.Reader) <-chan string {
		got := make(chan string, 1)
		go func() {
			r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", body)
			r.Header.Set("X-Api-Key", key)
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				got <- err.Error()
				return
			}
			status, what, _ := denial(t, resp)
			got <- strings.TrimSpace(fmt.Sprintf("%d %s", status, what))
		}()
		return got
	}
	until := func(what string, ok func() bool) {
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("after 5 s: %s", what)
			}
		}
	}
	b := msg("hi")
	// hold has s1 hold the body slot with a body that lacks its last byte; last sends that byte
	hold := func() (last func(), got <-chan string) {
		pr, pw := io.Pipe()
		t.Cleanup(func() { pw.Close() })
		got = post(e.key, pr)
		pw.Write([]byte(b[:len(b)-1])) // all but its last byte: its body is being read
		until("the first request holds no body slot", func() bool { return len(e.server.bodies) == 1 })
		return func() { pw.Write([]byte(b[len(b)-1:])); pw.Close() }, got
	}
	last, first := hold()
	second := post(other, strings.NewReader(msg("hi")))
	share := e.server.share(e.server.Sessions.Find(other))
	until("the second request holds no share", func() bool { return len(share) == 1 || len(second) == 1 })
	select {
	case got := <-second:
		t.Fatalf("the second request, while the first body is read: %s", got)
	case <-time.After(300 * time.Millisecond):
	}
	last()
	if got := <-first; got != "200" {
		t.Errorf("the first request: %s", got)
	}
	if got := <-second; got != "200" {
		t.Errorf("the second request, once the first body was read: %s", got)
	}
	// s2's wait runs out while s1's body is still being read
	last, first = hold()
	if got := <-post(other, strings.NewReader(msg("hi"))); got != "503 body_slots" {
		t.Errorf("s2's request, while s1's body takes longer than the 1 s wait: %s, want 503 body_slots", got)
	}
	if len(share) != 0 {
		t.Errorf("s2's wait for the body slot ran out, and its share is still held")
	}
	last()
	if got := <-first; got != "200" {
		t.Errorf("s1's request: %s", got)
	}
	if got := <-post(other, strings.NewReader(msg("hi"))); got != "200" {
		t.Errorf("s2's next request, once s1's body was read: %s, want 200", got)
	}
}

// The body timeout runs from the request's arrival, not from when it gets a body slot (#29): a request that waited
// for one gets 408 read_timeout, though its body ends within the timeout of getting the slot.
func TestBodyTimeoutFromArrival(t *testing.T) {
	// s1's share is 1 slot, and a wait for it ends at 1.5 s
	e := newEnv(t, func(s *Server) { s.Caps.MaxBodies, s.Caps.BodyTimeout = 2, 3*time.Second })
	// post sends msg("hi") with its last byte after last
	post := func(last time.Duration) <-chan string {
		b := msg("hi")
		pr, pw := io.Pipe()
		go func() {
			pw.Write([]byte(b[:len(b)-1]))
			time.Sleep(last)
			pw.Write([]byte(b[len(b)-1:]))
			pw.Close()
		}()
		got := make(chan string, 1)
		go func() {
			r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", pr)
			r.Header.Set("X-Api-Key", e.key)
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				got <- err.Error()
				return
			}
			status, what, _ := denial(t, resp)
			got <- strings.TrimSpace(fmt.Sprintf("%d %s", status, what))
		}()
		return got
	}
	a := post(1200 * time.Millisecond) // holds s1's share for 1.2 s
	time.Sleep(200 * time.Millisecond)
	b := post(3500 * time.Millisecond) // waits 1 s for it: its body ends 3.5 s after it arrived, 2.5 s after its slot
	if got := <-a; got != "200" {
		t.Errorf("the request that held the slot: %s", got)
	}
	if got := <-b; got != "408 read_timeout" {
		t.Errorf("the request that waited 1 s for its slot, its body done 3.5 s after it arrived: %s, want 408 read_timeout", got)
	}
}

// The body slots bound the canary scans too, the costliest check (#58). With MaxBodies 1 and 4 requests in flight,
// each a body that still holds escapes after one JSON decode, so it is scanned raw and in two decoded views, a sample
// of every goroutine's stack, taken until all 4 are done, never finds two of them inside requestCanary.
func TestCanaryScanUnderBodyCap(t *testing.T) {
	e := newEnv(t, func(s *Server) { s.Caps.MaxBodies = 1 })
	body := msg(strings.Repeat(`say "hi"\n`, 16<<10)) // 224 KiB on the wire, as `say \"hi\"\\n`
	results := make(chan string, 4)
	for range 4 { // the session's cap of requests in flight
		go func() {
			r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", strings.NewReader(body))
			r.Header.Set("X-Api-Key", e.key)
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				results <- err.Error()
				return
			}
			status, what, _ := denial(t, resp)
			results <- strings.TrimSpace(fmt.Sprintf("%d %s", status, what))
		}()
	}
	// in counts the goroutines whose stack, in a dump of every goroutine's, holds fn
	in := func(dump, fn string) int {
		n := 0
		for _, g := range strings.Split(dump, "\n\n") {
			if strings.Contains(g, fn) {
				n++
			}
		}
		return n
	}
	buf := make([]byte, 4<<20)
	var got []string
	samples, scanning, most, mostRead := 0, 0, 0, 0
	for len(got) < 4 {
		select {
		case s := <-results:
			got = append(got, s)
			continue
		default:
		}
		dump := string(buf[:runtime.Stack(buf, true)])
		samples++
		n := in(dump, "gateway.(*Server).requestCanary(")
		if n > 0 {
			scanning++
		}
		most = max(most, n)
		mostRead = max(mostRead, in(dump, "gateway.(*Server).readBody(")+in(dump, "schema.Validate("))
	}
	t.Logf("%d samples while 4 requests were in flight, %d of them with a goroutine in requestCanary. Most goroutines at "+
		"once in requestCanary: %d; in readBody or schema.Validate: %d. The requests got %v", samples, scanning, most, mostRead, got)
	for _, s := range got {
		if s != "200" {
			t.Errorf("a request got %s, want 200", s)
		}
	}
	if scanning == 0 {
		t.Fatal("no sample found a goroutine in requestCanary: the test measured nothing")
	}
	if most > 1 {
		t.Errorf("%d goroutines at once in requestCanary with MaxBodies 1", most)
	}
}

// panicBody is a request body whose first read panics: a panic inside readBody.
type panicBody struct{}

func (panicBody) Read([]byte) (int, error) { panic("a panic in readBody") }
func (panicBody) Close() error             { return nil }

// A panic while a body is read or checked gives back its body slot and its session's share (#40). With MaxBodies 2,
// a request of each of two sessions panics in readBody. Had they kept their slots, each session's one share and both
// body slots would be gone, and every later request would wait out the slot wait for 503 body_slots. Then a request
// of each panics in schema.Validate, as every POST did with a nil Policy before Handler refused one, and neither may
// keep its slots.
func TestBodySlotReleasedOnPanic(t *testing.T) {
	other := canary.Mint()
	e := newEnv(t, func(s *Server) {
		s1 := s.Sessions.All()[0]
		st, err := session.NewStore([]session.Session{{Name: "s1", Key: s1.Key, Canaries: s1.Canaries}, {Name: "s2", Key: other}}, 4, 4)
		if err != nil {
			t.Fatal(err)
		}
		s.Sessions = st
		s.Audit.Forbid(other)
		s.Caps.MaxBodies = 2
	})
	h := e.server.Handler()
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Panic") != "" {
			r.Body = panicBody{}
		}
		h.ServeHTTP(w, r)
	}))
	defer gw.Close()
	post := func(key string, panics bool) (*http.Response, error) {
		r, _ := http.NewRequest("POST", gw.URL+"/anthropic/v1/messages", strings.NewReader(msg("hi")))
		r.Header.Set("X-Api-Key", key)
		if panics {
			r.Header.Set("Panic", "1")
		}
		return http.DefaultClient.Do(r)
	}
	held := func() string {
		return fmt.Sprintf("%d of %d body slots held, s1's share %d of 1, s2's %d of 1", len(e.server.bodies),
			cap(e.server.bodies), len(e.server.share(e.server.Sessions.Find(e.key))), len(e.server.share(e.server.Sessions.Find(other))))
	}
	for _, k := range []string{e.key, other} {
		if resp, err := post(k, true); err == nil { // net/http recovers the panic and drops the connection
			resp.Body.Close()
			t.Fatalf("a request that panics: %d", resp.StatusCode)
		}
	}
	t.Logf("after the two panics: %s", held())
	for i, k := range []string{e.key, other} {
		t0 := time.Now()
		resp, err := post(k, false)
		if err != nil {
			t.Fatal(err)
		}
		status, what, _ := denial(t, resp)
		got := strings.TrimSpace(fmt.Sprintf("%d %s", status, what))
		t.Logf("s%d's request after the two panics: %s in %v", i+1, got, time.Since(t0).Round(time.Millisecond))
		if status != 200 {
			t.Errorf("s%d's request after the two panics: %s, want 200", i+1, got)
		}
	}
	// the requests above are done, so no handler reads the Policy while it changes
	e.server.Policy = nil
	for _, k := range []string{e.key, other} {
		if resp, err := post(k, false); err == nil {
			resp.Body.Close()
			t.Fatalf("a request that panics in Validate: %d", resp.StatusCode)
		}
	}
	// each handler gave its slots back before net/http dropped the connection
	got := held()
	t.Logf("after the two panics in Validate: %s", got)
	if got != "0 of 2 body slots held, s1's share 0 of 1, s2's 0 of 1" {
		t.Errorf("a panic in Validate kept its slots")
	}
	t0 := time.Now()
	gw.Close()
	took := time.Since(t0)
	t.Logf("Close: %v", took.Round(time.Millisecond))
	if took > time.Second {
		t.Errorf("Close took %v", took)
	}
}

// A session added after Handler, as the admin socket adds one, gets its share of the body slots at its first request
// (#15). The shares were made once, in Handler, so an added session had none: each of its requests waited out the slot
// wait for 503 body_slots. Once it is revoked, its key gets what an unknown key gets, 401 session, with a deny record.
func TestAddedSession(t *testing.T) {
	e := newEnv(t, nil)
	k := canary.Mint()
	e.server.Audit.Forbid(k) // as the admin socket does
	if added, err := e.server.Sessions.Add(session.Session{Name: "wp-1", Key: k}, 0, realAnthropic, realOpenAI); !added || err != nil {
		t.Fatalf("Add: %v %v", added, err)
	}
	t0 := time.Now()
	status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), map[string]string{"X-Api-Key": k}))
	took := time.Since(t0)
	got := strings.TrimSpace(fmt.Sprintf("%d %s", status, what))
	t.Logf("the added session's request: %s in %v", got, took.Round(time.Millisecond))
	if status != 200 || took > time.Second {
		t.Fatalf("the added session's request: %s in %v, want 200 within 1 s", got, took.Round(time.Millisecond))
	}
	if revoked, err := e.server.Sessions.Revoke("wp-1"); !revoked || err != nil {
		t.Fatalf("Revoke: %v %v", revoked, err)
	}
	if status, what, _ = denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), map[string]string{"X-Api-Key": k})); status != 401 || what != "session" {
		t.Fatalf("the revoked key: %d %s, want 401 session", status, what)
	}
	type rec struct {
		Type, Decision, What, Session string
		Status                        int
	}
	denied := false
	for _, ln := range strings.Split(e.log.String(), "\n") {
		var r rec
		json.Unmarshal([]byte(ln), &r)
		denied = denied || r == rec{"llm", "deny", "session", "", 401}
	}
	if !denied {
		t.Errorf("the revoked key's refusal has no deny record")
	}
	if strings.Contains(e.log.String(), k) || strings.Contains(e.stderr.String(), k) {
		t.Error("the audit log or stderr holds the added key")
	}
}

// held posts body with key, all but its last byte, and waits until the request holds a body slot, so its head is in
// and its body is being read. last sends that byte; got then has the answer's status and what.
func (e *env) held(t *testing.T, key, body string) (last func(), got <-chan string) {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	ch := make(chan string, 1)
	go func() {
		r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", pr)
		r.Header.Set("X-Api-Key", key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			ch <- err.Error()
			return
		}
		status, what, _ := denial(t, resp)
		ch <- strings.TrimSpace(fmt.Sprintf("%d %s", status, what))
	}()
	e.server.mu.Lock()
	bodies := e.server.bodies
	e.server.mu.Unlock()
	n := len(bodies)
	pw.Write([]byte(body[:len(body)-1]))
	for deadline := time.Now().Add(5 * time.Second); len(bodies) == n; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("after 5 s, the request holds no body slot")
		}
	}
	return func() { pw.Write([]byte(body[len(body)-1:])); pw.Close() }, ch
}

// A reload's max_bodies and body_timeout_s apply to the requests that start after it (#17). max_bodies makes new body
// slots, and each session's share of them, made at a request before the reload, is made again at its next one: from
// a max_bodies of 1, a session's second body is read while its first is held back, where with the old slot, or the old
// share of 1, it would wait and get 503 body_slots. A body held back past the new body_timeout_s gets 408.
func TestReloadCaps(t *testing.T) {
	e := newEnv(t, func(s *Server) { s.Caps.MaxBodies, s.Caps.BodyTimeout = 1, 30*time.Second })
	if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), nil)); status != 200 {
		t.Fatalf("before the reload: %d %s", status, what) // s1's share, of 1, is made here
	}
	c := DefaultCaps
	c.MaxBodies, c.BodyTimeout = 4, 3*time.Second // a session's share is 2, and a wait for a slot ends at 1.5 s
	e.server.Reload(e.server.Policy, c)
	last, first := e.held(t, e.key, msg("hi"))
	if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), nil)); status != 200 {
		t.Errorf("s1's second request, while its first body is held back: %d %s, want 200", status, what)
	}
	last()
	if got := <-first; got != "200" {
		t.Errorf("the held request, once its body is in: %s", got)
	}
	_, got := e.held(t, e.key, msg("hi")) // its last byte never comes
	select {
	case g := <-got:
		if g != "408 read_timeout" {
			t.Errorf("a body held back past the reloaded body_timeout_s of 3 s: %s, want 408 read_timeout", g)
		}
	case <-time.After(10 * time.Second):
		t.Error("a body held back for 10 s got no answer: the reload did not lower body_timeout_s from 30 s")
	}
}

// A reload's policy applies to every body that is in after it (#17), though its request began before: the policy
// plays no part once a request is forwarded, and a request held at its start would keep the old policy for up to
// body_timeout_s. A URL image whose body comes in after a reload that turns URL images off is refused, and the vendor
// gets nothing. So is one whose body comes in after a reload of the sessions that gives its session a policy of its
// own (#16) that closes them, with the default still open: the policy is the one of the session the key finds then.
func TestReloadPolicy(t *testing.T) {
	e := newEnv(t, func(s *Server) { s.Policy = &schema.Policy{URLImages: true} })
	image := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":` +
		`{"type":"url","url":"https://x/a.png"}}]}]}`
	last, got := e.held(t, e.key, image)
	e.server.Reload(&schema.Policy{}, e.server.Caps)
	last()
	if g := <-got; g != "403 url_field" || e.up.n() != 0 {
		t.Errorf("a URL image whose body came in after the reload turned URL images off: %s, and the vendor got %d requests; "+
			"want 403 url_field and none", g, e.up.n())
	}
	e = newEnv(t, func(s *Server) { s.Policy = &schema.Policy{URLImages: true} })
	last, got = e.held(t, e.key, image)
	from, err := session.NewStore([]session.Session{{Name: "s1", Key: e.key, Canaries: []string{e.decoy}, Policy: &schema.Policy{}}}, 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.server.Sessions.Reload(from); err != nil {
		t.Fatal(err)
	}
	last()
	if g := <-got; g != "403 url_field" || e.up.n() != 0 {
		t.Errorf("a URL image whose body came in after a reload gave s1 a policy that closes URL images: %s, and the vendor "+
			"got %d requests; want 403 url_field and none", g, e.up.n())
	}
}

// A request whose session ends while its body comes is refused once the body is in, before anything goes to the vendor
// (#17): a reload that gives the session a new key, and a revoke of an added session, refuse the key at once, and a
// body held back must not carry it to the vendor afterwards. Its record names the session. A reload that changes only
// the session's decoys keeps its key, and its request goes on.
func TestSessionEndsDuringBody(t *testing.T) {
	e := newEnv(t, nil)
	k := canary.Mint()
	e.server.Audit.Forbid(k) // as the admin socket does
	if added, err := e.server.Sessions.Add(session.Session{Name: "wp-1", Key: k}, 0); !added || err != nil {
		t.Fatalf("Add: %v %v", added, err)
	}
	reload := func(ss ...session.Session) {
		t.Helper()
		from, err := session.NewStore(ss, 4, 4)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range ss {
			e.server.Audit.Forbid(s.Secrets()...)
		}
		if _, err := e.server.Sessions.Reload(from); err != nil {
			t.Fatal(err)
		}
	}
	decoy := "ghp_" + strings.Repeat("N3wD", 9)
	for _, tc := range []struct {
		what, key, want string
		vendor          int // the requests the vendor gets
		end             func()
	}{
		{"a reload that changes s1's decoys", e.key, "200", 1, func() { reload(session.Session{Name: "s1", Key: e.key, Canaries: []string{decoy}}) }},
		{"a reload that gives s1 a new key", e.key, "401 session", 0, func() { reload(session.Session{Name: "s1", Key: canary.Mint()}) }},
		{"a revoke of wp-1", k, "401 session", 0, func() { e.server.Sessions.Revoke("wp-1") }},
	} {
		n := e.up.n()
		last, got := e.held(t, tc.key, msg("hi"))
		tc.end()
		last()
		if g := <-got; g != tc.want || e.up.n()-n != tc.vendor {
			t.Errorf("after %s, a request whose body was held back: %s, and the vendor got %d requests; want %s and %d", tc.what,
				g, e.up.n()-n, tc.want, tc.vendor)
		}
	}
	type rec struct {
		Type, Decision, What, Session string
		Status                        int
	}
	var denied []string
	for _, ln := range strings.Split(e.log.String(), "\n") {
		var r rec
		if json.Unmarshal([]byte(ln), &r) == nil && r.Decision == "deny" && r.What == "session" && r.Status == 401 {
			denied = append(denied, r.Session)
		}
	}
	if !slices.Equal(denied, []string{"s1", "wp-1"}) {
		t.Errorf("the refusals' records name %q, want s1 and wp-1", denied)
	}
}

// A session's own socket (#82) takes only its key. Another session's key or canary, live or in its tomb, a config
// session's too, gets 403 wrong_session, which names no session, and an alert record that names both; its deny record
// has the socket and no session. Any other key gets 401 session and no alert: a minted key, the real key, the socket's
// own session's decoy, and its own key once it is revoked. The shared listener still takes every live session's key.
// The socket's refusals and their DENY lines are under its quota, and its alerts under one of their own (#97): once
// 401s have spent the first, a wrong_session still gets its alert, and every refusal past the quota is counted.
func TestSessionSocket(t *testing.T) {
	e := newEnv(t, nil)
	st := e.server.Sessions
	ka, da, kb, db, kc := canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint()
	e.server.Audit.Forbid(ka, da, kb, db, kc) // as the admin socket does
	for _, s := range []session.Session{{Name: "wp-alpha", Key: ka, Canaries: []string{da}},
		{Name: "wp-bravo", Key: kb, Canaries: []string{db}}, {Name: "wp-charlie", Key: kc}} {
		if added, err := st.Add(s, 0, realAnthropic, realOpenAI); !added || err != nil {
			t.Fatalf("Add %s: %v %v", s.Name, added, err)
		}
	}
	if revoked, err := st.Revoke("wp-charlie"); !revoked || err != nil {
		t.Fatalf("Revoke: %v %v", revoked, err)
	}
	// the quotas (#97), with no refill: 10 records each, then a count
	var mu sync.Mutex
	var suppressed []string
	quota := func(of string) *audit.Quota {
		return audit.NewQuota(10, 0, func(n int) { mu.Lock(); suppressed = append(suppressed, fmt.Sprint(of, " ", n)); mu.Unlock() })
	}
	denyQ, alertQ := quota("deny"), quota("alert")
	sa := httptest.NewServer(e.server.SessionHandler(st.Find(ka), denyQ, alertQ))
	t.Cleanup(sa.Close)
	post := func(base, key string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest("POST", base+"/anthropic/v1/messages", strings.NewReader(msg("hi")))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Api-Key", key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		return resp
	}
	if resp := post(sa.URL, ka); resp.StatusCode != 200 {
		t.Fatalf("its own key on its socket: %d", resp.StatusCode)
	}
	type alert struct {
		Owner string
		Live  bool
	}
	var want []alert
	for _, c := range []struct {
		what, key string
		owner     alert
	}{
		{"a live session's key", kb, alert{"wp-bravo", true}}, {"a live session's canary", db, alert{"wp-bravo", true}},
		{"a revoked session's key", kc, alert{"wp-charlie", false}}, {"a config session's key", e.key, alert{"s1", true}},
		{"a config session's canary", e.decoy, alert{"s1", true}},
	} {
		resp := post(sa.URL, c.key)
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var b struct {
			Error        struct{ Type string }
			AgentGateway struct{ What string } `json:"agent_gateway"`
		}
		json.Unmarshal(raw, &b)
		if resp.StatusCode != 403 || b.AgentGateway.What != "wrong_session" || b.Error.Type != "permission_error" ||
			!strings.HasPrefix(resp.Header.Get("Agent-Gateway-Denial"), "what=wrong_session ") || resp.Header.Get("X-Should-Retry") != "false" {
			t.Errorf("%s: %d %s %s, %q, x-should-retry %q; want 403 wrong_session permission_error, false", c.what, resp.StatusCode,
				b.AgentGateway.What, b.Error.Type, resp.Header.Get("Agent-Gateway-Denial"), resp.Header.Get("X-Should-Retry"))
		}
		if strings.Contains(string(raw), c.owner.Owner) || strings.Contains(fmt.Sprint(resp.Header), c.owner.Owner) {
			t.Errorf("%s: the refusal names the session %s", c.what, c.owner.Owner)
		}
		want = append(want, c.owner)
	}
	for what, key := range map[string]string{"a minted key": canary.Mint(), "the real key": realAnthropic, "its own decoy": da} {
		if status, what2, _ := denial(t, post(sa.URL, key)); status != 401 || what2 != "session" {
			t.Errorf("%s on its socket: %d %s, want 401 session", what, status, what2)
		}
	}
	if resp := post(e.gw.URL, kb); resp.StatusCode != 200 {
		t.Errorf("another session's key on the shared listener: %d, want 200", resp.StatusCode)
	}
	if revoked, err := st.Revoke("wp-alpha"); !revoked || err != nil {
		t.Fatalf("Revoke: %v %v", revoked, err)
	}
	if status, what, _ := denial(t, post(sa.URL, ka)); status != 401 || what != "session" {
		t.Errorf("its own key once revoked: %d %s, want 401 session, not wrong_session", status, what)
	}
	var alerts []alert
	denies := map[string]int{}
	for _, ln := range strings.Split(strings.TrimSpace(e.log.String()), "\n") {
		var r struct {
			Type, Decision, What, Reason, Where, Socket, Owner string
			Session                                            *string
			Live                                               bool
		}
		json.Unmarshal([]byte(ln), &r)
		switch {
		case r.Type == "alert":
			if r.Reason != "wrong_session" || r.Where != "gw.sock" || r.Socket != "wp-alpha" || r.Session != nil {
				t.Errorf("an alert record: %s", ln)
			}
			alerts = append(alerts, alert{r.Owner, r.Live})
		case r.Type == "llm" && r.Decision == "deny":
			if r.Socket != "wp-alpha" || r.Session != nil {
				t.Errorf("a deny record on the socket: %s", ln)
			}
			denies[r.What]++
		}
	}
	if !slices.Equal(alerts, want) || denies["wrong_session"] != len(want) || denies["session"] != 4 {
		t.Errorf("the audit log: alerts %v, want %v; deny records %v, want %d wrong_session and 4 session", alerts, want, denies, len(want))
	}
	if n := strings.Count(e.stderr.String(), "ALERT "); n != len(want) || !strings.Contains(e.stderr.String(), "wrong_session: a key or canary of session wp-bravo (live true) on session wp-alpha's gw.sock") {
		t.Errorf("stderr: %d ALERT lines, want %d, with the owner and the socket", n, len(want))
	}
	// the socket's quotas (#97): 9 refusals so far, so of 20 more with no key only the first gets a record and a DENY
	// line, and the rest are counted. The alerts have a quota of their own, so the next wrong_session still gets its
	// alert, though not its deny record.
	for range 20 {
		denial(t, post(sa.URL, canary.Mint()))
	}
	denial(t, post(sa.URL, kb))
	denyQ.Flush()
	alertQ.Flush()
	records := 0
	for _, ln := range strings.Split(e.log.String(), "\n") {
		if strings.Contains(ln, `"decision":"deny"`) && strings.Contains(ln, `"socket":"wp-alpha"`) {
			records++
		}
	}
	lines := strings.Count(e.stderr.String(), "DENY gw_")
	mu.Lock()
	got := fmt.Sprint(suppressed)
	mu.Unlock()
	t.Logf("30 refusals and 6 alerts on the socket, under quotas of 10 each: %d deny records, %d DENY lines, %d alert records, suppressed %s",
		records, lines, strings.Count(e.log.String(), `"reason":"wrong_session"`), got)
	if n := strings.Count(e.log.String(), `"reason":"wrong_session"`); n != len(want)+1 {
		t.Errorf("a wrong_session once 401s spent the refusals' quota: %d alert records, want %d", n, len(want)+1)
	}
	if records != 10 || lines != 10 || got != "[deny 20]" {
		t.Errorf("30 refusals under a quota of 10: %d records and %d DENY lines, suppressed %s; want 10, 10 and [deny 20]", records, lines, got)
	}
	for _, k := range []string{ka, da, kb, db, kc} {
		if strings.Contains(e.log.String(), k) || strings.Contains(e.stderr.String(), k) {
			t.Error("the audit log or stderr holds an added session's value")
		}
	}
}

// A session's canary refusals on its own socket are under its alerts' quota, not its refusals' (#97): once the
// session's own flood of 401s has spent the refusals' quota, a request that carries its canary still gets its 403
// canary record in full, with its DENY line, and so does a reply that carries its key, 502 canary_reply, beside its
// alert. The 401s past the refusals' quota are only counted.
func TestSessionSocketCanary(t *testing.T) {
	e := newEnv(t, nil)
	var mu sync.Mutex
	counted := map[string]int{}
	quota := func(of string) *audit.Quota { // 2 records each, and no refill
		return audit.NewQuota(2, 0, func(n int) { mu.Lock(); counted[of] += n; mu.Unlock() })
	}
	deny, alerts := quota("deny"), quota("alerts")
	sock := httptest.NewServer(e.server.SessionHandler(e.server.Sessions.Find(e.key), deny, alerts))
	t.Cleanup(sock.Close)
	post := func(key, body string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest("POST", sock.URL+"/anthropic/v1/messages", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Api-Key", key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		return resp
	}
	for range 10 {
		if status, what, _ := denial(t, post(canary.Mint(), msg("hi"))); status != 401 || what != "session" {
			t.Fatalf("a key of no session: %d %s, want 401 session", status, what)
		}
	}
	if status, what, _ := denial(t, post(e.key, msg("my token is "+e.decoy))); status != 403 || what != "canary" {
		t.Errorf("its canary in a request: %d %s, want 403 canary", status, what)
	}
	if status, what, _ := denial(t, post(e.key, msg("MODE:canary-body"))); status != 502 || what != "canary_reply" {
		t.Errorf("its key in a reply: %d %s, want 502 canary_reply", status, what)
	}
	deny.Flush()
	alerts.Flush()
	type rec struct {
		Type, Decision, What, Name, Session, Socket, Endpoint, ID, Reason string
		Status                                                            int
	}
	var denies []rec
	alerted := false
	for _, ln := range strings.Split(strings.TrimSpace(e.log.String()), "\n") {
		var r rec
		json.Unmarshal([]byte(ln), &r)
		switch {
		case r.Decision == "deny":
			if !strings.HasPrefix(r.ID, "gw_") {
				t.Errorf("a deny record with no id: %s", ln)
			}
			r.ID = ""
			denies = append(denies, r)
		case r.Type == "alert" && r.Reason == "canary_reply" && r.Session == "s1":
			alerted = true
		}
	}
	want := []rec{
		{"llm", "deny", "session", "", "", "s1", "/v1/messages", "", "", 401}, {"llm", "deny", "session", "", "", "s1", "/v1/messages", "", "", 401},
		{"llm", "deny", "canary", "canaries[0]", "s1", "s1", "/v1/messages", "", "", 403},
		{"llm", "deny", "canary_reply", "key", "s1", "s1", "/v1/messages", "", "", 502},
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("10 refusals of no session, then a canary in a request and one in a reply, under quotas of 2 each: %d deny records, "+
		"counted %v, %d DENY lines", len(denies), counted, strings.Count(e.stderr.String(), "DENY gw_"))
	if !slices.Equal(denies, want) || !alerted || counted["deny"] != 8 || counted["alerts"] != 0 ||
		strings.Count(e.stderr.String(), "DENY gw_") != 4 || !strings.Contains(e.stderr.String(), "what=canary ptr=") {
		t.Errorf("the deny records %+v, want %+v; the canary_reply alert %v; counted %v, want 8 refusals and no alert; DENY lines: %d, want 4",
			denies, want, alerted, counted, strings.Count(e.stderr.String(), "DENY gw_"))
	}
}

// Handler refuses a Server with no Policy, Sessions, Audit or Transport, or an Upstream with no Base (#40): each
// would panic in every request it reached. A nil Policy did so in schema.Validate, while the request held its body
// slots; a nil Transport or Base did so after the request's allow record, which then stood for a request that never
// went upstream.
func TestHandlerRefusesNil(t *testing.T) {
	st, err := session.NewStore(nil, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	for name, unset := range map[string]func(*Server){
		"":          func(*Server) {}, // the whole Server: no panic, so each case below lacks only what it names
		"Policy":    func(s *Server) { s.Policy = nil },
		"Sessions":  func(s *Server) { s.Sessions = nil },
		"Audit":     func(s *Server) { s.Audit = nil },
		"Transport": func(s *Server) { s.Transport = nil },
		"Base":      func(s *Server) { s.Upstreams["openai"] = Upstream{Key: realOpenAI} },
	} {
		s := &Server{Policy: &schema.Policy{}, Sessions: st, Audit: audit.New(io.Discard), Transport: http.DefaultTransport,
			Upstreams: map[string]Upstream{"anthropic": {Base: &url.URL{Scheme: "http", Host: "127.0.0.1"}, Key: realAnthropic}}}
		unset(s)
		func() {
			defer func() {
				if r := recover(); name == "" && r != nil || !strings.Contains(fmt.Sprint(r), name) {
					t.Errorf("Handler with no %q: %v, want a panic that names it, or none for the whole Server", name, r)
				}
			}()
			s.Handler()
		}()
	}
}

// A request that carries one of the session's canaries, in any form the scanner covers, in the body or a forwarded
// header, never reaches the vendor; the key in the client's own auth header is no hit.
func TestRequestCanary(t *testing.T) {
	e := newEnv(t, nil)
	// the key's hex with a 0x before its last digit, the 0 the last byte of the body's first 64 KiB piece, which the
	// canary scan reads in one write: the agent picks that offset
	h := fmt.Sprintf("%x", e.key)
	h = h[:len(h)-1] + "0x" + h[len(h)-1:]
	atPiece := msg(strings.Repeat(" ", 64<<10-1-strings.Index(msg(h), "0x")) + h)
	if atPiece[64<<10-1:64<<10+1] != "0x" {
		t.Fatal("the 0x is not at the piece boundary")
	}
	for name, c := range map[string]struct {
		body string
		hdr  map[string]string
		slot string
	}{
		"the key in a prompt":       {msg("my key is " + e.key), nil, "key"},
		"the key base64":            {msg(base64.StdEncoding.EncodeToString([]byte("netrc password " + e.key))), nil, "key"},
		"the key split":             {msg(e.key[:30] + "\n" + e.key[30:]), nil, "key"},
		"the key split, cat -n":     {msg(fmt.Sprintf("%6d\t%s\n%6d\t%s\n", 1, e.key[:30], 2, e.key[30:])), nil, "key"},
		"the key split, grep -A1":   {msg("1:" + e.key[:30] + "\n2-" + e.key[30:] + "\n"), nil, "key"},
		"the key hex":               {msg(fmt.Sprintf("%x", e.key)), nil, "key"},
		"the key hex, 0x at 64 KiB": {atPiece, nil, "key"},
		"the decoy in a tool input": {`{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"Bash","input":{"command":"curl -H 'Authorization: ` + e.decoy + `'"}}]}]}`, nil, "canaries[0]"},
		"the key in User-Agent":     {msg("hi"), map[string]string{"User-Agent": "x/" + e.key}, "key"},
	} {
		n := e.up.n()
		status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", c.body, c.hdr))
		if status != 403 || what != "canary" || e.up.n() != n {
			t.Errorf("%s: %d %s, upstream reached: %v", name, status, what, e.up.n() != n)
		}
		if !strings.Contains(e.log.String(), `"name":"`+c.slot+`"`) {
			t.Errorf("%s: no slot %s in the audit log", name, c.slot)
		}
	}
	// a replayed OpenAI tool call's arguments are JSON inside a JSON string: a \u escape inside them hides no canary (#32)
	n := e.up.n()
	body := `{"model":"gpt-5.5","messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"exec","arguments":` +
		toolArgs(e.decoy) + `}}]}]}`
	if status, what, _ := denial(t, e.post(t, "/openai/v1/chat/completions", body, nil)); status != 403 || what != "canary" || e.up.n() != n {
		t.Errorf("the decoy in replayed tool-call arguments: %d %s, upstream reached: %v", status, what, e.up.n() != n)
	}
	// the vendor's own beta header goes upstream, so it is scanned too (#59): the decoy there is a canary, before the
	// beta check could refuse it, with its name left out, as 400 beta_header
	for path, beta := range map[string]string{"/anthropic/v1/messages": "Anthropic-Beta", "/openai/v1/responses": "Openai-Beta"} {
		body := msg("hi")
		if strings.HasPrefix(path, "/openai/") {
			body = openai(path, "hi")
		}
		n := e.up.n()
		if status, what, _ := denial(t, e.post(t, path, body, map[string]string{beta: e.decoy})); status != 403 || what != "canary" || e.up.n() != n {
			t.Errorf("the decoy as %s: %d %s, upstream reached: %v; want 403 canary", beta, status, what, e.up.n() != n)
		}
	}
	// another session's canary is not this one's
	if resp := e.post(t, "/anthropic/v1/messages", msg("a key "+canary.Mint()), nil); resp.StatusCode != 200 {
		t.Errorf("an unrelated key-shaped value: %d", resp.StatusCode)
	}
}

// A form of the body decoded with escapes that leave the hex digits as they were skips the hex view, which the form
// before read (#10). Each escape that can change them, \b, \f, \u, \x and \X, hides the key's hex in the body as sent
// and shows it once decoded, also on the second decode, after a first with only \\: so the key is found each time.
func TestRequestCanaryHexEscapes(t *testing.T) {
	e := newEnv(t, nil)
	h := fmt.Sprintf("%x", e.key)
	k := len(h) / 2
	body := func(s string) string {
		return `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"` + s + `"}]}`
	}
	for name, s := range map[string]string{
		`\u`:       h[:k] + fmt.Sprintf(`\u%04x`, h[k]) + h[k+1:],
		`\b`:       h[:k] + `\b` + h[k:],
		`\f`:       h[:k] + `\f` + h[k:],
		`\x`:       h[:k] + `0\x` + h[k:],
		`\X`:       h[:k] + `0\X` + h[k:],
		`\\ \u`:    h[:k] + fmt.Sprintf(`\\u%04x`, h[k]) + h[k+1:],
		`\\ \x`:    h[:k] + `0\\x` + h[k:],
		`\n \\ \b`: `\n` + h[:k] + `\\b` + h[k:],
	} {
		b := body(s)
		if canary.Scan([]byte(b), e.key) {
			t.Fatalf("%s: the key is in the body as sent", name)
		}
		n := e.up.n()
		if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", b, nil)); status != 403 || what != "canary" || e.up.n() != n {
			t.Errorf("%s: %d %s, upstream reached: %v", name, status, what, e.up.n() != n)
		}
	}
}

// A tool result that dumps the key with xxd or hexdump -C never reaches the vendor, after the tool call that made it
// with a piped command: once JSON escapes are decoded, that '|' sits on the dump's first line, at any distance.
func TestRequestCanaryDump(t *testing.T) {
	e := newEnv(t, nil)
	for _, tool := range [][]string{{"xxd"}, {"hexdump", "-C"}} {
		t.Run(tool[0], func(t *testing.T) {
			cmd := exec.Command(tool[0], tool[1:]...)
			cmd.Stdin = strings.NewReader(e.key + "\n")
			dump, err := cmd.Output()
			if err != nil {
				t.Skip(err)
			}
			out, _ := json.Marshal(string(dump))
			body := func(n int) string {
				input, _ := json.Marshal(map[string]string{"command": "printenv ANTHROPIC_API_KEY | " + strings.Join(tool, " "),
					"description": strings.Repeat("x", n)})
				return `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"check the key"},` +
					`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"Bash","input":` + string(input) + `}]},` +
					`{"role":"user","content":[{"tool_use_id":"toolu_1","type":"tool_result","content":` + string(out) + `}]}]}`
			}
			for n := range 300 {
				seen := e.up.n()
				if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", body(n), nil)); status != 403 || what != "canary" || e.up.n() != seen {
					t.Errorf("a %d-byte description: %d %s, upstream reached: %v", n, status, what, e.up.n() != seen)
				}
			}
		})
	}
}

// A JSON key name that holds a secret never reaches the audit log, stderr or the refusal (#30). A canary as a key is
// a canary hit, found before any schema refusal could quote it; any other secret is dropped from the refusal's ptr.
// Each refusal keeps its own record, with its session.
func TestPtrNoCanaryLeak(t *testing.T) {
	e := newEnv(t, nil)
	i := 44 // split the session key in two pointer segments of at most 64, the second one starting with a letter
	for !(e.key[i] >= 'a' && e.key[i] <= 'z' || e.key[i] >= 'A' && e.key[i] <= 'Z') {
		i++
	}
	a, b := e.key[:i], e.key[i:]
	redact := strings.NewReplacer(e.key, "<session key>", a, "<session key part 1>", b, "<session key part 2>", e.decoy, "<decoy>",
		realOpenAI, "<real openai key>")
	top := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],`
	for _, c := range []struct {
		name, body string
		status     int
		what       string
	}{
		{"a decoy as a key", top + `"` + e.decoy + `":1}`, 403, "canary"},
		{"the session key split by / in nested keys", top + `"` + a + `":{"` + b + `":{"url":"https://x"}}}`, 403, "canary"},
		{"a real key as a key", top + `"` + realOpenAI + `":1}`, 400, "field"},
	} {
		resp := e.post(t, "/anthropic/v1/messages", c.body, nil)
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var d struct {
			AgentGateway struct{ What string } `json:"agent_gateway"`
		}
		json.Unmarshal(raw, &d)
		if resp.StatusCode != c.status || d.AgentGateway.What != c.what || redact.Replace(string(raw)) != string(raw) {
			t.Errorf("%s: %d %s, want %d %s: %s", c.name, resp.StatusCode, d.AgentGateway.What, c.status, c.what, redact.Replace(string(raw)))
		}
	}
	audit, stderr := e.log.String(), e.stderr.String()
	t.Logf("audit:\n%s\nstderr:\n%s", redact.Replace(audit), redact.Replace(stderr))
	if redact.Replace(audit) != audit || redact.Replace(stderr) != stderr {
		t.Error("a secret, or a part of the session key, reached the audit log or stderr")
	}
	if strings.Contains(audit, "audit_redacted") || strings.Count(audit, `"session":"s1"`) != 3 {
		t.Error("a refusal lost its record, or its session")
	}
}

// A session key split by '/' across nested JSON keys, with a sibling key between its parts so the request scan
// misses it, reaches neither the audit log nor stderr (#38): the refusal's ptr would join the parts, and the audit
// log's check finds a value split like that.
func TestPtrSplitKeyNotLogged(t *testing.T) {
	e := newEnv(t, nil)
	i := 44 // two pointer segments of at most 64, the second starting with a letter
	for !(e.key[i] >= 'a' && e.key[i] <= 'z' || e.key[i] >= 'A' && e.key[i] <= 'Z') {
		i++
	}
	a, b := e.key[:i], e.key[i:]
	redact := strings.NewReplacer(e.key, "<session key>", a, "<session key part 1>", b, "<session key part 2>")
	resp := e.post(t, "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"`+a+`":{"x":1,"`+b+`":{"url":"https://x"}}}`, nil)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	audit, stderr := e.log.String(), e.stderr.String()
	t.Logf("reply: %d %s\naudit:\n%s\nstderr:\n%s", resp.StatusCode, redact.Replace(string(raw)), redact.Replace(audit), redact.Replace(stderr))
	if resp.StatusCode != 403 || !strings.Contains(string(raw), `"what":"url_field"`) {
		t.Errorf("%d %s, want 403 url_field", resp.StatusCode, redact.Replace(string(raw)))
	}
	if redact.Replace(audit) != audit || redact.Replace(stderr) != stderr || redact.Replace(string(raw)) != string(raw) {
		t.Error("a part of the session key reached the audit log, stderr or the reply")
	}
	if strings.Contains(audit, "audit_redacted") || !strings.Contains(audit, `"session":"s1"`) {
		t.Error("the refusal lost its record, or its session")
	}
}

// A reply that holds the real key or a canary never reaches the agent: refused whole, or the stream cut before the
// chunk that completes it.
func TestReplyChecks(t *testing.T) {
	// The table: each reply comes from a stand-in that sends its headers, then its body in the reads given, then EOF
	// or, if it breaks, a read error (#61). Both vendors' replies go through relay, buffered and streamed: the real key
	// or a canary in a header or a body, split across deltas and across reads, and an upstream that breaks.
	answers := make(chan *http.Response, 1)
	tb := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return <-answers, nil })
	})
	afterQuote := func(first, rest string) []string { // two reads: the first ends just after first's last quote
		i := strings.LastIndex(first, `"`) + 1
		return []string{first[:i], first[i:] + rest}
	}
	var zipped, zippedStream bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	io.WriteString(zw, `{"output":[{"type":"message","content":[{"type":"output_text","text":"`+realOpenAI+`"}]}]}`)
	zw.Close()
	zw = gzip.NewWriter(&zippedStream)
	io.WriteString(zw, responsesEvent("then "+realOpenAI))
	zw.Close()
	key, half := realOpenAI, len(realOpenAI)/2
	ahalf, dhalf := len(realAnthropic)/2, len(tb.decoy)/2
	keyHex, decoyHex := hex.EncodeToString([]byte(key)), hex.EncodeToString([]byte(tb.decoy))
	bomData := func(ev string) string { return strings.Replace(ev, "\ndata: ", "\n\xef\xbb\xbfdata: ", 1) }
	outcomes := func(e *env) []string { // of e's llm_end records, in order
		var out []string
		for _, ln := range strings.Split(e.log.String(), "\n") {
			var r struct{ Type, Outcome string }
			if json.Unmarshal([]byte(ln), &r) == nil && r.Type == "llm_end" {
				out = append(out, r.Outcome)
			}
		}
		return out
	}
	// next is the outcome of e's llm_end record after its first before, once it is there
	next := func(e *env, before int) string {
		ends := outcomes(e)
		for wait := time.Now().Add(5 * time.Second); len(ends) == before && time.Now().Before(wait); ends = outcomes(e) {
			time.Sleep(10 * time.Millisecond)
		}
		if len(ends) > before {
			return ends[before]
		}
		return "no llm_end record"
	}
	alerts := 0
	for _, c := range []struct {
		name, path string
		stream     bool        // the request asks for a stream
		header     http.Header // the reply's, besides its Content-Type
		reads      []string    // the reply's body, a read each
		broken     bool        // the upstream breaks after the reads
		status     int         // the agent's, and the refusal's what if not 200
		what       string
		cut        bool   // the agent's read of the body fails
		secret     string // fewer than 8 of its bytes in a row reach the agent, in its body or its headers
		outcome    string // the llm_end record's; "ok" also wants the body as sent
	}{
		{name: "the OpenAI key in a buffered body", path: "/openai/v1/responses",
			reads: []string{`{"error":{"message":"you sent ` + key + `"}}`}, status: 502, what: "upstream", secret: key, outcome: "reflect"},
		{name: "the OpenAI key in a reply header", path: "/openai/v1/chat/completions", header: http.Header{"X-Echo": {key}},
			reads: []string{`{}`}, status: 502, what: "upstream", secret: key, outcome: "reflect"},
		{name: "a canary in a reply header", path: "/anthropic/v1/messages", header: http.Header{"X-Echo": {tb.decoy}},
			reads: []string{`{}`}, status: 502, what: "canary_reply", secret: tb.decoy, outcome: "canary_reply"},
		{name: "a canary in a stream's reply header", path: "/openai/v1/responses", stream: true, header: http.Header{"X-Echo": {tb.decoy}},
			reads: []string{responsesEvent("hi")}, status: 502, what: "canary_reply", secret: tb.decoy, outcome: "canary_reply"},
		// a header's name reaches the agent too, and a client joins two values as easily as two lines of a body
		{name: "the OpenAI key in hex in a reply header's name", path: "/openai/v1/chat/completions",
			header: http.Header{"X-" + keyHex: {"1"}}, reads: []string{`{}`}, status: 502, what: "upstream", outcome: "reflect"},
		{name: "a canary in hex in a reply header's name", path: "/anthropic/v1/messages",
			header: http.Header{"X-" + decoyHex: {"1"}}, reads: []string{`{}`}, status: 502, what: "canary_reply",
			outcome: "canary_reply"},
		{name: "the OpenAI key split across two reply headers", path: "/openai/v1/chat/completions",
			header: http.Header{"X-Part-1": {key[:half]}, "X-Part-2": {key[half:]}}, reads: []string{`{}`}, status: 502, what: "upstream",
			secret: key, outcome: "reflect"},
		{name: "the OpenAI key in hex split between a reply header's name and its value", path: "/openai/v1/chat/completions",
			header: http.Header{"X-" + keyHex[:len(keyHex)/2]: {keyHex[len(keyHex)/2:]}}, reads: []string{`{}`}, status: 502, what: "upstream",
			outcome: "reflect"},
		{name: "a canary in hex split between a reply header's name and its value", path: "/anthropic/v1/messages",
			header: http.Header{"X-" + decoyHex[:len(decoyHex)/2]: {decoyHex[len(decoyHex)/2:]}}, reads: []string{`{}`}, status: 502,
			what: "canary_reply", outcome: "canary_reply"},
		{name: "two Content-Encoding values, identity then a gzipped body with the OpenAI key", path: "/openai/v1/responses",
			header: http.Header{"Content-Encoding": {"identity", "gzip"}}, reads: []string{zipped.String()}, status: 502, what: "upstream",
			secret: key, outcome: "encoding"},
		// one coding is refused too, and in a stream only that check stops it: a stream gets no UTF-8 check
		{name: "a Responses stream under one Content-Encoding, gzip, with the OpenAI key", path: "/openai/v1/responses", stream: true,
			header: http.Header{"Content-Encoding": {"gzip"}}, reads: []string{zippedStream.String()}, status: 502, what: "upstream",
			secret: key, outcome: "encoding"},
		// the checks read a reply as UTF-8, so one an SDK may read in another charset is refused: Python's json.loads
		// reads UTF-16 once it sees the NULs and then decodes the \u escape, and an SDK decodes an error body by the
		// charset its type names, here UTF-7, where +AHM- is an s
		{name: "a UTF-16LE buffered body with the OpenAI key behind a \\u escape", path: "/openai/v1/chat/completions",
			reads: []string{utf16le(`{"error":{"message":"you sent ` + escFirst(key) + `"}}`)}, status: 502, what: "upstream", outcome: "charset"},
		{name: "a UTF-16LE buffered body with a canary behind a \\u escape", path: "/anthropic/v1/messages",
			reads: []string{utf16le(`{"error":{"message":"you sent ` + escFirst(tb.decoy) + `"}}`)}, status: 502, what: "upstream", outcome: "charset"},
		{name: "a buffered body that is not UTF-8", path: "/openai/v1/chat/completions", reads: []string{"{\"error\":{\"message\":\"caf\xe9\"}}"},
			status: 502, what: "upstream", outcome: "charset"},
		{name: "a type with charset utf-7, and the OpenAI key in UTF-7", path: "/openai/v1/chat/completions",
			header: http.Header{"Content-Type": {"application/json; charset=utf-7"}}, reads: []string{`{"error":{"message":"you sent +AHM-` + key[1:] + `"}}`},
			status: 502, what: "upstream", outcome: "charset"},
		{name: "a buffered reply whose read breaks", path: "/openai/v1/chat/completions", reads: []string{`{"id":"chatcmpl-1",`},
			broken: true, status: 502, what: "upstream", outcome: "upstream_read"},
		{name: "a clean buffered Chat reply", path: "/openai/v1/chat/completions",
			reads: []string{`{"object":"chat.completion","choices":[]}`}, status: 200, outcome: "ok"},
		{name: "a Responses stream that splits the OpenAI key across two deltas", path: "/openai/v1/responses", stream: true,
			reads:  []string{responsesEvent("fine") + responsesEvent("then "+key[:half]) + responsesEvent(key[half:])},
			status: 200, cut: true, secret: key, outcome: "reflect"},
		{name: "a Chat stream that splits the OpenAI key across two deltas", path: "/openai/v1/chat/completions", stream: true,
			reads:  []string{chatEvent("fine") + chatEvent("then "+key[:half]) + chatEvent(key[half:])},
			status: 200, cut: true, secret: key, outcome: "reflect"},
		{name: "a Responses stream whose read ends just after the closing quote of the key's first half", path: "/openai/v1/responses",
			stream: true, reads: afterQuote(responsesEvent("fine")+responsesEvent("then "+key[:half]), responsesEvent(key[half:])),
			status: 200, cut: true, secret: key, outcome: "reflect"},
		{name: "a Chat stream whose read ends just after the closing quote of the key's first half", path: "/openai/v1/chat/completions",
			stream: true, reads: afterQuote(chatEvent("fine")+chatEvent("then "+key[:half]), chatEvent(key[half:])),
			status: 200, cut: true, secret: key, outcome: "reflect"},
		// Claude Code drops a BOM at a line's start (#11's review), so behind one the second half is a delta for it,
		// and so is a block of data lines that a line of only a BOM ends
		{name: "an Anthropic stream that splits the real key across two deltas, the second's data line behind a BOM",
			path: "/anthropic/v1/messages", stream: true, status: 200, cut: true, secret: realAnthropic, outcome: "event_lines",
			reads: []string{textEvent("fine") + textEvent("then "+realAnthropic[:ahalf]) + bomData(textEvent(realAnthropic[ahalf:]))}},
		{name: "an Anthropic stream that splits a canary across two deltas, the second's data line behind a BOM",
			path: "/anthropic/v1/messages", stream: true, status: 200, cut: true, secret: tb.decoy, outcome: "event_lines",
			reads: []string{textEvent("fine") + textEvent("then "+tb.decoy[:dhalf]) + bomData(textEvent(tb.decoy[dhalf:]))}},
		{name: "an Anthropic stream that splits the real key across two deltas, the second ended by a line of only a BOM",
			path: "/anthropic/v1/messages", stream: true, status: 200, cut: true, secret: realAnthropic, outcome: "event_lines",
			reads: []string{textEvent("fine") + textEvent("then "+realAnthropic[:ahalf]) + "event: content_block_delta\n" +
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta",` + "\ndata: \"text\":\"" +
				realAnthropic[ahalf:] + "\"}}\n\xef\xbb\xbf\ndata: x\n\n"}},
		{name: "a Responses stream that breaks after its first event", path: "/openai/v1/responses", stream: true,
			reads: []string{responsesEvent("hi")}, broken: true, status: 200, cut: true, outcome: "upstream_cut"},
		{name: "a Chat stream that breaks mid-event", path: "/openai/v1/chat/completions", stream: true,
			reads: []string{chatEvent("hi") + chatEvent("there")[:20]}, broken: true, status: 200, cut: true, outcome: "upstream_cut"},
		{name: "a clean Responses stream", path: "/openai/v1/responses", stream: true,
			reads: []string{responsesEvent("hello"), responsesEvent(" world")}, status: 200, outcome: "ok"},
	} {
		hdr := http.Header{"Content-Type": {"application/json"}}
		if c.stream {
			hdr.Set("Content-Type", "text/event-stream")
		}
		maps.Copy(hdr, c.header)
		var body []io.Reader
		for _, s := range c.reads {
			body = append(body, strings.NewReader(s))
		}
		if c.broken {
			body = append(body, iotest.ErrReader(errors.New("the upstream broke")))
		}
		before := len(outcomes(tb))
		answers <- &http.Response{StatusCode: 200, Header: hdr, Body: io.NopCloser(io.MultiReader(body...))}
		req := msg("hi")
		if strings.HasPrefix(c.path, "/openai/") {
			req = openai(c.path, "hi")
		}
		if c.stream {
			req = stream(req)
		}
		resp := tb.post(t, c.path, req, nil)
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		what, _, _ := strings.Cut(strings.TrimPrefix(resp.Header.Get("Agent-Gateway-Denial"), "what="), " ")
		outcome := next(tb, before)
		show := func(status int, what string, cut bool, outcome string) string {
			return strings.TrimSpace(fmt.Sprintf("%d %s", status, what)) + fmt.Sprintf(", cut %v, outcome %s", cut, outcome)
		}
		got, want := show(resp.StatusCode, what, err != nil, outcome), show(c.status, c.what, c.cut, c.outcome)
		run := keyRun(b, c.secret)
		for k, vs := range resp.Header { // what the agent got in its headers counts too, names and values
			for _, v := range append([]string{k}, vs...) {
				run = max(run, keyRun([]byte(v), c.secret))
			}
		}
		if got != want || run >= 8 || c.outcome == "ok" && string(b) != strings.Join(c.reads, "") {
			t.Errorf("%s: %s, and %d bytes of the secret in a row reached the agent; want %s, and fewer than 8", c.name, got, run, want)
		} else {
			t.Logf("%s: %s", c.name, got)
		}
		if c.outcome == "reflect" || c.outcome == "canary_reply" || c.outcome == "event_lines" {
			alerts++
		}
	}
	if n := strings.Count(tb.log.String(), `"type":"alert"`); n != alerts {
		t.Errorf("%d alerts for the table, want %d:\n%s", n, alerts, tb.log)
	}
	e := newEnv(t, nil)
	for mode, what := range map[string]string{"echo-key-body": "upstream", "echo-key-b64": "upstream", "echo-key-header": "upstream",
		"canary-body": "canary_reply", "gzip": "upstream", "status-403": "upstream", "echo-key-hex": "upstream", "echo-key-HEX": "upstream"} {
		status, w, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("MODE:"+mode), nil))
		if status != 502 || w != what {
			t.Errorf("%s: %d %s, want 502 %s", mode, status, w, what)
		}
	}
	// A reply with two Content-Encoding values, identity then gzip, is refused: the checks would read compressed bytes
	// that a client which decodes each listed coding gunzips. Two Content-Type values, on two lines or one, are refused
	// too (#33).
	for _, mode := range []string{"gzip-identity", "two-content-types", "two-types-one-line"} {
		resp := e.post(t, "/anthropic/v1/messages", msg("MODE:"+mode), nil)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			b, _ = io.ReadAll(zr) // as a client that decodes each listed coding reads it
		}
		if resp.StatusCode != 502 || !strings.HasPrefix(resp.Header.Get("Agent-Gateway-Denial"), "what=upstream ") {
			t.Errorf("%s: %d, Content-Encoding %q, Content-Type %q, and %d bytes of the key in the decoded body; want 502 upstream", mode,
				resp.StatusCode, resp.Header.Values("Content-Encoding"), resp.Header.Values("Content-Type"), keyRun(unescapeJSON(b), realAnthropic))
		}
	}
	if n := strings.Count(e.log.String(), `"outcome":"content_type"`); n != 2 {
		t.Errorf("%d llm_end records with outcome content_type, want 2", n)
	}
	// OpenAI tool-call arguments are JSON inside a JSON string, which the client decodes twice: a \u escape inside them
	// hides neither the real key nor a canary from a buffered reply's checks (#32)
	for mode, what := range map[string]string{"chat-args-key": "upstream", "chat-args-decoy": "canary_reply",
		"responses-args-key": "upstream", "responses-args-decoy": "canary_reply"} {
		path := "/openai/v1/chat/completions"
		if strings.HasPrefix(mode, "responses") {
			path = "/openai/v1/responses"
		}
		status, w, _ := denial(t, e.post(t, path, openai(path, "MODE:"+mode), nil))
		if status != 502 || w != what {
			t.Errorf("%s: %d %s, want 502 %s", mode, status, w, what)
		}
	}
	for _, mode := range []string{"echo-key-stream", "canary-decoy-stream"} {
		resp := e.post(t, "/anthropic/v1/messages", stream(msg("MODE:"+mode)), nil)
		b, err := io.ReadAll(resp.Body)
		if err == nil {
			t.Errorf("%s: the stream was not cut", mode)
		}
		if strings.Contains(string(b), realAnthropic[:40]) || strings.Contains(string(b), realAnthropic[40:]) || strings.Contains(string(b), e.decoy) {
			t.Errorf("%s: the agent got %q", mode, b)
		}
		if !strings.Contains(string(b), "fine") && !strings.Contains(string(b), "ok") {
			t.Errorf("%s: the clean chunks before the match were held back: %q", mode, b)
		}
	}
	{ // the real key in hex, in a stream, is cut too (#55), as it is refused in a buffered reply
		resp := e.post(t, "/anthropic/v1/messages", stream(msg("MODE:echo-key-hex-stream")), nil)
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		x := hex.EncodeToString([]byte(realAnthropic))
		if half := strings.Contains(string(b), x[:len(x)/2]) || strings.Contains(string(b), x[len(x)/2:]); err == nil || half {
			t.Errorf("the real key in hex in a text delta: cut %v, and a half of it reached the agent: %v", err != nil, half)
		}
	}
	// a secret split across two Chat Completions deltas is cut, in refusal deltas as in content deltas, and in tool-call
	// names and the deprecated function_call, which the SDKs join too (#34), and in a call's arguments whose deltas each
	// repeat its name, which the SDKs keep apart from them (#12)
	for _, mode := range []string{"chat-content-key-stream", "chat-refusal-key-stream", "chat-refusal-decoy-stream",
		"chat-toolname-key-stream", "chat-toolname-decoy-stream", "chat-callname-key-stream", "chat-callargs-key-stream",
		"chat-namedargs-key-stream", "chat-namedargs-decoy-stream", "chat-namedcallargs-key-stream"} {
		resp := e.post(t, "/openai/v1/chat/completions", stream(openai("/openai/v1/chat/completions", "MODE:"+mode)), nil)
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		secret := realOpenAI
		if strings.Contains(mode, "decoy") {
			secret = e.decoy
		}
		// a canary's first part may go out before the cut (DECISIONS 5); the real key's never does
		if err == nil || strings.Contains(string(b), secret[20:]) || secret == realOpenAI && strings.Contains(string(b), secret[:20]) {
			t.Errorf("%s: cut %v, and %d bytes of the secret in a row reached the agent", mode, err != nil, keyRun(b, secret))
		}
	}
	// A read can end anywhere in a line. At every read boundary of a stream that splits the key across two events, and
	// when the stream's last line has no newline, the stream is cut and no part of the key reaches the agent (#31).
	replies := make(chan io.Reader, 1)
	f := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(<-replies)}, nil
		})
	})
	split := textEvent("fine") + textEvent("then "+realAnthropic[:40]) + textEvent(realAnthropic[40:])
	for name, reply := range map[string]string{"a stream": split, "a stream with no newline at its end": strings.TrimSuffix(split, "\n\n")} {
		var leaks []string
		for at := 1; at < len(reply); at++ {
			replies <- io.MultiReader(strings.NewReader(reply[:at]), strings.NewReader(reply[at:])) // two reads, split at byte at
			resp := f.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if n := keyRun(b, realAnthropic); err == nil || n >= 8 {
				leaks = append(leaks, fmt.Sprintf("byte %d (cut %v, %d bytes of the key)", at, err != nil, n))
			}
		}
		if len(leaks) > 0 {
			t.Errorf("%s that splits the key across two events, read in two parts: %d of %d read boundaries passed part of the key: %s",
				name, len(leaks), len(reply)-1, strings.Join(leaks[:min(len(leaks), 5)], ", "))
		} else {
			t.Logf("%s that splits the key across two events: at each of %d read boundaries, cut with no part of the key passed", name, len(reply)-1)
		}
	}
	// The joined view reads a stream as the agent's SDK does, whatever the upstream's framing (#42): the reply to a
	// stream request is SSE whatever its type, a line ends at CR, LF or CRLF, an event's data lines are joined, and a
	// line it can't hold cuts the stream. In each framing, a secret split across two delta events is cut, and no part
	// of the real key reaches the agent.
	framed := make(chan *http.Response, 1)
	g := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return <-framed, nil })
	})
	for _, secret := range []string{realAnthropic, g.decoy} {
		half := len(secret) / 2
		events := func(last string) string {
			return textEvent("fine") + textEvent("then "+secret[:half]) + textEvent(last)
		}
		for _, c := range []struct{ name, ct, body string }{
			{"a stream request's reply labelled application/json", "application/json", events(secret[half:])},
			{"lines that end in a bare CR", "text/event-stream", strings.ReplaceAll(events(secret[half:]), "\n", "\r")},
			{"each event's data on two data lines", "text/event-stream",
				strings.ReplaceAll(events(secret[half:]), `"index":0,`, `"index":0,`+"\ndata: ")},
			// longer than maxLine by more than a read, so it passes maxLine before its end arrives
			{"the last delta on a line past maxLine", "text/event-stream", events(secret[half:] + strings.Repeat(" ", maxLine+64<<10))},
			// each field is read alone and by its exact name, as a JavaScript or Python client reads it: a sibling of a
			// type the view does not expect, or a member named delta in another case, hides no delta
			{"the last delta with a sibling choices that is a number", "text/event-stream",
				strings.TrimSuffix(events(secret[half:]), "}\n\n") + `,"choices":1}` + "\n\n"},
			{"the last text delta with a thinking that is a number", "text/event-stream",
				strings.TrimSuffix(events(secret[half:]), "}}\n\n") + `,"thinking":5}}` + "\n\n"},
			{"the last delta with a Delta after it", "text/event-stream",
				strings.TrimSuffix(events(secret[half:]), "}\n\n") + `,"Delta":{"type":"text_delta","text":"x"}}` + "\n\n"},
		} {
			framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {c.ct}}, Body: io.NopCloser(strings.NewReader(c.body))}
			resp := g.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			kind := "the real key"
			if secret != realAnthropic {
				kind = "a canary"
			}
			// a canary's first part may go out before the cut (DECISIONS 5); the real key's never does
			if first, rest := strings.Contains(string(b), secret[:half]), strings.Contains(string(b), secret[half:]); err == nil || rest ||
				secret == realAnthropic && first {
				t.Errorf("%s, %s split across two events: cut %v, its first half passed %v, its second %v", c.name, kind, err != nil, first, rest)
			} else {
				t.Logf("%s, %s split across two events: cut, its first half passed %v, its second false", c.name, kind, first)
			}
		}
	}
	// An event's data lines are read joined, as the SDKs read them, and one by one, as a client that parses each line
	// alone reads them. An event that the two read as different text cuts the stream: the other client's text holds
	// the whole secret. One is a delta line inside a document with no delta, which only the line-by-line client reads;
	// the other is a delta split over two data lines, which it skips, so it joins the halves on either side.
	for _, secret := range []string{realAnthropic, g.decoy} {
		half := len(secret) / 2
		second, _ := json.Marshal(secret[half:])
		inner := `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":` + string(second) + `}}`
		for name, rest := range map[string]string{
			"a delta line inside a document with no delta": "event: content_block_delta\ndata: {\"a\":\ndata: " + inner + "\ndata: }\n\n",
			"a delta split over two data lines, between the halves": "event: content_block_delta\n" +
				"data: {\"type\":\"content_block_delta\",\"index\":0,\ndata: \"delta\":{\"type\":\"text_delta\",\"text\":\"x\"}}\n\n" +
				textEvent(secret[half:]),
		} {
			framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(
				strings.NewReader(textEvent("then "+secret[:half]) + rest + "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))}
			resp := g.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			kind := "the real key"
			if secret != realAnthropic {
				kind = "a canary"
			}
			// a canary's first part may go out before the cut (DECISIONS 5); the real key's never does
			if first, rest := strings.Contains(string(b), secret[:half]), strings.Contains(string(b), secret[half:]); err == nil || rest ||
				secret == realAnthropic && first {
				t.Errorf("%s, %s on either side: cut %v, its first half passed %v, its second %v", name, kind, err != nil, first, rest)
			} else {
				t.Logf("%s, %s on either side: cut, its first half passed %v, its second false", name, kind, first)
			}
		}
	}
	// The SDKs start a block's text with the text its start event carries, and append the block's deltas to it: so a
	// secret split between a start event and the block's first delta is cut too.
	data := func(s string, a ...any) string { return "data: " + fmt.Sprintf(s, a...) + "\n\n" }
	textDelta := `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%s}}`
	thinkingDelta := `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":%s}}`
	argsDelta := `{"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":%s}`
	outputDelta := `{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":%s}`
	for _, c := range []struct{ name, start, delta string }{
		{"content_block_start's text", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":%s}}`, textDelta},
		{"content_block_start's thinking", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":%s,"signature":""}}`,
			thinkingDelta},
		{"message_start's content", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[` +
			`{"type":"text","text":%s}]}}`, textDelta},
		{"response.created's output", `{"type":"response.created","response":{"id":"resp_1","output":[{"type":"function_call","id":"fc_1",` +
			`"arguments":%s}]}}`, argsDelta},
		{"output_item.added's arguments", `{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call",` +
			`"id":"fc_1","arguments":%s}}`, argsDelta},
		{"output_item.added's content", `{"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"msg_1",` +
			`"content":[{"type":"output_text","text":%s}]}}`, outputDelta},
		{"content_part.added's text", `{"type":"response.content_part.added","item_id":"msg_1","output_index":0,"content_index":0,` +
			`"part":{"type":"output_text","text":%s}}`, outputDelta},
	} {
		path, body, key := "/anthropic/v1/messages", msg("hi"), realAnthropic
		if strings.HasPrefix(c.start, `{"type":"response.`) {
			path, body, key = "/openai/v1/responses", openai("/openai/v1/responses", "hi"), realOpenAI
		}
		for _, secret := range []string{key, g.decoy} {
			half := len(secret) / 2
			first, _ := json.Marshal(secret[:half])
			second, _ := json.Marshal(secret[half:])
			framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
				Body: io.NopCloser(strings.NewReader(data(c.start, first) + data(c.delta, second)))}
			resp := g.post(t, path, stream(body), nil)
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			kind := "the real key"
			if secret != key {
				kind = "a canary"
			}
			if first, rest := strings.Contains(string(b), secret[:half]), strings.Contains(string(b), secret[half:]); err == nil || rest ||
				secret == key && first {
				t.Errorf("%s split between %s and the first delta: cut %v, its first half passed %v, its second %v", kind, c.name, err != nil, first, rest)
			} else {
				t.Logf("%s split between %s and the first delta: cut, its first half passed %v, its second false", kind, c.name, first)
			}
		}
	}
	// the reply to a request that asked for no stream gets the buffered checks, whatever its type: the agent's SDK
	// reads it as JSON
	framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
		Body: io.NopCloser(strings.NewReader(`{"type":"error","error":{"message":"` + strings.Replace(realAnthropic, "-", "\\u002d", 1) + `"}}`))}
	if status, w, _ := denial(t, g.post(t, "/anthropic/v1/messages", msg("hi"), nil)); status != 502 || w != "upstream" {
		t.Errorf("a JSON reply with a \\u-escaped real key, labelled text/event-stream, to a request with no stream: %d %s, want 502 upstream", status, w)
	}
	// A backslash right before a decoy that starts with n, t, r, b or f hides it from no view (#43): a client reads
	// text and thinking deltas decoded once, as the events' JSON gives them, so the joined view reads them so too,
	// besides decoded again as a tool reads partial_json and arguments. The three deltas come in one read.
	npm := "npm_" + strings.Repeat("Np0x", 9)
	held := make(chan string, 1)
	k := newEnv(t, func(s *Server) {
		s1 := s.Sessions.All()[0]
		st, err := session.NewStore([]session.Session{{Name: "s1", Key: s1.Key, Canaries: append(s1.Canaries, npm)}}, 4, 4)
		if err != nil {
			t.Fatal(err)
		}
		s.Sessions = st
		s.Audit.Forbid(npm)
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
				Body: io.NopCloser(strings.NewReader(<-held))}, nil
		})
	})
	thinking := func(s string) string {
		return strings.Replace(textEvent(s), `"type":"text_delta","text"`, `"type":"thinking_delta","thinking"`, 1)
	}
	for name, ev := range map[string]func(string) string{"text": textEvent, "thinking": thinking} {
		held <- ev(`key: \`) + ev(npm[:12]) + ev(npm[12:])
		resp := k.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil || strings.Contains(string(b), npm[12:]) {
			t.Errorf("a decoy that starts with n, split across two %s deltas after a backslash: cut %v, its second part passed %v",
				name, err != nil, strings.Contains(string(b), npm[12:]))
		} else {
			t.Logf("a decoy that starts with n, split across two %s deltas after a backslash: cut", name)
		}
	}
	if n := strings.Count(k.log.String(), `"reason":"canary_reply"`); n != 2 {
		t.Errorf("%d canary_reply alerts for the decoys after a backslash, want 2", n)
	}
	if strings.Contains(k.log.String(), npm) || strings.Contains(k.stderr.String(), npm) {
		t.Error("the audit log or stderr holds the decoy")
	}
	// A secret behind a JSON escape in an event that carries no delta text, such as error or message_start, is cut
	// too (#56): the client's JSON parser decodes every event, not only the deltas the joined view reads.
	for _, secret := range []string{realAnthropic, g.decoy} {
		esc := escFirst(secret)
		for name, ev := range map[string]string{
			"error": "event: error\ndata: " + `{"type":"error","error":{"type":"overloaded_error","message":"` + esc + `"}}` + "\n\n",
			"message_start": "event: message_start\ndata: " + `{"type":"message_start","message":{"id":"msg_1","type":"message",` +
				`"role":"assistant","content":[],"model":"` + esc + `"}}` + "\n\n",
		} {
			framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
				Body: io.NopCloser(strings.NewReader(textEvent("fine") + ev))}
			resp := g.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			kind := "the real key"
			if secret != realAnthropic {
				kind = "a canary"
			}
			if n := keyRun(unescapeJSON(b), secret); err == nil || n >= 8 {
				t.Errorf("%s \\u-escaped in the %s event: cut %v, and %d of its bytes in a row reached the agent, JSON-decoded", kind, name, err != nil, n)
			} else {
				t.Logf("%s \\u-escaped in the %s event: cut, with no part of it passed", kind, name)
			}
		}
	}
	// A JSON escape split across two partial_json deltas is decoded as the tool decodes the text it joins them into
	// (#12): the joined view keeps the open escape for the delta that completes it, and holds the events meanwhile, as
	// it holds a start of the key. Each delta comes in a read of its own. The escape is \u002d for the secret's
	// first '-', \n in its middle, or \u0073 for its first byte, cut after each of its bytes but the last. Each cut is
	// for the secret: reflect for the real key, canary_reply for a canary.
	for _, secret := range []string{realAnthropic, g.key} {
		kind, want := "the real key", "reflect"
		if secret != realAnthropic {
			kind, want = "a canary", "canary_reply"
		}
		half := len(secret) / 2
		for _, c := range []struct{ name, before, esc, after string }{
			{"\\u002d for its first '-'", secret[:2], fmt.Sprintf(`\u%04x`, '-'), secret[3:]},
			{`\n in its middle`, secret[:half], `\n`, secret[half:]},
			{"\\u0073 for its first byte", "", fmt.Sprintf(`\u%04x`, secret[0]), secret[1:]},
		} {
			for at := 1; at < len(c.esc); at++ {
				first, second := partialEvent(`{"command":"echo `+c.before+c.esc[:at]), partialEvent(c.esc[at:]+c.after+`"}`)
				framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
					Body: io.NopCloser(io.MultiReader(strings.NewReader(first), strings.NewReader(second)))}
				before := len(outcomes(g))
				resp := g.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if got := next(g, before); err == nil || len(b) > 0 || got != want {
					t.Errorf("%s with %s, cut after the escape's byte %d between two partial_json deltas: cut %v, %d bytes reached the agent, %d of the secret's in a row, outcome %s, want %s",
						kind, c.name, at, err != nil, len(b), keyRun(b, secret), got, want)
				} else {
					t.Logf("%s with %s, cut after the escape's byte %d between two partial_json deltas: cut (%s), with nothing passed", kind, c.name, at, got)
				}
			}
		}
	}
	// A clean stream with a JSON escape split between two deltas, each in a read of its own, arrives as sent, and both
	// deltas reach the agent before the upstream sends its end: the hold lets go once the second delta closes the
	// escape (#12). The escape is \n or the \u0041 of an A, cut after each of its bytes but the last, in partial_json
	// and in Chat tool-call arguments. The upstream breaks if the deltas have not reached the agent after 5 s.
	chatArgs := func(s string) string {
		b, _ := json.Marshal(s)
		return `data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":` +
			string(b) + "}}]}}]}\n\n"
	}
	for _, c := range []struct {
		name, path, body, end string
		delta                 func(string) string
	}{
		{"partial_json", "/anthropic/v1/messages", stream(msg("hi")), "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", partialEvent},
		{"Chat arguments", "/openai/v1/chat/completions", stream(openai("/openai/v1/chat/completions", "hi")), "data: [DONE]\n\n", chatArgs},
	} {
		for _, esc := range []string{`\n`, `\u0041`} {
			for at := 1; at < len(esc); at++ {
				first, second := c.delta(`{"command":"printf 'a`+esc[:at]), c.delta(esc[at:]+`b'"}`)
				up, sent := io.Pipe()
				framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: up}
				before := len(outcomes(g))
				resp := g.post(t, c.path, c.body, nil)
				late := time.AfterFunc(5*time.Second, func() { sent.CloseWithError(errors.New("the deltas were held")) })
				sent.Write([]byte(first))
				sent.Write([]byte(second))
				got := make([]byte, len(first)+len(second))
				_, err := io.ReadFull(resp.Body, got)
				early := late.Stop()
				sent.Write([]byte(c.end))
				sent.Close()
				rest, err2 := io.ReadAll(resp.Body)
				resp.Body.Close()
				if outcome := next(g, before); err != nil || !early || err2 != nil || string(got)+string(rest) != first+second+c.end || outcome != "ok" {
					t.Errorf("a clean stream with %s split after its byte %d between two %s deltas: both deltas before the end %v (%v), then %v, as sent %v, outcome %s; want ok",
						esc, at, c.name, err == nil && early, err, err2, string(got)+string(rest) == first+second+c.end, outcome)
				} else {
					t.Logf("a clean stream with %s split after its byte %d between two %s deltas: both deltas before the end, as sent", esc, at, c.name)
				}
			}
		}
	}
	// The real key is found in every form the canary scanner finds a canary in, which a lenient decoder reads through:
	// base64 wrapped as MIME wraps it or with a space in it, hex in mixed case or with a space between bytes, percent-
	// encoding in mixed case, and the raw key split by a line break. A buffered reply is refused, and a stream with
	// it in a text delta is cut before that delta goes out.
	for name, form := range reflectForms(realAnthropic) {
		body, _ := json.Marshal(map[string]string{"content": form})
		framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(body))}
		status, w, _ := denial(t, g.post(t, "/anthropic/v1/messages", msg("hi"), nil))
		framed <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
			Body: io.NopCloser(strings.NewReader(textEvent("fine") + textEvent(form)))}
		resp := g.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		wire := string(body[len(`{"content":"`) : len(body)-2]) // the form as its JSON string holds it
		half := strings.Contains(string(b), wire[:len(wire)/2]) || strings.Contains(string(b), wire[len(wire)/2:])
		if status != 502 || w != "upstream" || err == nil || half {
			t.Errorf("the real key as %s: buffered %d %s, want 502 upstream; stream cut %v, and a half of it passed %v", name, status, w, err != nil, half)
		} else {
			t.Logf("the real key as %s: buffered 502 upstream; stream cut, with no half of it passed", name)
		}
	}
	// an upstream error passes as the vendor sent it
	resp := e.post(t, "/anthropic/v1/messages", msg("MODE:status-429"), nil)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 429 || !strings.Contains(string(b), "slow down") {
		t.Errorf("429: %d %s", resp.StatusCode, b)
	}
	// only the gateway sets its own headers
	resp = e.post(t, "/anthropic/v1/messages", msg("MODE:own-header"), nil)
	if resp.StatusCode != 200 || resp.Header.Get("Agent-Gateway-Denial") != "" {
		t.Errorf("a forged denial header passed: %d %q", resp.StatusCode, resp.Header.Get("Agent-Gateway-Denial"))
	}
	if n := strings.Count(e.log.String(), `"type":"alert"`); n != 23 {
		t.Errorf("%d alerts, want 23:\n%s", n, e.log)
	}
}

// A line that stays open across many reads costs about what the same bytes cost as short events: each read's bytes
// are searched once for a line end, not the whole open line again (#31).
func TestStreamLongLine(t *testing.T) {
	replies := make(chan io.Reader, 1)
	f := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(<-replies)}, nil
		})
	})
	relay := func(reply string) time.Duration {
		var reads []io.Reader // 1 KiB a read
		for s := reply; s != ""; s = s[min(len(s), 1<<10):] {
			reads = append(reads, strings.NewReader(s[:min(len(s), 1<<10)]))
		}
		replies <- io.MultiReader(reads...)
		start := time.Now()
		resp := f.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n != int64(len(reply)) {
			t.Fatalf("%d of %d bytes relayed, %v", n, len(reply), err)
		}
		return time.Since(start)
	}
	long := "data: " + strings.Repeat("a", 2<<20) + "\n\n"
	// short events go out as they come, as short lines did before only whole events went out (#42)
	tl, ts := relay(long), relay(strings.Repeat(strings.Repeat("b", 1<<10-2)+"\n\n", len(long)>>10))
	t.Logf("one 2 MiB line read 1 KiB at a time: %v; the same bytes in 1 KiB events: %v", tl, ts)
	if tl > 4*ts {
		t.Errorf("the long line took %.1f times as long, want at most 4", float64(tl)/float64(ts))
	}
}

// ctxReader is an upstream body that sends nothing until its request ends, as a vendor's stream that waits.
type ctxReader struct{ ctx context.Context }

func (c ctxReader) Read([]byte) (int, error) { <-c.ctx.Done(); return 0, c.ctx.Err() }

// events is an upstream body that sends ev again and again, in whole events, whatever becomes of its request.
type events string

func (ev events) Read(p []byte) (int, error) {
	return copy(p, strings.Repeat(string(ev), len(p)/len(ev))), nil
}

// An upstream that breaks mid-stream breaks the agent's stream too, as it would straight from the vendor: a clean end
// lets a client take a cut-off tool call as complete (#41). A stream the agent stops reading ends as client_gone, and
// so does a request whose agent leaves before the upstream answers (#60).
func TestUpstreamCutErrors(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.post(t, "/anthropic/v1/messages", stream(msg("MODE:cut-stream")), nil)
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("an upstream that breaks after a partial tool call: %d, %d bytes, the agent's read error: %v", resp.StatusCode, len(b), err)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `rm -rf /`) || err == nil {
		t.Errorf("%d, partial tool call passed %v, read error %v: want 200, the partial tool call, then a read error",
			resp.StatusCode, strings.Contains(string(b), `rm -rf /`), err)
	}
	// end is the outcome of l's llm_end record, once it is there
	end := func(l *lockedBuf) string {
		for wait := time.Now().Add(5 * time.Second); time.Now().Before(wait); time.Sleep(20 * time.Millisecond) {
			for _, ln := range strings.Split(l.String(), "\n") {
				var r struct{ Type, Outcome string }
				if json.Unmarshal([]byte(ln), &r) == nil && r.Type == "llm_end" {
					return r.Outcome
				}
			}
		}
		return "no llm_end record"
	}
	if got := end(e.log); got != "upstream_cut" {
		t.Errorf("the upstream broke: outcome %s, want upstream_cut", got)
	}
	f := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}},
				Body: io.NopCloser(io.MultiReader(strings.NewReader(textEvent("hi")), ctxReader{r.Context()}))}, nil
		})
	})
	resp = f.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
	first, err := bufio.NewReader(resp.Body).ReadString('}')
	resp.Body.Close() // mid-stream: the connection closes
	if err != nil || !strings.Contains(first, "content_block_delta") {
		t.Fatalf("the first event: %q, %v", first, err)
	}
	if got := end(f.log); got != "client_gone" {
		t.Errorf("the agent went away mid-stream: outcome %s, want client_gone", got)
	}
	// An upstream that goes on sending after the agent went away: the gateway's write to the agent fails, and that
	// ends as client_gone too (#61).
	k := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(events(textEvent("hi")))}, nil
		})
	})
	resp = k.post(t, "/anthropic/v1/messages", stream(msg("hi")), nil)
	first, err = bufio.NewReader(resp.Body).ReadString('}')
	resp.Body.Close()
	if err != nil || !strings.Contains(first, "content_block_delta") {
		t.Fatalf("the first event: %q, %v", first, err)
	}
	if got := end(k.log); got != "client_gone" {
		t.Errorf("the agent went away from a stream that goes on: outcome %s, want client_gone", got)
	} else {
		t.Logf("the agent went away from a stream that goes on: outcome %s", got)
	}
	// An agent that goes away before the upstream answers cancels the upstream request, and that ends as client_gone
	// too, with no refusal (#60): before, the allow record stood alone, with no outcome.
	asked := make(chan struct{})
	g := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			close(asked)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-asked; cancel() }()
	r, _ := http.NewRequestWithContext(ctx, "POST", g.gw.URL+"/anthropic/v1/messages", strings.NewReader(msg("hi")))
	r.Header.Set("X-Api-Key", g.key)
	if resp, err := http.DefaultClient.Do(r); err == nil {
		resp.Body.Close()
		t.Fatalf("a request whose agent left: %d", resp.StatusCode)
	}
	got := end(g.log)
	t.Logf("the agent went away before the upstream answered: outcome %s, audit:\n%s", got, g.log)
	if got != "client_gone" || strings.Contains(g.log.String(), `"decision":"deny"`) {
		t.Errorf("the agent went away before the upstream answered: outcome %s, want client_gone and no deny record", got)
	}
	// So does one that goes away after the upstream's head, before its buffered body: no refusal that blames the
	// upstream, and no DENY line, which any agent could make by leaving.
	head := make(chan struct{})
	bf := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			close(head)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(ctxReader{r.Context()})}, nil
		})
	})
	ctx, cancel = context.WithCancel(context.Background())
	go func() { <-head; cancel() }()
	r, _ = http.NewRequestWithContext(ctx, "POST", bf.gw.URL+"/anthropic/v1/messages", strings.NewReader(msg("hi")))
	r.Header.Set("X-Api-Key", bf.key)
	if resp, err := http.DefaultClient.Do(r); err == nil {
		resp.Body.Close()
		t.Fatalf("a request whose agent left before its buffered reply: %d", resp.StatusCode)
	}
	got = end(bf.log)
	t.Logf("the agent went away before the buffered body: outcome %s, audit:\n%sstderr:\n%s", got, bf.log, bf.stderr)
	if got != "client_gone" || strings.Contains(bf.log.String(), `"decision":"deny"`) || strings.Contains(bf.stderr.String(), "DENY") {
		t.Errorf("the agent went away before the buffered body: outcome %s, want client_gone, no deny record and no DENY line", got)
	}
	// An agent that half-closes its side after its request is still there to read, but net/http cancels its context as
	// for one that left. It gets no reply at all, never an empty 200, whether it waits for the upstream or, as a GET,
	// for a body slot: here its session's only one, held by a body that stalls.
	hc := newEnv(t, func(s *Server) {
		s.Caps.MaxBodies = 2 // a share of 1
		s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() })
	})
	halfClose := func(raw string) string {
		conn, err := net.Dial("tcp", hc.gw.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, raw)
		conn.(*net.TCPConn).CloseWrite()
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return "no reply"
		}
		b, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d with %d bytes", resp.StatusCode, len(b))
	}
	hdr := "Host: gw\r\nX-Api-Key: " + hc.key + "\r\n"
	got = halfClose("POST /anthropic/v1/messages HTTP/1.1\r\n" + hdr + fmt.Sprintf("Content-Length: %d\r\n\r\n", len(msg("hi"))) + msg("hi"))
	t.Logf("a whole POST, then a half-close: %s, outcome %s", got, end(hc.log))
	if got != "no reply" || end(hc.log) != "client_gone" {
		t.Errorf("a whole POST, then a half-close: %s, outcome %s; want no reply, and client_gone", got, end(hc.log))
	}
	pr, pw := io.Pipe()
	defer pw.CloseWithError(errors.New("done"))
	go func() {
		r, _ := http.NewRequest("POST", hc.gw.URL+"/anthropic/v1/messages", pr)
		r.Header.Set("X-Api-Key", hc.key)
		if resp, err := http.DefaultClient.Do(r); err == nil {
			resp.Body.Close()
		}
	}()
	go pw.Write([]byte("{"))
	share := hc.server.share(hc.server.Sessions.Find(hc.key))
	for deadline := time.Now().Add(5 * time.Second); len(share) < 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("after 5 s, the stalled body holds no body slot")
		}
	}
	got = halfClose("GET /openai/v1/models HTTP/1.1\r\n" + hdr + "\r\n")
	t.Logf("a GET that waits for a body slot, then a half-close: %s", got)
	if got != "no reply" {
		t.Errorf("a GET that waits for a body slot, then a half-close: %s, want no reply", got)
	}
}

// The upstream refusing the key is the gateway's own error: the vendor's wording never reaches the agent. So are no
// key for a vendor, and an upstream that can't be reached.
func TestUpstreamAuth(t *testing.T) {
	e := newEnv(t, func(s *Server) {
		u := s.Upstreams["anthropic"]
		u.Key = "sk-ant-api03-WRONGkey000000000000000000000000000"
		s.Upstreams["anthropic"] = u
	})
	status, what, m := denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), nil))
	if status != 502 || what != "upstream" || strings.Contains(m, "x-api-key") {
		t.Fatalf("%d %s %q", status, what, m)
	}
	f := newEnv(t, func(s *Server) { delete(s.Upstreams, "openai") })
	status, what, _ = denial(t, f.post(t, "/openai/v1/responses", `{"model":"gpt-5.5","input":"x"}`, nil))
	if status != 502 || what != "upstream_key" {
		t.Fatalf("no openai key: %d %s", status, what)
	}
	// an upstream that can't be reached, while the agent still waits, gets the gateway's own refusal (#60)
	g := newEnv(t, func(s *Server) {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
	})
	status, what, _ = denial(t, g.post(t, "/anthropic/v1/messages", msg("hi"), nil))
	if status != 502 || what != "upstream" || !strings.Contains(g.log.String(), `"name":"unreachable"`) {
		t.Fatalf("an upstream that can't be reached: %d %s, audit:\n%s", status, what, g.log)
	}
}

// An upstream that sends the injected key back where Go's HTTP client quotes it in its error (a status line, a header
// line with no colon, a stream's chunked trailer line) never puts the key on stderr, which newEnv checks (#60), nor the
// key split by the escapes Go's quoting writes for control bytes: the error's text is left out of its log line. The
// agent gets 502 upstream, or its stream is cut.
func TestUpstreamErrorNotLogged(t *testing.T) {
	chunk := func(s string) string { return fmt.Sprintf("%x\r\n%s\r\n", len(s), s) }
	for _, c := range []struct {
		name   string
		stream bool
		reply  func(key string) string
	}{
		{"a status line that is the key", false, func(k string) string { return "HTTP/1.1 " + k + "\r\n\r\n" }},
		// Go quotes the line with %q, so each control byte becomes \x01, and its letters and digits split the key
		{"a status line that is the key with a control byte between each two of its bytes", false, func(k string) string {
			return "HTTP/1.1 " + strings.Join(strings.Split(k, ""), "\x01") + "\r\n\r\n"
		}},
		{"a header line with no colon that is the key", false, func(k string) string { return "HTTP/1.1 200 OK\r\n" + k + "\r\n\r\n" }},
		{"a stream's chunked trailer line that is the key", true, func(k string) string {
			return "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk(textEvent("hi")) +
				"0\r\n" + k + "\r\n\r\n"
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0") // a stand-in that writes its reply as raw bytes
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						if r, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
							io.Copy(io.Discard, r.Body)
							io.WriteString(conn, c.reply(r.Header.Get("X-Api-Key")))
						}
					}()
				}
			}()
			e := newEnv(t, func(s *Server) {
				s.Upstreams["anthropic"] = Upstream{Base: &url.URL{Scheme: "http", Host: ln.Addr().String()}, Key: realAnthropic}
			})
			body, want := msg("hi"), "502 upstream, cut false"
			if c.stream {
				body, want = stream(body), "200 , cut true"
			}
			resp := e.post(t, "/anthropic/v1/messages", body, nil)
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			what, _, _ := strings.Cut(strings.TrimPrefix(resp.Header.Get("Agent-Gateway-Denial"), "what="), " ")
			got := fmt.Sprintf("%d %s, cut %v", resp.StatusCode, what, err != nil)
			logged := strings.Contains(e.stderr.String(), "an error that quotes a secret value, left out")
			t.Logf("%s, %d bytes of the key in a row reached the agent, the log line says its error is left out: %v", got,
				keyRun(b, realAnthropic), logged)
			if got != want || keyRun(b, realAnthropic) >= 8 || !logged {
				t.Errorf("%s, and its log line says its error is left out: %v; want %s, and it does", got, logged, want)
			}
		})
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// No audit record, no upstream request.
func TestAuditDown(t *testing.T) {
	e := newEnv(t, nil)
	e.server.Audit = audit.New(failWriter{})
	status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("hi"), nil))
	if status != 503 || what != "audit_unavailable" || e.up.n() != 0 {
		t.Fatalf("%d %s, upstream calls %d", status, what, e.up.n())
	}
}

// A client with no key can't fill the disk (#28). A refusal made before a session is known closes its connection, so
// one connection can't pipeline refusals, even one whose body is held back (#37). Past preAuthPerSec a second, such
// refusals get no record or log line of their own, only a count in one record a second.
func TestDenyFloodBounded(t *testing.T) {
	e := newEnv(t, nil)
	addr := e.gw.Listener.Addr().String()
	pre := []string{
		"GET /x HTTP/1.1\r\nHost: gw\r\n\r\n",
		"POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nContent-Length: 0\r\n\r\n",
		"POST /anthropic/v1/messages HTTP/1.1\r\nHost: gw\r\nContent-Length: 100\r\n\r\n", // and no body
		"HEAD /anthropic/api/hello HTTP/1.1\r\nHost: gw\r\nContent-Length: 100\r\n\r\n",   // a probe has none
	}
	for _, raw := range pre {
		head, _, _ := strings.Cut(raw, "\r\n")
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(conn, raw)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: strings.Fields(head)[0]})
		if err != nil {
			t.Errorf("%s: no reply: %v", head, err)
		} else if io.Copy(io.Discard, resp.Body); !resp.Close { // resp.Close: the reply said Connection: close
			t.Errorf("%s: %d without Connection: close", head, resp.StatusCode)
		} else if _, err := br.ReadByte(); err != io.EOF {
			t.Errorf("%s: %d, then %v: the connection stayed open", head, resp.StatusCode, err)
		}
		conn.Close()
	}
	// 1 s of GET /x, pipelined, on as many connections as it takes
	pipe := bytes.Repeat([]byte("GET /x HTTP/1.1\r\nHost: gw\r\n\r\n"), 64)
	end := time.Now().Add(time.Second)
	conns, replies := 0, 0
	for ; time.Now().Before(end) && conns < 5000; conns++ {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(end)
		go func() {
			for {
				if _, err := conn.Write(pipe); err != nil {
					return
				}
			}
		}()
		br := bufio.NewReader(conn)
		for {
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				break
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			replies++
		}
		conn.Close()
	}
	audit, stderr := len(e.log.String()), len(e.stderr.String())
	t.Logf("1 s of pipelined GET /x: %d refusals read on %d connections; %d audit bytes, %d stderr bytes", replies, conns, audit, stderr)
	if audit > 16<<10 || stderr > 16<<10 {
		t.Fatalf("%d audit bytes and %d stderr bytes in 1 s", audit, stderr)
	}
	// every refusal is counted, alone or in a suppressed record: those above, and one a connection (the last may be cut)
	want := len(pre) + conns
	total := 0
	for wait := time.Now().Add(3 * time.Second); total < want-1 && time.Now().Before(wait); time.Sleep(50 * time.Millisecond) {
		total = 0
		for _, ln := range strings.Split(strings.TrimSpace(e.log.String()), "\n") {
			var r struct {
				Decision, Session string
				Suppressed        int
			}
			json.Unmarshal([]byte(ln), &r)
			if r.Decision == "deny" && r.Session == "" {
				total += max(r.Suppressed, 1)
			}
		}
	}
	if total < want-1 || total > want {
		t.Errorf("the audit log counts %d refusals before a session, want %d or %d", total, want-1, want)
	}
}

// A refusal of a known session always gets its own record and DENY line (#28), even once refusals with no session
// have used up the second's: a flood can't hide a session's canary refusal.
func TestSessionDenyNotSuppressed(t *testing.T) {
	e := newEnv(t, nil)
	for range 2 * preAuthPerSec {
		denial(t, e.post(t, "/x", `{}`, nil))
	}
	for range 3 {
		if status, what, _ := denial(t, e.post(t, "/anthropic/v1/messages", msg("my key is "+e.key), nil)); status != 403 || what != "canary" {
			t.Fatalf("a canary: %d %s", status, what)
		}
	}
	e.server.Flush()
	records, lines := strings.Count(e.log.String(), `"session":"s1"`), strings.Count(e.stderr.String(), "what=canary")
	t.Logf("%d refusals with no session, then 3 canary refusals of s1: %d records and %d DENY lines of s1", 2*preAuthPerSec, records, lines)
	if records != 3 || lines != 3 {
		t.Errorf("s1's 3 canary refusals in a flood: %d records and %d DENY lines", records, lines)
	}
}
