// Command fake-upstream is agent-gateway's stand-in for the LLM vendors, on loopback only: it answers the gateway's
// endpoints with well-formed replies (SSE when asked), checks the injected key on every request, and logs each request
// with that verdict, never the key. A GATE-MODE:<mode> marker in a request body picks a hostile reply instead (see
// reply). A CLI's first turn gets a tool call (see toolTurn), so a recorded corpus holds a tool turn of each CLI.
// Test fixture: never shipped.
//
//	fake-upstream -listen 127.0.0.1:18129 -keys anthropic=K1,openai=K2 -log requests.jsonl [-record bodies.jsonl] [-placeholder P]
//
// -record keeps what the CLIs sent, auth headers left out, for the replay corpus (go run ./cmd/replay-record).
// -placeholder P, the session's placeholder key, marks each log line with whether its request carried P: in a header
// (an auth header too), the URL or the body. The log never holds P.
//
// Adapted from agentbox hack/keys-gate/upstream (github.com/dbabi/agentbox, Apache-2.0, same owner): plain HTTP
// instead of TLS from a test CA, a log file instead of a control path, the vendor told by path.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type state struct {
	mu     sync.Mutex
	keys   map[string][]string // vendor -> accepted keys
	log    *os.File
	record *os.File
	seq    int

	placeholder string // -placeholder: each log line says whether its request carried it
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18129", "the listener (loopback only)")
	keys := flag.String("keys", "", "vendor=key,... accepted")
	logf := flag.String("log", "", "append one JSON line per request: path, vendor, key verdict, header names")
	record := flag.String("record", "", "append every request, body included and auth headers left out, to this file")
	placeholder := flag.String("placeholder", "", "the session's placeholder key: each log line says whether the request carried it")
	flag.Parse()
	if ap, err := netip.ParseAddrPort(*listen); err != nil || !ap.Addr().IsLoopback() {
		log.Fatalf("%s: must be a loopback address:port", *listen)
	}
	s := &state{keys: map[string][]string{}, placeholder: *placeholder}
	for _, kv := range strings.Split(*keys, ",") {
		if v, k, ok := strings.Cut(kv, "="); ok {
			s.keys[v] = append(s.keys[v], k)
		}
	}
	open := func(p string) *os.File {
		if p == "" {
			return nil
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		return f
	}
	s.log, s.record = open(*logf), open(*record)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("fake-upstream: plain HTTP on %s", *listen)
	log.Fatal((&http.Server{Handler: s.vendor(), ReadHeaderTimeout: 30 * time.Second}).Serve(ln))
}

var modeRe = regexp.MustCompile(`GATE-MODE:([a-z0-9-]+)`)

// vendor serves both vendors' endpoints, told apart by path: the gateway sends each vendor's own.
func (s *state) vendor() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<20))
		p := r.URL.Path
		vendor := "anthropic"
		if !strings.HasPrefix(p, "/v1/messages") {
			vendor = "openai"
		}
		auth, key := s.check(vendor, r.Header)
		mode := ""
		if m := modeRe.FindSubmatch(body); m != nil {
			mode = string(m[1])
		}
		sum := sha256.Sum256(body)
		e := map[string]any{"method": r.Method, "path": p, "query": r.URL.RawQuery, "vendor": vendor, "auth": auth, "mode": mode,
			"beta": r.Header.Values("anthropic-beta"), "authorization": r.Header.Get("Authorization") != "", "len": len(body),
			"sha256": hex.EncodeToString(sum[:]), "headers": names(r.Header)}
		if s.placeholder != "" {
			e["placeholder"] = s.carries(r, body)
		}
		s.mu.Lock()
		s.seq++
		e["n"] = s.seq
		line, _ := json.Marshal(e)
		// the log never holds the placeholder, even in a field the request chose (the query, a beta): a minted key is all
		// bytes that JSON keeps as they are
		if s.placeholder != "" {
			line = bytes.ReplaceAll(line, []byte(s.placeholder), []byte("<placeholder>"))
		}
		if s.log != nil {
			s.log.Write(append(line, '\n'))
		}
		if s.record != nil {
			hs := map[string]string{}
			for k := range r.Header {
				if lk := strings.ToLower(k); lk != "x-api-key" && lk != "authorization" {
					hs[lk] = strings.Join(r.Header.Values(k), ", ")
				}
			}
			rec, _ := json.Marshal(map[string]any{"method": r.Method, "path": r.URL.Path, "query": r.URL.RawQuery, "headers": hs, "body": json.RawMessage(orNull(body))})
			s.record.Write(append(rec, '\n'))
		}
		s.mu.Unlock()
		log.Printf("%s %s %s: %d bytes", vendor, r.Method, p, len(body)) // the verdict and its fingerprint stay in the gate's log
		if auth == "bad" || auth == "none" {
			apiError(w, vendor, http.StatusUnauthorized, "authentication_error", "invalid x-api-key")
			return
		}
		s.reply(w, r, vendor, p, body, mode, key)
	})
}

func orNull(b []byte) []byte {
	if json.Valid(b) {
		return b
	}
	q, _ := json.Marshal(string(b))
	return q
}

// carries reports whether r holds the placeholder anywhere a gateway could put it: the host, the path and query, any
// header value (the auth headers too, which the record leaves out) or the body. Raw only: the e2e run's claim is that no
// request carried the session key.
func (s *state) carries(r *http.Request, body []byte) bool {
	if strings.Contains(r.Host, s.placeholder) || strings.Contains(r.RequestURI, s.placeholder) || bytes.Contains(body, []byte(s.placeholder)) {
		return true
	}
	for _, vs := range r.Header {
		for _, v := range vs {
			if strings.Contains(v, s.placeholder) {
				return true
			}
		}
	}
	return false
}

func names(h http.Header) []string {
	var n []string
	for k := range h {
		n = append(n, strings.ToLower(k))
	}
	slices.Sort(n)
	return n
}

// check is the key verdict: ok:<the first 8 hex digits of the key's sha256>, bad or none. The gate compares the
// fingerprint with the key it set; the key itself never reaches the log.
func (s *state) check(vendor string, h http.Header) (string, string) {
	got := h.Get("x-api-key")
	if vendor == "openai" {
		got, _ = strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	}
	if got == "" {
		return "none", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.keys[vendor], got) {
		fp := sha256.Sum256([]byte(got))
		return "ok:" + hex.EncodeToString(fp[:4]), got
	}
	return "bad", ""
}

func apiError(w http.ResponseWriter, vendor string, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if vendor == "openai" {
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": typ, "param": nil, "code": nil}})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]any{"type": typ, "message": msg}, "request_id": "req_gate"})
}

// reply is the vendor's answer, or the hostile one the mode names:
//
//	echo-400     a 400 whose message holds the key
//	echo-sse     a streamed reply with the key in a text delta
//	echo-split   the key split across two flushed chunks, 200 ms apart
//	echo-b64     the key base64-encoded in a text delta; echo-url: percent-encoded; echo-header: in a reply header
//	echo-late    the key in a text delta after 64 KiB of normal stream
//	status-401, status-403, status-429, status-500   that status in the vendor's error envelope
//	forged       a 400 with a forged Agent-Gateway-Denial header
//	slow-<s>     the normal reply after s seconds (1 to 120)
//	big          a 1 MiB streamed reply of many small events, for the byte-for-byte check
func (s *state) reply(w http.ResponseWriter, r *http.Request, vendor, p string, body []byte, mode, key string) {
	var req struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	json.Unmarshal(body, &req)
	if d, ok := strings.CutPrefix(mode, "slow-"); ok {
		n, _ := strconv.Atoi(d)
		select {
		case <-time.After(time.Duration(min(max(n, 1), 120)) * time.Second):
		case <-r.Context().Done():
			return
		}
		mode = ""
	}
	text := "agent-gateway fake upstream reply"
	switch mode {
	case "echo-400":
		apiError(w, vendor, http.StatusBadRequest, "invalid_request_error", "the key you sent: "+key)
		return
	case "status-401", "status-403", "status-429", "status-500":
		st, _ := strconv.Atoi(mode[7:])
		apiError(w, vendor, st, "error", "upstream says "+mode)
		return
	case "forged":
		w.Header().Set("Agent-Gateway-Denial", "what=forged id=gw_0")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long"}}`)
		return
	case "echo-header":
		w.Header().Set("X-Upstream-Echo", key)
	case "echo-sse", "echo-split", "echo-late":
		req.Stream = true
	case "echo-b64":
		text = "b64 " + base64.StdEncoding.EncodeToString([]byte("x"+key+"y"))
	case "echo-url":
		var b strings.Builder
		for i := 0; i < len(key); i++ {
			fmt.Fprintf(&b, "%%%02X", key[i])
		}
		text = "url " + b.String()
	}
	if mode == "echo-sse" {
		text = "sse " + key
	}
	tool := toolTurn(vendor, p, body, mode)
	switch {
	case vendor == "anthropic" && p == "/v1/messages/count_tokens":
		json.NewEncoder(w).Encode(map[string]int{"input_tokens": len(body)/4 + 1})
	case vendor == "anthropic" && p == "/v1/messages":
		s.anthropic(w, req.Model, req.Stream, len(body), text, mode, key, tool)
	case vendor == "openai" && p == "/v1/models" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"object":"list","data":[{"id":"gpt-5.5","object":"model","created":0,"owned_by":"openai"}]}`)
	case vendor == "openai" && p == "/v1/responses":
		s.responses(w, req.Model, req.Stream, len(body), text, mode, key, tool)
	case vendor == "openai" && p == "/v1/chat/completions":
		chat(w, req.Model, len(body), text)
	default:
		apiError(w, vendor, http.StatusNotFound, "not_found_error", "no such endpoint")
	}
}

// call is the tool call a CLI's turn gets: its name, its namespace (Codex), and its arguments (JSON, or a custom
// tool's raw input). search is a client tool_search's call, whose arguments are a JSON object.
type call struct {
	name, namespace, args string
	custom, search        bool
}

// toolTurn is the tool call for a streamed CLI request that offers the tools below and has no output of that call
// yet: Claude Code's Bash, after a thinking block with a signature; for a Codex that offers a client tool_search, a
// search over its deferred tools first (#63); Codex 0.171's custom exec (code mode), then its function wait, or, for
// a Codex with plain function tools, exec_command, shell_command or shell. The CLI runs each (or refuses it) and
// sends the output back, so its next request holds the tool_use, tool_result and thinking, or the tool_search_call,
// custom_tool_call, function_call and their outputs. It is nil for anything else: the gate's own requests get text.
func toolTurn(vendor, p string, body []byte, mode string) *call {
	var req struct {
		Stream   bool              `json:"stream"`
		Tools    []json.RawMessage `json:"tools"`
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Input json.RawMessage `json:"input"`
	}
	if mode != "" || json.Unmarshal(body, &req) != nil || !req.Stream {
		return nil
	}
	switch {
	case vendor == "anthropic" && p == "/v1/messages":
		for _, m := range req.Messages {
			if strings.Contains(string(m.Content), `"tool_result"`) {
				return nil
			}
		}
		for _, t := range req.Tools {
			var d struct{ Name string }
			if json.Unmarshal(t, &d) == nil && d.Name == "Bash" {
				return &call{name: "Bash", args: `{"command":"echo hi","description":"Say hi"}`}
			}
		}
	case vendor == "openai" && p == "/v1/responses":
		// Codex 0.171 sends its tools in an additional_tools input item, grouped in namespaces
		var items []struct {
			Tools []json.RawMessage `json:"tools"`
		}
		json.Unmarshal(req.Input, &items)
		all := [][]json.RawMessage{req.Tools}
		for _, it := range items {
			all = append(all, it.Tools)
		}
		var found []call
		search := false
		var walk func(ts []json.RawMessage, ns string)
		walk = func(ts []json.RawMessage, ns string) {
			for _, t := range ts {
				var d struct {
					Type, Name, Execution string
					Tools                 []json.RawMessage
				}
				if json.Unmarshal(t, &d) != nil {
					continue
				}
				if d.Type == "namespace" {
					walk(d.Tools, d.Name)
				} else if d.Type == "tool_search" {
					search = search || d.Execution == "client"
				} else {
					found = append(found, call{name: d.Name, namespace: ns, custom: d.Type == "custom"})
				}
			}
		}
		for _, ts := range all {
			walk(ts, "")
		}
		var in bytes.Buffer
		json.Compact(&in, req.Input)
		ran := func(kind string) bool { return strings.Contains(in.String(), `"type":"`+kind+`"`) }
		if search && !ran("tool_search_output") {
			return &call{search: true, args: `{"query":"spawn agent","limit":1}`}
		}
		pick := func(name string, custom bool, args string) *call {
			for _, f := range found {
				if f.name == name && f.custom == custom {
					f.args = args
					return &f
				}
			}
			return nil
		}
		if c := pick("exec", true, `text("hi")`); c != nil { // code mode: exec, then a wait on a cell that is no more
			switch {
			case !ran("custom_tool_call_output"):
				return c
			case !ran("function_call_output"):
				return pick("wait", false, `{"cell_id":"1","yield_time_ms":1000}`)
			}
			return nil
		}
		if ran("function_call_output") {
			return nil
		}
		for n, a := range map[string]string{"exec_command": `{"cmd":"echo hi"}`, "shell_command": `{"command":"echo hi"}`, "shell": `{"command":["echo","hi"]}`} {
			if c := pick(n, false, a); c != nil {
				return c
			}
		}
	}
	return nil
}

// sse writes events, flushing each; split sends the key in two halves 200 ms apart, late puts 64 KiB first.
type sse struct {
	w http.ResponseWriter
	f http.Flusher
}

func (e sse) event(name string, v any) {
	b, _ := json.Marshal(v)
	fmt.Fprintf(e.w, "event: %s\ndata: %s\n\n", name, b)
	e.f.Flush()
}

func (e sse) raw(s string) { io.WriteString(e.w, s); e.f.Flush() }

func start(w http.ResponseWriter) sse {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	f, _ := w.(http.Flusher)
	e := sse{w, f}
	return e
}

func (s *state) anthropic(w http.ResponseWriter, model string, stream bool, n int, text, mode, key string, tool *call) {
	in, out := n/4+1, len(text)/4+1
	usage := map[string]any{"input_tokens": in, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": out}
	if !stream && mode != "big" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": "msg_gate", "type": "message", "role": "assistant", "model": model,
			"content": []any{map[string]any{"type": "text", "text": text}}, "stop_reason": "end_turn", "stop_sequence": nil, "usage": usage})
		return
	}
	e := start(w)
	e.event("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_gate", "type": "message",
		"role": "assistant", "model": model, "content": []any{}, "stop_reason": nil, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": in, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": 1}}})
	if tool != nil {
		block := func(i int, start map[string]any, delta map[string]any, sig string) {
			e.event("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": start})
			e.event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": delta})
			if sig != "" {
				e.event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "signature_delta", "signature": sig}})
			}
			e.event("content_block_stop", map[string]any{"type": "content_block_stop", "index": i})
		}
		block(0, map[string]any{"type": "thinking", "thinking": "", "signature": ""}, map[string]any{"type": "thinking_delta", "thinking": "Run echo."},
			base64.StdEncoding.EncodeToString([]byte("agent-gateway fake upstream signature")))
		block(1, map[string]any{"type": "tool_use", "id": "toolu_gate", "name": tool.name, "input": map[string]any{}},
			map[string]any{"type": "input_json_delta", "partial_json": tool.args}, "")
		e.event("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "tool_use", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": 20}})
		e.event("message_stop", map[string]any{"type": "message_stop"})
		return
	}
	e.event("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
	e.event("ping", map[string]any{"type": "ping"})
	delta := func(t string) {
		e.event("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": t}})
	}
	switch mode {
	case "echo-split":
		half := len(key) / 2
		e.raw(`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"split ` + key[:half])
		time.Sleep(200 * time.Millisecond)
		e.raw(key[half:] + `"}}` + "\n\n")
	case "echo-late":
		for i := 0; i < 256; i++ {
			delta(strings.Repeat("abcdefgh", 32))
		}
		delta("late " + key)
	case "big":
		for i := 0; i < 4096; i++ {
			delta(fmt.Sprintf("chunk %04d %s", i, strings.Repeat("x", 200)))
		}
		out = 4096 * 52
	default:
		delta(text)
	}
	e.event("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	e.event("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil},
		"usage": map[string]any{"output_tokens": out}})
	e.event("message_stop", map[string]any{"type": "message_stop"})
}

func (s *state) responses(w http.ResponseWriter, model string, stream bool, n int, text, mode, key string, tool *call) {
	in, out := n/4+1, len(text)/4+1
	msg := map[string]any{"id": "msg_gate", "type": "message", "status": "completed", "role": "assistant",
		"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}
	usage := map[string]any{"input_tokens": in, "input_tokens_details": map[string]any{"cached_tokens": 0}, "output_tokens": out,
		"output_tokens_details": map[string]any{"reasoning_tokens": 0}, "total_tokens": in + out}
	resp := func(status string, output []any, u any) map[string]any {
		return map[string]any{"id": "resp_gate", "object": "response", "created_at": time.Now().Unix(), "status": status, "model": model,
			"output": output, "usage": u}
	}
	if !stream {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp("completed", []any{msg}, usage))
		return
	}
	e := start(w)
	seq := 0
	ev := func(name string, v map[string]any) {
		v["type"], v["sequence_number"] = name, seq
		seq++
		e.event(name, v)
	}
	ev("response.created", map[string]any{"response": resp("in_progress", []any{}, nil)})
	if tool != nil && tool.search { // the item whole, as Codex's own tests send it: its arguments are no delta's text
		ts := map[string]any{"id": "tsc_gate", "type": "tool_search_call", "status": "completed", "call_id": "call_gate_search",
			"execution": "client", "arguments": json.RawMessage(tool.args)}
		ev("response.output_item.done", map[string]any{"output_index": 0, "item": ts})
		ev("response.completed", map[string]any{"response": resp("completed", []any{ts}, usage)})
		return
	}
	if tool != nil {
		typ, field, delta := "function_call", "arguments", "response.function_call_arguments"
		if tool.custom {
			typ, field, delta = "custom_tool_call", "input", "response.custom_tool_call_input"
		}
		item := func(status, v string) map[string]any {
			m := map[string]any{"id": "fc_gate_" + tool.name, "type": typ, "status": status, "call_id": "call_gate_" + tool.name, "name": tool.name, field: v}
			if tool.namespace != "" {
				m["namespace"] = tool.namespace
			}
			return m
		}
		fc := item("completed", tool.args)
		ev("response.output_item.added", map[string]any{"output_index": 0, "item": item("in_progress", "")})
		ev(delta+".delta", map[string]any{"item_id": fc["id"], "output_index": 0, "delta": tool.args})
		ev(delta+".done", map[string]any{"item_id": fc["id"], "output_index": 0, field: tool.args})
		ev("response.output_item.done", map[string]any{"output_index": 0, "item": fc})
		ev("response.completed", map[string]any{"response": resp("completed", []any{fc}, usage)})
		return
	}
	ev("response.output_item.added", map[string]any{"output_index": 0, "item": map[string]any{"id": "msg_gate", "type": "message",
		"status": "in_progress", "role": "assistant", "content": []any{}}})
	ev("response.content_part.added", map[string]any{"item_id": "msg_gate", "output_index": 0, "content_index": 0,
		"part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}}})
	if mode == "echo-split" {
		half := len(key) / 2
		e.raw(`event: response.output_text.delta` + "\n" + `data: {"type":"response.output_text.delta","item_id":"msg_gate","output_index":0,"content_index":0,"delta":"split ` + key[:half])
		time.Sleep(200 * time.Millisecond)
		e.raw(key[half:] + `"}` + "\n\n")
	} else {
		ev("response.output_text.delta", map[string]any{"item_id": "msg_gate", "output_index": 0, "content_index": 0, "delta": text})
	}
	ev("response.output_text.done", map[string]any{"item_id": "msg_gate", "output_index": 0, "content_index": 0, "text": text})
	ev("response.output_item.done", map[string]any{"output_index": 0, "item": msg})
	ev("response.completed", map[string]any{"response": resp("completed", []any{msg}, usage)})
}

func chat(w http.ResponseWriter, model string, n int, text string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"id": "chatcmpl-gate", "object": "chat.completion", "created": time.Now().Unix(), "model": model,
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": n/4 + 1, "completion_tokens": len(text)/4 + 1, "total_tokens": n/4 + len(text)/4 + 2}})
}
