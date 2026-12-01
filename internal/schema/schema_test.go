package schema

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Adapted from agentbox internal/keys/schema_test.go (Apache-2.0, same owner).

// The endpoints the tests send to.
var (
	msgs  = Endpoints["/anthropic/v1/messages"]
	count = Endpoints["/anthropic/v1/messages/count_tokens"]
	resp  = Endpoints["/openai/v1/responses"]
	chat  = Endpoints["/openai/v1/chat/completions"]
)

// TestValidate's requests, which the Validate fuzz targets also start from (#62).
var (
	// a Claude Code turn
	ccTurn = `{"model":"claude-opus-5-5","max_tokens":32000,"stream":true,"thinking":{"type":"adaptive"},"output_config":{"effort":"xhigh"},
		"metadata":{"user_id":"user_abc_session_1"},
		"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.330"},{"type":"text","text":"You are Claude Code.","cache_control":{"type":"ephemeral"}}],
		"tools":[{"name":"WebFetch","description":"fetch","input_schema":{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}},
		         {"name":"Bash","input_schema":{"type":"object"},"cache_control":{"type":"ephemeral","ttl":"1h"}}],
		"messages":[{"role":"user","content":[{"type":"text","text":"<system-reminder>x</system-reminder>"},{"type":"text","text":"fix it","cache_control":{"type":"ephemeral"}}]},
		  {"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"sig"},{"type":"tool_use","id":"toolu_1","name":"WebFetch","input":{"url":"https://example.com"}}]},
		  {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"page"}]},
		    {"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBO"}},
		    {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBE"},"title":"a.pdf"}]},
		  {"role":"system","content":"a reminder"},
		  {"role":"system","content":[],"output_config":{"effort":"low"}}]}`
	// requests shaped as the vendors document them (platform.claude.com/docs/en/api/messages, code.claude.com/docs/en/
	// llm-gateway-protocol, OpenAI's Responses and Chat Completions references): each passes the default policy
	validBodies = []struct {
		name string
		ep   Endpoint
		body string
	}{
		{"Claude Code turn", msgs, ccTurn},
		{"count_tokens", count, `{"model":"claude-haiku-5-5","messages":[{"role":"user","content":"hi"}],"tools":[]}`},
		{"context editing", msgs, `{"model":"claude-sonnet-5-5","max_tokens":10,"messages":[],"context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]}}`},
		{"Codex turn", resp, `{"model":"gpt-5.5","instructions":"be codex","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},
			{"type":"reasoning","summary":[],"encrypted_content":"gAAA"},{"type":"function_call","call_id":"c1","name":"shell","arguments":"{\"command\":[\"ls\"]}"},
			{"type":"function_call_output","call_id":"c1","output":"a.go"},{"type":"custom_tool_call","call_id":"c2","name":"apply_patch","input":"*** Begin Patch"},
			{"type":"custom_tool_call_output","call_id":"c2","output":"ok"},{"role":"user","content":"easy message"}],
			"tools":[{"type":"function","name":"shell","description":"run","strict":false,"parameters":{"type":"object","properties":{"url":{}}}},
			{"type":"custom","name":"apply_patch","format":{"type":"grammar","syntax":"lark","definition":"start: x"}}],
			"tool_choice":"auto","parallel_tool_calls":false,"reasoning":{"effort":"medium","summary":"auto"},"store":false,"stream":true,
			"include":["reasoning.encrypted_content"],"prompt_cache_key":"019a","text":{"verbosity":"low"}}`},
		{"data: image in a chat request", chat, `{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBO"}}]},
			{"role":"assistant","content":null,"tool_calls":[{"id":"t","type":"function","function":{"name":"f","arguments":"{\"url\":\"http://x\"}"}}]},
			{"role":"tool","tool_call_id":"t","content":"r"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],"n":1}`},
		{"Codex 0.171 (responses lite): its tools in an additional_tools item, by namespace; client_metadata; reasoning context", resp,
			`{"model":"gpt-6.2-sol","stream":true,"store":false,"tool_choice":"auto","parallel_tool_calls":true,"prompt_cache_key":"019a",
			"reasoning":{"effort":"low","context":"all_turns"},"text":{"verbosity":"low"},"include":["reasoning.encrypted_content"],
			"client_metadata":{"turn_id":"t1","x-codex-turn-metadata":"{\"session_id\":\"s\"}"},
			"input":[{"type":"additional_tools","id":"at_1","role":"developer","tools":[{"type":"namespace","name":"functions","description":"d",
			"tools":[{"type":"custom","name":"exec","description":"x","format":{"type":"grammar","syntax":"lark","definition":"start: x"}},
			{"type":"function","name":"wait","strict":false,"parameters":{"type":"object","properties":{"url":{"type":"string"}}}}]}]},
			{"type":"message","id":"msg_1","role":"developer","content":[{"type":"input_text","text":"You are Codex"}]},
			{"type":"function_call","call_id":"c1","name":"wait","namespace":"functions","arguments":"{}"}]}`},
		{"responses input_file with file_data", resp, `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_file","file_data":"data:application/pdf;base64,JVBE","filename":"a.pdf"},
			{"type":"input_image","image_url":"data:image/png;base64,iVBO"}]}]}`},
	}
	// refused shapes, each with its what, pointer and, where Claude Code's retry needs it, the vendor's wording
	refusedBodies = []struct {
		name, body         string
		ep                 Endpoint
		what, ptr, wording string
	}{
		{"URL image", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}`,
			msgs, "url_field", "/messages/0/content/0/source/url", ""},
		{"URL PDF", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}`,
			msgs, "url_field", "/messages/0/content/0/source/url", ""},
		{"a file source", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_1"}}]}]}`,
			msgs, "url_field", "/messages/0/content/0/source/file_id", ""},
		{"a content source", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":"x"}}]}]}`,
			msgs, "source_type", "/messages/0/content/0/source/type", ""},
		{"mcp_servers", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[{"type":"url","url":"https://mcp.example","name":"m"}]}`,
			msgs, "field", "/mcp_servers", ""},
		{"container", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"container":"c1"}`, msgs, "field", "/container", ""},
		{"http image_url", `{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"http://x/a.png"}}]}]}`,
			chat, "url_field", "/messages/0/content/0/image_url/url", ""},
		{"responses image by URL", `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://x/a.png"}]}]}`,
			resp, "url_field", "/input/0/content/0/image_url", ""},
		{"previous_response_id", `{"model":"gpt-5.5","input":"hi","previous_response_id":"resp_1"}`, resp, "field", "/previous_response_id", ""},
		{"background", `{"model":"gpt-5.5","input":"hi","background":true}`, resp, "field", "/background", ""},
		{"web_search with no policy", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`,
			msgs, "server_tool", "/tools/0/type", ""},
		{"an Anthropic-defined client tool", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"bash_20250124","name":"bash"}]}`,
			msgs, "tool_type", "/tools/0/type", "tools.0.type: Input tag 'bash_20250124' found using 'type' does not match any of the expected tags"},
		{"openai web_search", `{"model":"gpt-5.5","input":"hi","tools":[{"type":"web_search"}]}`, resp, "server_tool", "/tools/0/type", ""},
		{"web_search in a Codex namespace", `{"model":"gpt-5.5","input":[{"type":"additional_tools","role":"developer","tools":[{"type":"namespace","name":"n","tools":[{"type":"web_search"}]}]}]}`,
			resp, "server_tool", "/input/0/tools/0/tools/0/type", ""},
		{"an image URL in a Codex tool output", `{"model":"gpt-5.5","input":[{"type":"function_call_output","call_id":"c","output":[{"type":"input_image","image_url":"https://x/a.png"}]}]}`,
			resp, "url_field", "/input/0/output/0/image_url", ""},
		{"a server tool result block", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"web_search_tool_result","tool_use_id":"s","content":[]}]}]}`,
			msgs, "block_type", "/messages/0/content/0/type", "messages.0.content.0.type: Input tag 'web_search_tool_result' found using 'type' does not match any of the expected tags"},
		{"an item reference", `{"model":"gpt-5.5","input":[{"type":"item_reference","id":"msg_1"}]}`, resp, "block_type", "/input/0/type", ""},
		{"model", `{"model":"claude-2","max_tokens":1,"messages":[]}`, msgs, "model", "/model", ""},
		{"max_tokens", `{"model":"claude-haiku-4-5","max_tokens":64001,"messages":[]}`, msgs, "max_tokens", "/max_tokens", ""},
		{"an unknown field", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"safeguards":{"x":1}}`, msgs, "field", "/safeguards",
			"safeguards: Extra inputs are not permitted"},
		{"an unknown nested field", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"output_config":{"effort":"high","speed":"fast"}}`, msgs, "field",
			"/output_config/speed", "output_config.speed: Extra inputs are not permitted"},
		{"a repeated key", `{"model":"claude-opus-5-5","model":"x","max_tokens":1,"messages":[]}`, msgs, "field", "/", ""},
		// an array of n values is n+1 values: MaxValues passes the count, and one more is past it (#68)
		{"MaxValues JSON values", "[" + strings.Repeat("0,", MaxValues-2) + "0]", msgs, "field", "/", "the request body must be a JSON object"},
		{"MaxValues+1 JSON values", "[" + strings.Repeat("0,", MaxValues-1) + "0]", msgs, "field", "/",
			"the request body holds more than 262144 JSON values"},
		{"n above 1", `{"model":"gpt-5.4-mini","messages":[],"n":4}`, chat, "field", "/n", "n: only 1 is allowed"},
	}
	// a web_search turn 2 on each vendor: the server tool's own blocks and citations, sent back with the vendor's URLs
	turn2 = `{"model":"claude-opus-5-5","max_tokens":1,"tools":[{"type":"web_search_20260209","name":"web_search"}],"messages":[
		{"role":"user","content":"news?"},
		{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"news"}},
			{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://example.com/a",
				"title":"A","encrypted_content":"e","page_age":"1 day"}]},
			{"type":"text","text":"A happened.","citations":[{"type":"web_search_result_location","url":"https://example.com/a",
				"title":"A","encrypted_index":"i","cited_text":"A"}]}]},
		{"role":"user","content":"more?"}]}`
	oa2 = `{"model":"gpt-5.5","tools":[{"type":"web_search"}],"input":[{"role":"user","content":"news?"},
		{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"news","sources":[{"type":"url","url":"https://example.com/a"}]}},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"A happened.","annotations":[{"type":"url_citation",
			"url":"https://example.com/a","title":"A","start_index":0,"end_index":1}]}]},
		{"role":"user","content":"more?"}]}`
)

// Requests shaped as the vendors document them pass; each refused shape gets its what, pointer and, where Claude Code's
// retry needs it, the vendor's wording.
func TestValidate(t *testing.T) {
	for _, c := range validBodies {
		if _, r := Validate(c.ep, []byte(c.body), &Policy{}); r != nil {
			t.Errorf("%s: refused: %+v", c.name, *r)
		}
	}
	for _, c := range refusedBodies {
		_, r := Validate(c.ep, []byte(c.body), &Policy{})
		if r == nil {
			t.Errorf("%s: passed", c.name)
			continue
		}
		if r.What != c.what || r.Ptr != c.ptr || (c.wording != "" && r.Wording != c.wording) {
			t.Errorf("%s: %+v, want what %s ptr %s wording %q", c.name, *r, c.what, c.ptr, c.wording)
		}
	}
	// a server tool the policy allows passes, and is reported for its taint
	c, r := Validate(msgs, []byte(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search","max_uses":3}]}`),
		&Policy{ServerTools: []string{"web_search"}})
	if r != nil || len(c.Server) != 1 || c.Server[0] != "web_search" {
		t.Errorf("allowed web_search: %v %+v", c.Server, r)
	}
	// #332: the next turn replays the server tool's own blocks and citations, with their vendor-made URLs. They pass when
	// the policy names the family, and are refused when it does not; a url key outside them is refused either way.
	ws := &Policy{ServerTools: []string{"web_search"}}
	for name, c := range map[string]struct {
		ep   Endpoint
		body string
	}{"anthropic": {msgs, turn2}, "openai": {resp, oa2}} {
		if ck, r := Validate(c.ep, []byte(c.body), ws); r != nil || !slices.Equal(ck.Server, []string{"web_search"}) {
			t.Errorf("%s turn 2, web_search allowed: %+v %v", name, r, ck.Server)
		}
		if _, r := Validate(c.ep, []byte(c.body), &Policy{}); r == nil {
			t.Errorf("%s turn 2, no policy: passed", name)
		}
		if _, r := Validate(c.ep, []byte(c.body), &Policy{ServerTools: []string{"web_fetch"}}); r == nil {
			t.Errorf("%s turn 2, only web_fetch allowed: passed", name)
		}
	}
	for name, b := range map[string]string{
		"a url beside the result blocks":                         strings.Replace(turn2, `"text":"A happened."`, `"text":"A happened.","url":"https://x.example"`, 1),
		"a server_tool_use of a family the policy does not name": strings.Replace(turn2, `"name":"web_search","input"`, `"name":"web_fetch","input"`, 1),
		"an extra key in a result block":                         strings.Replace(turn2, `"tool_use_id":"srvtoolu_1","content"`, `"tool_use_id":"srvtoolu_1","mcp_servers":[],"content"`, 1),
	} {
		if _, r := Validate(msgs, []byte(b), ws); r == nil {
			t.Errorf("%s: passed", name)
		}
	}
	// OpenAI's store goes out false, whatever the request said
	for _, b := range []string{`{"model":"gpt-5.5","input":"hi","store":true}`, `{"model":"gpt-5.5","input":"hi"}`} {
		c, r := Validate(resp, []byte(b), &Policy{})
		var out map[string]any
		if r != nil || json.Unmarshal(c.Body, &out) != nil || out["store"] != false {
			t.Errorf("%s: forwarded %s (%+v)", b, c.Body, r)
		}
	}
	// Anthropic's bytes go out as sent: preserved thinking and the attribution block need the request as Claude Code built it
	if c, _ := Validate(msgs, []byte(ccTurn), &Policy{}); string(c.Body) != ccTurn {
		t.Error("an Anthropic body was re-encoded")
	}
	if c, _ := Validate(msgs, []byte(ccTurn), &Policy{}); c.MaxOut != 32000 || !c.Stream || c.Model != "claude-opus-5-5" {
		t.Errorf("checked %+v", c)
	}
}

func TestBetas(t *testing.T) {
	if r := CheckBetas("anthropic", []string{"claude-code-20250219,interleaved-thinking-2025-05-14", " context-1m-2025-08-07 "}, &Policy{}); r != nil {
		t.Errorf("allowed betas refused: %+v", *r)
	}
	r := CheckBetas("anthropic", []string{"claude-code-20250219", "mcp-client-2025-11-20"}, &Policy{})
	if r == nil || r.What != "beta_header" || r.Wording != "capability_rejected: beta_header:mcp-client-2025-11-20" {
		t.Errorf("mcp beta: %+v", r)
	}
	if r := CheckBetas("anthropic", []string{"oauth-2025-04-20"}, &Policy{}); r == nil || r.Name != "oauth-2025-04-20" {
		t.Errorf("the OAuth beta (v1 is API keys only) passed: %+v", r)
	}
	if r := CheckBetas("anthropic", []string{"Bad Value\x1b[0m"}, &Policy{}); r == nil || r.Wording != "" || r.Name != "" {
		t.Errorf("a value outside the grammar was echoed: %+v", r)
	}
}

// FuzzValidate: no body panics the check, and nothing the default policy passes holds a refused field, a URL-bearing
// key outside the client's own tool arguments and schemas, or anything but the client's own tools, blocks and items
// (#62). It finds URL keys and types with walks of its own, so a hole in the code that refuses them fails it.
func FuzzValidate(f *testing.F) {
	seedValidate(f)
	f.Fuzz(func(t *testing.T, body string, n int) {
		ep := fuzzEndpoint(n)
		c, r := Validate(ep, []byte(body), &Policy{})
		if r != nil {
			return
		}
		top := passed(t, c)
		if bad := urlHeld(ep, top); len(bad) > 0 {
			t.Fatalf("passed a URL key at %v", bad)
		}
		if bad := notClient(ep, top); len(bad) > 0 {
			t.Fatalf("passed what is not the client's own at %v", bad)
		}
		if strings.Contains(c.Model, "\n") {
			t.Fatal("a model with a newline")
		}
	})
}

// FuzzValidateFamilies: with every server-tool family allowed, nothing passed holds a field refused whatever its value.
// It scans for no URL: a server tool's own output, sent back on a later turn, holds the vendor's URLs (#62).
func FuzzValidateFamilies(f *testing.F) {
	seedValidate(f)
	f.Fuzz(func(t *testing.T, body string, n int) {
		if c, r := Validate(fuzzEndpoint(n), []byte(body), &Policy{ServerTools: Families}); r == nil {
			passed(t, c)
		}
	})
}

// fuzzEndpoints are the endpoints with a body, which a Validate fuzz target's n picks from.
var fuzzEndpoints = []Endpoint{msgs, count, resp, chat}

func fuzzEndpoint(n int) Endpoint {
	return fuzzEndpoints[(n%len(fuzzEndpoints)+len(fuzzEndpoints))%len(fuzzEndpoints)]
}

// seedValidate seeds a Validate fuzz target with the replay corpus and the requests of TestValidate, TestPolicyOpens,
// TestClientToolSearch, TestReplayTurn2 and TestToolChoice (#62).
func seedValidate(f *testing.F) {
	add := func(ep Endpoint, body string) { f.Add(body, slices.Index(fuzzEndpoints, ep)) }
	files, _ := filepath.Glob(filepath.Join("testdata", "replay", "*.json"))
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		var r replayed
		if err := json.Unmarshal(b, &r); err != nil {
			f.Fatalf("%s: %v", name, err)
		}
		ep, _ := replayEndpoint(r.Path)
		add(ep, string(r.Body))
	}
	for _, c := range validBodies {
		add(c.ep, c.body)
	}
	for _, c := range refusedBodies {
		add(c.ep, c.body)
	}
	add(msgs, turn2)
	add(resp, oa2)
	for _, c := range policyOpens {
		add(c.ep, c.body)
	}
	for _, c := range mcpRefused {
		add(c.ep, c.body)
	}
	for _, c := range toolSearches {
		add(resp, c.body)
	}
	for _, ptr := range slices.Sorted(maps.Keys(searchNoExecution)) {
		add(resp, searchNoExecution[ptr])
	}
	for _, c := range turn2Cases {
		add(c.ep, c.body)
	}
	for _, c := range unsentInReplay {
		add(c.ep, c.body)
	}
	add(resp, screenshot)
	for _, c := range choiceRefused {
		add(c.ep, c.body)
	}
	for _, c := range choicePassed {
		add(c.ep, c.body)
	}
}

// passed is c's body, which Validate passed, decoded: it must decode, and hold no field refused whatever its value.
func passed(t *testing.T, c Checked) map[string]any {
	v, err := decodeLimited(c.Body, MaxDepth, MaxValues)
	if err != nil {
		t.Fatalf("passed bytes that don't decode: %v", err)
	}
	top := v.(map[string]any)
	for _, k := range never {
		if _, ok := top[k]; ok {
			t.Fatalf("passed %s", k)
		}
	}
	return top
}

// notClient are the pointers of what top, a body for ep that the default policy passed, holds of a server tool or of
// MCP (#62): a tools entry of a type the client's own tools do not have, wherever a tools list sits, and a message
// block or input item of a type the client's own do not have. A tool_search, and its call and output, are the client's
// own only when they say execution "client": any other search is the vendor's.
func notClient(ep Endpoint, top map[string]any) (bad []string) {
	tools, blocks := []string{"", "custom"}, []string{"text", "image", "document", "tool_use", "tool_result", "thinking", "redacted_thinking"}
	switch ep.Path {
	case "/v1/responses":
		tools = []string{"function", "custom", "namespace", "tool_search"}
		blocks = []string{"", "message", "function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output",
			"reasoning", "additional_tools", "tool_search_call", "tool_search_output"}
	case "/v1/chat/completions":
		tools, blocks = []string{"function"}, nil // a chat message's parts have no server tool's type
	}
	var each func(v any, p path, types []string)
	each = func(v any, p path, types []string) {
		l, _ := v.([]any)
		for i, e := range l {
			m, _ := e.(map[string]any)
			t, _ := m["type"].(string)
			if !slices.Contains(types, t) || strings.HasPrefix(t, "tool_search") && m["execution"] != "client" {
				bad = append(bad, p.idx(i).ptr())
			}
			if t == "namespace" || t == "additional_tools" || t == "tool_search_output" {
				each(m["tools"], p.idx(i).key("tools"), tools)
			}
		}
	}
	tc, _ := top["tool_choice"].(map[string]any)
	each(top["tools"], root().key("tools"), tools)
	each(tc["tools"], root().key("tool_choice").key("tools"), tools)
	each(top["input"], root().key("input"), blocks)
	each(top["instructions"], root().key("instructions"), blocks)
	if ep.Vendor == "anthropic" {
		ms, _ := top["messages"].([]any)
		for i, m := range ms {
			m, _ := m.(map[string]any)
			each(m["content"], root().key("messages").idx(i).key("content"), blocks)
		}
	}
	return bad
}

// urlHeld are the pointers of the URL-bearing keys in top, a body for ep that the default policy passed (#62): each url,
// image_url, file_url and file_id key, but a url or image_url that holds a data: URL, outside the client's own tool
// schemas, tool inputs and output schemas. It finds a tool's schema and a tool_use's input by the type of the entry or
// block that holds them, and calls none of the code it checks (urlScan, opaque, toolSchema, urlAllowed), so a hole in
// that code fails it.
func urlHeld(ep Endpoint, top map[string]any) (bad []string) {
	own := map[string]bool{ // the pointers of the client's own schemas and tool inputs: a url key there asks for no fetch
		"/output_config/format/schema": ep.Vendor == "anthropic",
		"/text/format/schema":          ep.Path == "/v1/responses",
		"/response_format/json_schema": ep.Path == "/v1/chat/completions",
	}
	var tools func(v any, p path) // a tools list of the client's
	tools = func(v any, p path) {
		l, _ := v.([]any)
		for i, e := range l {
			m, _ := e.(map[string]any)
			t, _ := m["type"].(string)
			switch {
			case ep.Vendor == "anthropic" && (t == "" || t == "custom"):
				own[p.idx(i).key("input_schema").ptr()] = true
			case ep.Path == "/v1/chat/completions" && t == "function":
				own[p.idx(i).key("function").key("parameters").ptr()] = true
			case ep.Path == "/v1/responses" && (t == "function" || t == "tool_search" && m["execution"] == "client"):
				own[p.idx(i).key("parameters").ptr()] = true
			case ep.Path == "/v1/responses" && t == "namespace":
				tools(m["tools"], p.idx(i).key("tools"))
			}
		}
	}
	tools(top["tools"], root().key("tools")) // not tool_choice.tools: it only names tools
	for _, k := range []string{"input", "instructions"} {
		l, _ := top[k].([]any)
		for i, e := range l { // a Responses item that holds a tools list
			if m, _ := e.(map[string]any); ep.Path == "/v1/responses" && (m["type"] == "additional_tools" || m["type"] == "tool_search_output") {
				tools(m["tools"], root().key(k).idx(i).key("tools"))
			}
		}
	}
	ms, _ := top["messages"].([]any)
	for i, m := range ms {
		m, _ := m.(map[string]any)
		content, _ := m["content"].([]any)
		for j, b := range content { // an Anthropic tool_use's input
			if b, _ := b.(map[string]any); ep.Vendor == "anthropic" && b["type"] == "tool_use" {
				own[root().key("messages").idx(i).key("content").idx(j).key("input").ptr()] = true
			}
		}
	}
	var scan func(v any, p path)
	scan = func(v any, p path) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				q := p.key(k)
				if own[q.ptr()] {
					continue
				}
				s, _ := e.(string)
				_, inner := e.(map[string]any)
				switch {
				case (k == "url" || k == "image_url") && strings.HasPrefix(s, "data:"):
				case k == "image_url" && inner: // a Chat image part: the url in it is checked
					scan(e, q)
				case k == "url" || k == "image_url" || k == "file_url" || k == "file_id":
					bad = append(bad, q.ptr())
				default:
					scan(e, q)
				}
			}
		case []any:
			for i, e := range x {
				scan(e, p.idx(i))
			}
		}
	}
	scan(top, root())
	return bad
}
