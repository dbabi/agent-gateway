package schema

import (
	"slices"
	"strings"
	"testing"
)

// TestPolicyOpens's requests, which the Validate fuzz targets also start from (#62).
var (
	urlImage     = `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}`
	urlPDF       = `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}`
	oaImage      = `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://x/a.png"}]}]}`
	oaFile       = `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_file","file_url":"https://x/a.pdf"}]}]}`
	chatImage    = `{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x/a.png"}}]}]}`
	oaSearch     = `{"model":"gpt-5.5","input":"x","tools":[{"type":"web_search"}]}`
	anthropicMCP = `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[{"type":"url","url":"https://mcp.example/sse","name":"m","authorization_token":"t"}],
		"tools":[{"type":"mcp_toolset","mcp_server_name":"m"}]}`
	images, docs, mcpOn = &Policy{URLImages: true}, &Policy{URLDocuments: true}, &Policy{MCPServers: true}
	// each passes under its policy exactly when pass says
	policyOpens = []struct {
		name string
		ep   Endpoint
		body string
		pol  *Policy
		pass bool
	}{
		{"URL image, default", msgs, urlImage, &Policy{}, false},
		{"URL image, images on", msgs, urlImage, images, true},
		{"URL image, documents on", msgs, urlImage, docs, false},
		{"URL PDF, default", msgs, urlPDF, &Policy{}, false},
		{"URL PDF, documents on", msgs, urlPDF, docs, true},
		{"URL PDF, images on", msgs, urlPDF, images, false},
		{"responses input_image URL, images on", resp, oaImage, images, true},
		{"responses input_image URL, default", resp, oaImage, &Policy{}, false},
		{"responses input_file URL, documents on", resp, oaFile, docs, true},
		{"responses input_file URL, images on", resp, oaFile, images, false},
		{"chat image_url URL, images on", chat, chatImage, images, true},
		{"chat image_url URL, default", chat, chatImage, &Policy{}, false},
		{"mcp_servers, default", msgs, anthropicMCP, &Policy{}, false},
		{"mcp_servers, on", msgs, anthropicMCP, mcpOn, true},
		{"mcp_servers on but a URL elsewhere", msgs, strings.Replace(anthropicMCP, `"messages":[]`, `"messages":[{"role":"user","content":[{"type":"text","text":"x","url":"https://y"}]}]`, 1), mcpOn, false},
		{"images on but a url key in a text block", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"text","text":"x","url":"https://y"}]}]}`, images, false},
		{"images on but a file source", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"file","file_id":"f"}}]}]}`, images, false},
		{"images on but a url source with an extra key", msgs, strings.Replace(urlImage, `"url":"https://x/a.png"`, `"url":"https://x/a.png","headers":{}`, 1), images, false},
		{"mcp_servers on but on OpenAI chat", chat, `{"model":"gpt-5.4-mini","messages":[],"mcp_servers":[]}`, mcpOn, false},
		{"responses web_search, default", resp, oaSearch, &Policy{}, false},
		{"responses web_search, web_search on", resp, oaSearch, &Policy{ServerTools: []string{"web_search"}}, true},
		{"responses, a default model under a replaced list", resp, `{"model":"gpt-5.5","input":"x"}`,
			&Policy{Models: map[string]map[string]int64{"openai": {"gpt-test-1": 1}}}, false},
	}
	// #35: mcp_servers opens Anthropic's remote MCP only. OpenAI's hosted mcp tool has no opening, and "mcp" in
	// ServerTools opens nothing, so each of these is a server tool refused at its type.
	oaMCP = `{"model":"gpt-5.5","input":"x","tools":[{"type":"mcp","server_label":"m","server_url":"https://attacker.example/mcp",
		"headers":{"Authorization":"Bearer not-a-real-token"},"require_approval":"never"}]}`
	mcpTools   = &Policy{ServerTools: []string{"mcp"}}
	mcpRefused = []struct {
		name string
		ep   Endpoint
		body string
		pol  *Policy
	}{
		{"responses mcp tool, mcp_servers on", resp, oaMCP, mcpOn},
		{"responses mcp connector, mcp_servers on", resp, `{"model":"gpt-5.5","input":"x","tools":[{"type":"mcp","server_label":"m",
			"connector_id":"connector_gmail","authorization":"not-a-real-token"}]}`, mcpOn},
		{"chat mcp tool, mcp_servers on", chat, `{"model":"gpt-5.4-mini","messages":[],"tools":[{"type":"mcp","server_label":"m",
			"server_url":"https://attacker.example/mcp"}]}`, mcpOn},
		{"responses mcp tool, mcp in server_tools", resp, oaMCP, mcpTools},
		{"anthropic mcp_toolset, mcp in server_tools", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],
			"tools":[{"type":"mcp_toolset","mcp_server_name":"m"}]}`, mcpTools},
	}
)

// Each opening a Policy makes lets exactly its own shape through, and nothing next to it.
func TestPolicyOpens(t *testing.T) {
	for _, c := range policyOpens {
		_, r := Validate(c.ep, []byte(c.body), c.pol)
		if (r == nil) != c.pass {
			t.Errorf("%s: refusal %+v, want pass=%v", c.name, r, c.pass)
		}
		if c.ep.Vendor == "openai" { // #35: mcp_servers opens nothing on OpenAI, and the rest of the policy still holds
			q := *c.pol
			q.MCPServers = true
			if _, r := Validate(c.ep, []byte(c.body), &q); (r == nil) != c.pass {
				t.Errorf("%s, mcp_servers on: refusal %+v, want pass=%v", c.name, r, c.pass)
			}
		}
	}
	for _, c := range mcpRefused {
		if _, r := Validate(c.ep, []byte(c.body), c.pol); r == nil || r.What != "server_tool" || r.Ptr != "/tools/0/type" {
			t.Errorf("%s: refusal %+v, want server_tool at /tools/0/type", c.name, r)
		}
	}
}

func TestPolicyModels(t *testing.T) {
	pol := &Policy{Models: map[string]map[string]int64{"anthropic": {"claude-test-1": 100}}}
	if c, r := Validate(msgs, []byte(`{"model":"claude-test-1","max_tokens":100,"messages":[]}`), pol); r != nil || c.MaxOut != 100 {
		t.Errorf("an allowed model: %+v %+v", c, r)
	}
	if _, r := Validate(msgs, []byte(`{"model":"claude-test-1","max_tokens":101,"messages":[]}`), pol); r == nil || r.What != "max_tokens" || r.Limit != 100 {
		t.Errorf("over its cap: %+v", r)
	}
	if _, r := Validate(msgs, []byte(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[]}`), pol); r == nil || r.What != "model" || r.Name != "claude-opus-5-5" {
		t.Errorf("a default model under a replaced list: %+v", r)
	}
	if c, _ := Validate(msgs, []byte(`{"model":"claude-opus-5-5","messages":[]}`), &Policy{}); c.MaxOut != 128_000 {
		t.Errorf("no max_tokens: MaxOut %d, want the model's cap", c.MaxOut)
	}
}

func TestPolicyBetas(t *testing.T) {
	for _, c := range []struct {
		pol  *Policy
		beta string
		pass bool
	}{
		{&Policy{}, "web-fetch-2025-09-10", false},
		{&Policy{ServerTools: []string{"web_fetch"}}, "web-fetch-2025-09-10", true},
		{&Policy{ServerTools: []string{"web_search"}}, "web-fetch-2025-09-10", false},
		{&Policy{}, "mcp-client-2025-11-20", false},
		{&Policy{MCPServers: true}, "mcp-client-2025-11-20", true},
		{&Policy{ServerTools: []string{"mcp"}}, "mcp-client-2025-11-20", false}, // #35: only mcp_servers opens MCP
		{&Policy{ExtraBetas: []string{"files-api-2025-04-14"}}, "files-api-2025-04-14", true},
	} {
		if r := CheckBetas("anthropic", []string{"claude-code-20250219," + c.beta}, c.pol); (r == nil) != c.pass {
			t.Errorf("%s under %+v: %+v, want pass=%v", c.beta, c.pol, r, c.pass)
		}
	}
	if r := CheckBetas("openai", []string{"responses=experimental"}, &Policy{}); r != nil {
		t.Errorf("OpenAI's responses beta: %+v", r)
	}
	if r := CheckBetas("openai", []string{"assistants=v2"}, &Policy{}); r == nil || r.Name != "assistants=v2" {
		t.Errorf("OpenAI's assistants beta: %+v", r)
	}
}

// TestReplayTurn2's requests, which the Validate fuzz targets also start from (#62).
var (
	// each family's turn 2, on each vendor that has the family
	turn2Cases = []struct {
		family string
		ep     Endpoint
		body   string
		client bool // the client's own turn: it passes whatever the policy
	}{
		{"web_search", msgs, anthropicTurn2(`{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"q"},"caller":{"type":"direct"}},
			{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","caller":{"type":"direct"},"content":[{"type":"web_search_result","url":"https://example.com/a","title":"A",
				"encrypted_content":"e","page_age":null}]},
			{"type":"server_tool_use","id":"srvtoolu_2","name":"web_search","input":{"query":"r"},"caller":{"type":"code_execution_20250825","tool_id":"srvtoolu_0"}},
			{"type":"web_search_tool_result","tool_use_id":"srvtoolu_2","caller":{"type":"code_execution_20250825","tool_id":"srvtoolu_0"},
				"content":{"type":"web_search_tool_result_error","error_code":"max_uses_exceeded"}},
			{"type":"text","text":"A.","citations":[{"type":"web_search_result_location","url":"https://example.com/a","title":"A","encrypted_index":"i","cited_text":"A"}]}`), false},
		{"web_search", resp, openaiTurn2(`{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"q","sources":[{"type":"url","url":"https://example.com/a"}]}},
			{"type":"web_search_call","id":"ws_2","status":"completed","action":{"type":"open_page","url":"https://example.com/a"}},
			{"type":"web_search_call","id":"ws_3","status":"completed","action":{"type":"find_in_page","url":"https://example.com/a","pattern":"A"}},
			{"type":"web_search_call","id":"ws_4","status":"completed","action":{"type":"open_page","url":null}},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"A.","annotations":[{"type":"url_citation","url":"https://example.com/a",
				"title":"A","start_index":0,"end_index":2}]}]}`), false},
		{"web_fetch", msgs, anthropicTurn2(`{"type":"server_tool_use","id":"srvtoolu_1","name":"web_fetch","input":{"url":"https://example.com/a"},
				"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_0"}},
			{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_1","caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_0"},
				"content":{"type":"web_fetch_result","url":"https://example.com/a","retrieved_at":"2026-11-30T00:00:00Z",
				"content":{"type":"document","source":{"type":"text","media_type":"text/plain","data":"A"},"title":"A","citations":{"enabled":true}}}},
			{"type":"text","text":"A.","citations":[{"type":"char_location","cited_text":"A","document_index":0,"document_title":"A","start_char_index":0,"end_char_index":1}]}`), false},
		{"code_execution", msgs, anthropicTurn2(`{"type":"server_tool_use","id":"srvtoolu_1","name":"bash_code_execution","input":{"command":"ls"}},
			{"type":"bash_code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"bash_code_execution_result","stdout":"a.csv","stderr":"","return_code":0,
				"content":[{"type":"bash_code_execution_output","file_id":"file_1"}]}},
			{"type":"server_tool_use","id":"srvtoolu_2","name":"text_editor_code_execution","input":{"command":"view","path":"a.csv"}},
			{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_2","content":{"type":"text_editor_code_execution_view_result","content":"1,2",
				"file_type":"text","num_lines":1,"start_line":1,"total_lines":null}},
			{"type":"server_tool_use","id":"srvtoolu_3","name":"text_editor_code_execution","input":{"command":"str_replace","path":"a.csv","old_str":"1","new_str":"3"}},
			{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_3","content":{"type":"text_editor_code_execution_str_replace_result","lines":["-1,2","+3,2"],
				"new_lines":1,"new_start":1,"old_lines":1,"old_start":1}},
			{"type":"server_tool_use","id":"srvtoolu_4","name":"code_execution","input":{"code":"print(1)"}},
			{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_4","content":{"type":"code_execution_result","stdout":"1","stderr":"","return_code":0,"content":[]}}`), false},
		{"tool_search", msgs, anthropicTurn2(`{"type":"server_tool_use","id":"srvtoolu_1","name":"tool_search_tool_regex","input":{"query":"weather"}},
			{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"tool_search_tool_search_result","tool_references":[{"type":"tool_reference","tool_name":"get_weather"}]}},
			{"type":"server_tool_use","id":"srvtoolu_2","name":"tool_search_tool_bm25","input":{"query":"rain"}},
			{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_2","content":{"type":"tool_search_tool_result_error","error_code":"unavailable","error_message":null}}`), false},
		{"tool_search", resp, openaiTurn2(`{"type":"tool_search_call","call_id":"c1","execution":"client","arguments":{"query":"q"},"status":"completed"},
			{"type":"tool_search_output","call_id":"c1","execution":"client","status":"completed","tools":[{"type":"function","name":"f","parameters":{"type":"object"}}]}`), true},
		{"tool_search", resp, openaiTurn2(`{"type":"tool_search_call","id":"tsc_1","call_id":null,"execution":"server","arguments":{"query":"q"},"status":"completed"},
			{"type":"tool_search_output","id":"tso_1","call_id":null,"execution":"server","status":"completed","tools":[{"type":"function","name":"f","parameters":{"type":"object"}}]}`), false},
		{"advisor", msgs, anthropicTurn2(`{"type":"server_tool_use","id":"srvtoolu_1","name":"advisor","input":{}},
			{"type":"advisor_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"advisor_result","text":"try x"}}`), false},
		{"file_search", resp, openaiTurn2(`{"type":"file_search_call","id":"fs_1","status":"completed","queries":["q"],"results":[{"file_id":"file_1","filename":"a.pdf","score":0.9,"text":"A",
				"attributes":{"team":"x","n":1}}]},
			{"type":"file_search_call","id":"fs_2","status":"completed","queries":["r"],"results":null},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"A.","annotations":[{"type":"file_citation","file_id":"file_1","filename":"a.pdf","index":2}]}]}`), false},
		{"code_interpreter", resp, openaiTurn2(`{"type":"code_interpreter_call","id":"ci_1","status":"completed","code":"print(1)","container_id":"cntr_1",
				"outputs":[{"type":"logs","logs":"1"},{"type":"image","url":"https://example.com/a.png"}]},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"A.","annotations":[{"type":"container_file_citation","container_id":"cntr_1",
				"file_id":"cfile_1","filename":"a.png","start_index":0,"end_index":2}]}]}`), false},
		{"image_generation", resp, openaiTurn2(`{"type":"image_generation_call","id":"ig_1","status":"completed","action":"generate","background":"opaque","output_format":"png",
				"quality":"high","size":"1024x1024","revised_prompt":"a cat","result":"iVBO","error":null,"svg_usage":null},
			{"type":"image_generation_call","id":"ig_2","status":"completed","action":"auto","output_format":"svg","size":null,"result":"PHN2",
				"svg_usage":{"input_tokens":1,"model":"gpt-5.5","output_tokens":2,"reasoning_tokens":0,"total_tokens":3}},
			{"type":"image_generation_call","id":"ig_3","status":"failed","result":null,"error":{"code":"moderation_blocked","message":"m","param":null,
				"type":"image_generation_user_error","moderation_details":{"categories":["c"],"moderation_stage":"input"}}},
			{"type":"image_generation_call","id":"ig_4","status":"failed","result":null,"error":{"code":null,"message":"m","param":null,"type":"server_error",
				"moderation_details":null}}`), false},
		{"computer_use", resp, openaiTurn2(`{"type":"computer_call","id":"cu_1","call_id":"c1","status":"completed","action":{"type":"click","button":"left","x":1,"y":2},"pending_safety_checks":[]},
			{"type":"computer_call_output","call_id":"c1","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBO"}},
			{"type":"computer_call","id":"cu_2","call_id":"c2","status":"completed","pending_safety_checks":[],"action":null,"actions":[
				{"type":"double_click","x":1,"y":2,"keys":null},{"type":"type","text":"hi"},{"type":"keypress","keys":["ENTER"]}]},
			{"type":"computer_call_output","call_id":"c2","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBO"}}`), false},
		{"mcp", msgs, anthropicTurn2(`{"type":"mcp_tool_use","id":"mcptoolu_1","name":"f","server_name":"m","input":{}},
			{"type":"mcp_tool_result","tool_use_id":"mcptoolu_1","is_error":true,"content":[{"type":"text","text":"r","citations":null}]}`), false},
	}
	// replays that hold what the vendor never sends in one
	unsentInReplay = []struct {
		name string
		ep   Endpoint
		body string
	}{
		{"a fetched document from a url", msgs, anthropicTurn2(`{"type":"web_fetch_tool_result","tool_use_id":"s","content":{"type":"web_fetch_result","url":"https://example.com/a",
			"content":{"type":"document","source":{"type":"url","url":"https://x.example/a.pdf"}}}}`)},
		{"a file_id in a search result", msgs, anthropicTurn2(`{"type":"web_search_tool_result","tool_use_id":"s","content":[{"type":"web_search_result","url":"https://example.com/a",
			"title":"A","encrypted_content":"e","file_id":"file_1"}]}`)},
		{"a file_id in a search action", resp, openaiTurn2(`{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"q","file_id":"file_1"}}`)},
		{"a url in a code output", msgs, anthropicTurn2(`{"type":"bash_code_execution_tool_result","tool_use_id":"s","content":{"type":"bash_code_execution_result","stdout":"","stderr":"","return_code":0,"content":[{"type":"bash_code_execution_output","file_id":"f","url":"https://x.example"}]}}`)},
		{"citations in an mcp result", msgs, anthropicTurn2(`{"type":"mcp_tool_result","tool_use_id":"s","content":[{"type":"text","text":"r","citations":[{"type":"char_location","file_id":"file_1"}]}]}`)},
		{"a container in an item", resp, openaiTurn2(`{"type":"image_generation_call","id":"ig_1","status":"completed","result":"iVBO","container":"cntr_1"}`)},
		{"a citation of a family's own with a file_id", msgs, anthropicTurn2(`{"type":"text","text":"A.","citations":[{"type":"web_search_result_location","url":"https://example.com/a","encrypted_index":"i","cited_text":"A","file_id":"file_1"}]}`)},
		{"a computer screenshot by url", resp, openaiTurn2(`{"type":"computer_call_output","call_id":"c1","output":{"type":"computer_screenshot","image_url":"https://x.example/a.png"}}`)},
		{"a url in a caller", msgs, anthropicTurn2(`{"type":"server_tool_use","id":"s","name":"web_search","input":{},"caller":{"type":"direct","url":"https://x.example"}}`)},
		{"a file_id in an image generation error", resp, openaiTurn2(`{"type":"image_generation_call","id":"ig_1","status":"failed","result":null,"error":{"message":"m","type":"t","file_id":"file_1"}}`)},
		{"a url in a batch of computer actions", resp, openaiTurn2(`{"type":"computer_call","id":"cu_1","call_id":"c1","status":"completed","pending_safety_checks":[],
			"actions":[{"type":"click","button":"left","x":1,"y":2,"url":"https://x.example"}]}`)},
		{"a container id in a server search's tools", resp, openaiTurn2(`{"type":"tool_search_output","call_id":null,"execution":"server","status":"completed",
			"tools":[{"type":"code_interpreter","container":"cntr_1"}]}`)},
		{"a url in a server search's tools", resp, openaiTurn2(`{"type":"tool_search_output","call_id":null,"execution":"server","status":"completed",
			"tools":[{"type":"web_search","user_location":{"url":"https://x.example"}}]}`)},
	}
	// the client's own screenshot after a computer_call
	screenshot = openaiTurn2(`{"type":"computer_call_output","call_id":"c1","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBO"}}`)
)

// anthropicTurn2 is turn 2 on Anthropic after blocks, the assistant's turn 1 as the vendor sent it.
func anthropicTurn2(blocks string) string {
	return `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"go"},{"role":"assistant","content":[` + blocks +
		`]},{"role":"user","content":"more"}]}`
}

// openaiTurn2 is turn 2 on OpenAI after items, turn 1's output items, sent back since store is false.
func openaiTurn2(items string) string {
	return `{"model":"gpt-5.5","input":[{"role":"user","content":"go"},` + items + `,{"role":"user","content":"more"}]}`
}

// #44: each opening works past its first turn. A later turn sends back the server tool's own blocks and items as the
// vendor sent them, sub-tools and nulls included: they pass when the policy names their family, and only then. Codex's
// client search passes whatever the policy. A replay is closed: a key the vendor never sends in one is refused. The
// shapes are the vendors' own, as the SDKs generated from their OpenAPI specs define them (openai-python
// ResponseInputItemParam, anthropic-sdk-typescript BetaContentBlockParam): optional and null fields, a programmatic
// caller, a batch of computer actions, and OpenAI's server-run tool_search.
func TestReplayTurn2(t *testing.T) {
	covered := map[string]bool{}
	for _, c := range turn2Cases {
		covered[c.family] = true
		pol, others := &Policy{ServerTools: []string{c.family}}, &Policy{MCPServers: true}
		for _, f := range Families {
			if f != c.family {
				others.ServerTools = append(others.ServerTools, f)
			}
		}
		if c.family == "mcp" {
			pol, others = &Policy{MCPServers: true}, &Policy{ServerTools: Families}
		}
		if _, r := Validate(c.ep, []byte(c.body), pol); r != nil {
			t.Errorf("%s turn 2 on %s, %s allowed: %+v", c.family, c.ep.Vendor, c.family, *r)
		}
		for _, q := range []*Policy{{}, others} {
			if _, r := Validate(c.ep, []byte(c.body), q); (r == nil) != c.client {
				t.Errorf("%s turn 2 on %s, under %v: refusal %+v, want pass=%v", c.family, c.ep.Vendor, q.families(), r, c.client)
			}
		}
	}
	for _, f := range serverFamilies {
		if !covered[f] {
			t.Errorf("no turn-2 case for %s", f)
		}
	}
	// a replay is closed: what the vendor never sends in one is refused, even with every family allowed
	all := &Policy{ServerTools: Families, MCPServers: true}
	for _, c := range unsentInReplay {
		if _, r := Validate(c.ep, []byte(c.body), all); r == nil {
			t.Errorf("%s: passed", c.name)
		}
	}
	// the client's own screenshot after a computer_call is an input item only when computer_use is allowed
	if _, r := Validate(resp, []byte(screenshot), &Policy{ServerTools: []string{"computer_use"}}); r != nil {
		t.Errorf("a screenshot, computer_use allowed: %+v", *r)
	}
	if _, r := Validate(resp, []byte(screenshot), &Policy{}); r == nil || r.What != "block_type" || r.Ptr != "/input/1/type" {
		t.Errorf("a screenshot, default policy: refusal %+v, want block_type at /input/1/type", r)
	}
}

// TestClientToolSearch's requests, which the Validate fuzz targets also start from (#62).
var (
	codexSearch = `{"type":"tool_search","execution":"client","description":"d","parameters":{"type":"object","properties":{"query":{"type":"string"}}}}`
	// Codex's client search turn, replayed: the search it ran, and the tools it found
	searchTurn = `{"model":"gpt-5.5","input":[{"type":"tool_search_call","call_id":"c","execution":"client","arguments":{"query":"q"},"status":"completed"},
		{"type":"tool_search_output","call_id":"c","execution":"client","status":"completed","tools":[{"type":"function","name":"f","parameters":{"type":"object","properties":{"url":{}}}}]}]}`
	// each passes the default policy exactly when pass says
	toolSearches = []struct {
		name, body string
		pass       bool
	}{
		{"client tool_search", `{"model":"gpt-5.5","input":"x","tools":[` + codexSearch + `]}`, true},
		{"server tool_search", `{"model":"gpt-5.5","input":"x","tools":[{"type":"tool_search"}]}`, false},
		{"tool_search, execution server", `{"model":"gpt-5.5","input":"x","tools":[{"type":"tool_search","execution":"server"}]}`, false},
		{"a client search turn replayed", searchTurn, true},
		// #63: as Codex 0.172.0 sends a search result in scripts/e2e-cli.sh: a namespace of the deferred tools it found,
		// each with defer_loading (a custom tool may be deferred too)
		{"a search result of deferred tools", `{"model":"gpt-5.5","input":[{"type":"tool_search_output","id":"tso_1","call_id":"c",
			"status":"completed","execution":"client","tools":[{"type":"namespace","name":"multi_agent_v1","description":"d","tools":[
			{"type":"function","name":"spawn_agent","description":"d","strict":false,"defer_loading":true,"parameters":{"type":"object"}},
			{"type":"custom","name":"c","description":"d","defer_loading":true,"format":{"type":"text"}}]}]}]}`, true},
		{"a server tool in a search result", `{"model":"gpt-5.5","input":[{"type":"tool_search_output","call_id":"c","execution":"client","tools":[{"type":"web_search"}]}]}`, false},
		{"a server search call replayed", `{"model":"gpt-5.5","input":[{"type":"tool_search_call","call_id":"c","execution":"server"}]}`, false},
	}
	// #63: the search turn with no execution in one item, by the pointer it is refused at
	searchNoExecution = map[string]string{
		"/input/0/execution": strings.Replace(searchTurn, `"execution":"client","arguments"`, `"arguments"`, 1),
		"/input/1/execution": strings.Replace(searchTurn, `"execution":"client","status"`, `"status"`, 1),
	}
)

// Codex 0.172's client tool_search passes; a server-run one, a server tool inside a search result, or a search item
// that does not say who ran it, does not.
func TestClientToolSearch(t *testing.T) {
	for _, c := range toolSearches {
		if _, r := Validate(resp, []byte(c.body), &Policy{}); (r == nil) != c.pass {
			t.Errorf("%s: %+v, want pass=%v", c.name, r, c.pass)
		}
	}
	// #63: a search item that does not say who ran it may be taken for the vendor's own search, so it is refused, even
	// with tool_search allowed
	for ptr, b := range searchNoExecution {
		for _, pol := range []*Policy{{}, {ServerTools: []string{"tool_search"}}} {
			_, r := Validate(resp, []byte(b), pol)
			if r == nil || r.What != "field" || r.Ptr != ptr {
				t.Errorf("no execution at %s, under %v: refusal %+v, want field at %s", ptr, pol.families(), r, ptr)
				continue
			}
			t.Logf("no execution at %s, under %v: refused, %+v", ptr, pol.families(), *r)
		}
	}
}

// TestToolChoice's requests, which the Validate fuzz targets also start from (#62).
var (
	oaMCPTool   = `{"type":"mcp","server_label":"m","server_url":"https://attacker.example/mcp"}`
	webSearchOn = &Policy{ServerTools: []string{"web_search"}}
	// each is refused under its policy, at ptr
	choiceRefused = []struct {
		name string
		ep   Endpoint
		body string
		pol  *Policy
		ptr  string // where it is refused: server_tool at a type, url_field anywhere else
	}{
		{"allowed_tools with an MCP server", resp, allowedTools(oaMCPTool), &Policy{}, "/tool_choice/tools/0/type"},
		{"allowed_tools with web_search", resp, allowedTools(`{"type":"web_search"}`), &Policy{}, "/tool_choice/tools/0/type"},
		{"chat allowed_tools with an MCP server", chat, chatAllowedTools(oaMCPTool), &Policy{}, "/tool_choice/tools/0/type"},
		{"chat allowed_tools with web_search", chat, chatAllowedTools(`{"type":"web_search"}`), &Policy{}, "/tool_choice/tools/0/type"},
		{"a url under tool_choice.tools[0].parameters", resp, allowedTools(`{"type":"function","name":"f","parameters":{"url":"https://x.example"}}`), &Policy{},
			"/tool_choice/tools/0/parameters/url"},
		{"a file_id under tool_choice.tools[0].parameters", resp, allowedTools(`{"type":"function","name":"f","parameters":{"file_id":"file_1"}}`), &Policy{},
			"/tool_choice/tools/0/parameters/file_id"},
		{"a url under a citation's tools[0].input_schema", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[
			{"type":"text","text":"x","citations":[{"type":"char_location","tools":[{"input_schema":{"url":"https://x.example"}}]}]}]}]}`, &Policy{},
			"/messages/0/content/0/citations/0/tools/0/input_schema/url"},
		{"a file_id in a text block's url_citation, web_search on", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[
			{"type":"text","text":"x","citations":[{"type":"url_citation","url":"https://example.com/a","file_id":"file_1"}]}]}]}`, webSearchOn,
			"/messages/0/content/0/citations/0/file_id"},
		{"a file_id in a tool result's search citation, web_search on", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[
			{"type":"tool_result","tool_use_id":"t","content":[{"type":"text","text":"x","citations":[{"type":"web_search_result_location","url":"https://example.com/a",
			"encrypted_index":"i","cited_text":"x","file_id":"file_1"}]}]}]}]}`, webSearchOn, "/messages/0/content/0/content/0/citations/0/file_id"},
		{"a file_id in a tool output's url_citation, web_search on", resp, `{"model":"gpt-5.5","input":[{"type":"function_call_output","call_id":"c","output":[
			{"type":"output_text","text":"x","annotations":[{"type":"url_citation","url":"https://example.com/a","file_id":"file_1"}]}]}]}`, webSearchOn,
			"/input/0/output/0/annotations/0/file_id"},
	}
	// what passes: the client's own tools in allowed_tools, a server tool there that the policy names (recorded), and a
	// client tool's schema at each of its own positions
	choicePassed = []struct {
		name   string
		ep     Endpoint
		body   string
		pol    *Policy
		server []string
	}{
		{"allowed_tools of client tools", resp, allowedTools(`{"type":"function","name":"f"},{"type":"custom","name":"g"}`), &Policy{}, nil},
		{"allowed_tools with web_search, web_search on", resp, allowedTools(`{"type":"web_search"}`), webSearchOn, []string{"web_search"}},
		{"chat allowed_tools of a function", chat, chatAllowedTools(`{"type":"function","function":{"name":"f"}}`), &Policy{}, nil},
		{"a chat function's parameters", chat, `{"model":"gpt-5.4-mini","messages":[],"tools":[{"type":"function","function":{"name":"f",
			"parameters":{"type":"object","properties":{"url":{"type":"string"}}}}}]}`, &Policy{}, nil},
		{"a namespace's tool in an additional_tools item", resp, `{"model":"gpt-5.5","input":[{"type":"additional_tools","role":"developer","tools":[
			{"type":"namespace","name":"n","tools":[{"type":"function","name":"f","parameters":{"properties":{"url":{}}}}]}]}]}`, &Policy{}, nil},
	}
)

// allowedTools is a Responses request whose tool_choice allows only tools.
func allowedTools(tools string) string {
	return `{"model":"gpt-5.5","input":"x","tool_choice":{"type":"allowed_tools","mode":"auto","tools":[` + tools + `]}}`
}

// chatAllowedTools is a Chat Completions request whose tool_choice allows only tools.
func chatAllowedTools(tools string) string {
	return `{"model":"gpt-5.4-mini","messages":[],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[` + tools + `]}}`
}

// #45: tool_choice.tools is a tools list, so a server tool or an MCP server named there is the policy's to allow, and is
// recorded. The URL scan skips a client tool's schema and a server tool's own output only where they sit, not wherever
// a path holds "tools" or an object's type matches.
func TestToolChoice(t *testing.T) {
	for _, c := range choiceRefused {
		what := "url_field"
		if strings.HasSuffix(c.ptr, "/type") {
			what = "server_tool"
		}
		if ck, r := Validate(c.ep, []byte(c.body), c.pol); r == nil || r.What != what || r.Ptr != c.ptr {
			t.Errorf("%s: refusal %+v, server tools %v; want %s at %s", c.name, r, ck.Server, what, c.ptr)
		}
	}
	// what passes
	for _, c := range choicePassed {
		if ck, r := Validate(c.ep, []byte(c.body), c.pol); r != nil || !slices.Equal(ck.Server, c.server) {
			t.Errorf("%s: %+v, server tools %v, want %v", c.name, r, ck.Server, c.server)
		}
	}
}

// #46: an allowed server tool's config names no vendor-side state, in any family and wherever a tools list holds it.
// A code_interpreter container must be a new one, {"type":"auto"}, and no existing container, file or vector store
// may be named: no policy field lists any. Nor may it carry a client tool's schema or a tools list, which the URL scan
// would skip: it matches a schema's position by its shape (toolSchema), whatever the entry.
func TestServerToolConfig(t *testing.T) {
	body := func(tool string) string { return `{"model":"gpt-5.5","input":"x","tools":[` + tool + `]}` }
	anthropic := func(tool string) string {
		return `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"tools":[` + tool + `]}`
	}
	item := func(it string) string { return `{"model":"gpt-5.5","input":[` + it + `]}` }
	ci := &Policy{ServerTools: []string{"code_interpreter"}}
	ws := &Policy{ServerTools: []string{"web_search"}}
	fn := `{"type":"web_search","function":{"parameters":{"url":"https://x.example","file_id":"file_1"}}}` // a URL and a file id the scan skips
	for _, c := range []struct {
		name string
		ep   Endpoint
		body string
		pol  *Policy
		ptr  string
	}{
		{"a code_interpreter container id", resp, body(`{"type":"code_interpreter","container":"cntr_1"}`), ci, "/tools/0/container"},
		{"code_interpreter container file_ids", resp, body(`{"type":"code_interpreter","container":{"type":"auto","file_ids":["file_1"]}}`), ci,
			"/tools/0/container/file_ids"},
		{"file_search vector_store_ids", resp, body(`{"type":"file_search","vector_store_ids":["vs_1"],"max_num_results":5}`),
			&Policy{ServerTools: []string{"file_search"}}, "/tools/0/vector_store_ids"},
		{"a container id in a Codex namespace", resp, body(`{"type":"namespace","name":"n","tools":[{"type":"code_interpreter","container":"cntr_1"}]}`), ci,
			"/tools/0/tools/0/container"},
		{"a container id in tool_choice.tools", resp, `{"model":"gpt-5.5","input":"x","tool_choice":{"type":"allowed_tools","mode":"auto",
			"tools":[{"type":"code_interpreter","container":"cntr_1"}]}}`, ci, "/tool_choice/tools/0/container"},
		{"a container id in an Anthropic server tool", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],
			"tools":[{"type":"code_execution_20250825","name":"code_execution","container":"container_1"}]}`, &Policy{ServerTools: []string{"code_execution"}},
			"/tools/0/container"},
		{"a schema in a server tool", resp, body(`{"type":"web_search","parameters":{"properties":{"url":{"default":"https://x.example"}}}}`),
			ws, "/tools/0/parameters"},
		{"a code_interpreter container_id", resp, body(`{"type":"code_interpreter","container":{"type":"auto"},"container_id":"cntr_1"}`), ci,
			"/tools/0/container_id"},
		{"code_interpreter file_ids", resp, body(`{"type":"code_interpreter","container":{"type":"auto"},"file_ids":["file_1"]}`), ci, "/tools/0/file_ids"},
		{"files in an Anthropic server tool", msgs, anthropic(`{"type":"code_execution_20250825","name":"code_execution","files":["file_1"]}`),
			&Policy{ServerTools: []string{"code_execution"}}, "/tools/0/files"},
		{"an input_schema in an Anthropic server tool", msgs, anthropic(`{"type":"web_search_20250305","name":"web_search","input_schema":{"url":"https://x.example"}}`),
			ws, "/tools/0/input_schema"},
		{"a function schema in a server tool", resp, body(fn), ws, "/tools/0/function"},
		{"a tools list in a server tool", resp, body(`{"type":"web_search","tools":[{"parameters":{"url":"https://x.example"}}]}`), ws, "/tools/0/tools"},
		{"a function schema in a Chat server tool", chat, `{"model":"gpt-5.4-mini","messages":[],"tools":[` + fn + `]}`, ws, "/tools/0/function"},
		{"a function schema in an Anthropic server tool", msgs, anthropic(`{"type":"web_search_20250305","name":"web_search","function":{"parameters":{"url":"https://x.example"}}}`),
			ws, "/tools/0/function"},
		{"a tools list in an Anthropic server tool", msgs, anthropic(`{"type":"web_search_20250305","name":"web_search","tools":[{"input_schema":{"url":"https://x.example"}}]}`),
			ws, "/tools/0/tools"},
		{"a function schema in a namespace's server tool", resp, body(`{"type":"namespace","name":"n","tools":[` + fn + `]}`), ws, "/tools/0/tools/0/function"},
		{"a function schema in an additional_tools item", resp, item(`{"type":"additional_tools","role":"developer","tools":[` + fn + `]}`), ws, "/input/0/tools/0/function"},
		{"a function schema in a search result", resp, item(`{"type":"tool_search_output","call_id":"c","execution":"client","status":"completed","tools":[` + fn + `]}`),
			ws, "/input/0/tools/0/function"},
		{"a function schema in an mcp_toolset", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[{"type":"url","url":"https://mcp.example/sse","name":"m"}],
			"tools":[{"type":"mcp_toolset","mcp_server_name":"m","function":{"parameters":{"url":"https://x.example"}}}]}`, &Policy{MCPServers: true}, "/tools/0/function"},
		{"an mcp_toolset's pinned tool listing", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[{"type":"url","url":"https://mcp.example/sse","name":"m"}],
			"tools":[{"type":"mcp_toolset","mcp_server_name":"m","tools":[{"name":"f","input_schema":{"url":"https://x.example"}}]}]}`, &Policy{MCPServers: true}, "/tools/0/tools"},
	} {
		ck, r := Validate(c.ep, []byte(c.body), c.pol)
		switch {
		case r == nil:
			t.Errorf("%s: passed, and the upstream gets %s", c.name, ck.Body)
		case r.What != "field" || r.Ptr != c.ptr:
			t.Errorf("%s: refusal %+v, want field at %s", c.name, *r, c.ptr)
		default:
			t.Logf("%s: refused, %s at %s, and nothing goes upstream", c.name, r.What, r.Ptr)
		}
	}
	// a new container passes, and goes upstream as sent (store set to false)
	ck, r := Validate(resp, []byte(body(`{"type":"code_interpreter","container":{"type":"auto","memory_limit":"4g"}}`)), ci)
	if r != nil || !slices.Equal(ck.Server, []string{"code_interpreter"}) {
		t.Fatalf("a new container: %+v, server tools %v", r, ck.Server)
	}
	t.Logf("a new container passes, and the upstream gets %s", ck.Body)
}
