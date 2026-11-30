package schema

import (
	"strings"
	"testing"
)

// Each opening a Policy makes lets exactly its own shape through, and nothing next to it.
func TestPolicyOpens(t *testing.T) {
	msgs := Endpoints["/anthropic/v1/messages"]
	resp := Endpoints["/openai/v1/responses"]
	chat := Endpoints["/openai/v1/chat/completions"]
	urlImage := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x/a.png"}}]}]}`
	urlPDF := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"url","url":"https://x/a.pdf"}}]}]}`
	oaImage := `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://x/a.png"}]}]}`
	oaFile := `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_file","file_url":"https://x/a.pdf"}]}]}`
	chatImage := `{"model":"gpt-5.4-mini","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x/a.png"}}]}]}`
	oaSearch := `{"model":"gpt-5.5","input":"x","tools":[{"type":"web_search"}]}`
	mcp := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[{"type":"url","url":"https://mcp.example/sse","name":"m","authorization_token":"t"}],
		"tools":[{"type":"mcp_toolset","mcp_server_name":"m"}]}`
	images, docs, mcpOn := &Policy{URLImages: true}, &Policy{URLDocuments: true}, &Policy{MCPServers: true}
	for _, c := range []struct {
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
		{"mcp_servers, default", msgs, mcp, &Policy{}, false},
		{"mcp_servers, on", msgs, mcp, mcpOn, true},
		{"mcp_servers on but a URL elsewhere", msgs, strings.Replace(mcp, `"messages":[]`, `"messages":[{"role":"user","content":[{"type":"text","text":"x","url":"https://y"}]}]`, 1), mcpOn, false},
		{"images on but a url key in a text block", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"text","text":"x","url":"https://y"}]}]}`, images, false},
		{"images on but a file source", msgs, `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"file","file_id":"f"}}]}]}`, images, false},
		{"images on but a url source with an extra key", msgs, strings.Replace(urlImage, `"url":"https://x/a.png"`, `"url":"https://x/a.png","headers":{}`, 1), images, false},
		{"mcp_servers on but on OpenAI chat", chat, `{"model":"gpt-5.4-mini","messages":[],"mcp_servers":[]}`, mcpOn, false},
		{"responses web_search, default", resp, oaSearch, &Policy{}, false},
		{"responses web_search, web_search on", resp, oaSearch, &Policy{ServerTools: []string{"web_search"}}, true},
		{"responses, a default model under a replaced list", resp, `{"model":"gpt-5.5","input":"x"}`,
			&Policy{Models: map[string]map[string]int64{"openai": {"gpt-test-1": 1}}}, false},
	} {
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
	// #35: mcp_servers opens Anthropic's remote MCP only. OpenAI's hosted mcp tool has no opening, and "mcp" in
	// ServerTools opens nothing, so each of these is a server tool refused at its type.
	oaMCP := `{"model":"gpt-5.5","input":"x","tools":[{"type":"mcp","server_label":"m","server_url":"https://attacker.example/mcp",
		"headers":{"Authorization":"Bearer not-a-real-token"},"require_approval":"never"}]}`
	mcpTools := &Policy{ServerTools: []string{"mcp"}}
	for _, c := range []struct {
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
	} {
		if _, r := Validate(c.ep, []byte(c.body), c.pol); r == nil || r.What != "server_tool" || r.Ptr != "/tools/0/type" {
			t.Errorf("%s: refusal %+v, want server_tool at /tools/0/type", c.name, r)
		}
	}
}

func TestPolicyModels(t *testing.T) {
	msgs := Endpoints["/anthropic/v1/messages"]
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

// Codex 0.172's client tool_search passes; a server-run one, or a server tool inside a search result, does not.
func TestClientToolSearch(t *testing.T) {
	resp := Endpoints["/openai/v1/responses"]
	client := `{"type":"tool_search","execution":"client","description":"d","parameters":{"type":"object","properties":{"query":{"type":"string"}}}}`
	for _, c := range []struct {
		name, body string
		pass       bool
	}{
		{"client tool_search", `{"model":"gpt-5.5","input":"x","tools":[` + client + `]}`, true},
		{"server tool_search", `{"model":"gpt-5.5","input":"x","tools":[{"type":"tool_search"}]}`, false},
		{"tool_search, execution server", `{"model":"gpt-5.5","input":"x","tools":[{"type":"tool_search","execution":"server"}]}`, false},
		{"a client search turn replayed", `{"model":"gpt-5.5","input":[{"type":"tool_search_call","call_id":"c","execution":"client","arguments":{"query":"q"},"status":"completed"},
			{"type":"tool_search_output","call_id":"c","execution":"client","status":"completed","tools":[{"type":"function","name":"f","parameters":{"type":"object","properties":{"url":{}}}}]}]}`, true},
		{"a server tool in a search result", `{"model":"gpt-5.5","input":[{"type":"tool_search_output","call_id":"c","execution":"client","tools":[{"type":"web_search"}]}]}`, false},
		{"a server search call replayed", `{"model":"gpt-5.5","input":[{"type":"tool_search_call","call_id":"c","execution":"server"}]}`, false},
	} {
		if _, r := Validate(resp, []byte(c.body), &Policy{}); (r == nil) != c.pass {
			t.Errorf("%s: %+v, want pass=%v", c.name, r, c.pass)
		}
	}
}
