package schema

import "slices"

// Policy is what a deployment opens beyond the closed default. The zero Policy is the default: no server tools, no
// URL sources, no MCP servers, and the built-in model allowlist.
type Policy struct {
	// ServerTools are the vendor-side tool families allowed (web_search, web_fetch, code_execution, ...). Each makes
	// the vendor reach the network on the agent's behalf, outside the gateway's egress rules. "mcp" here opens
	// nothing: only MCPServers opens MCP.
	ServerTools []string
	// URLImages lets an image block name a URL (Anthropic url source, OpenAI input_image and chat image_url): the
	// vendor fetches it.
	URLImages bool
	// URLDocuments lets a document block (a PDF) name a URL: Anthropic url source, OpenAI input_file file_url.
	URLDocuments bool
	// MCPServers lets an Anthropic request name remote MCP servers (mcp_servers) and use the mcp tool family: the
	// vendor connects to them. It opens nothing on OpenAI: its hosted mcp tool has no opening, so it is refused.
	MCPServers bool
	// Models replaces the built-in allowlist: vendor -> model -> max output tokens. nil keeps DefaultModels.
	Models map[string]map[string]int64
	// ExtraBetas are more anthropic-beta values to forward.
	ExtraBetas []string
}

// families are the server-tool families allowed: ServerTools, and MCP only when MCPServers is set (Validate clears
// it on OpenAI's endpoints).
func (p *Policy) families() []string {
	f := slices.DeleteFunc(slices.Clone(p.ServerTools), func(s string) bool { return s == "mcp" })
	if p.MCPServers {
		f = append(f, "mcp")
	}
	return f
}

func (p *Policy) allowed(family string) bool { return slices.Contains(p.families(), family) }

func (p *Policy) model(vendor, m string) (int64, bool) {
	ms := p.Models
	if ms == nil {
		ms = DefaultModels
	}
	n, ok := ms[vendor][m]
	return n, ok
}

// Families are the server-tool family names ServerTools may allow. MCP is not one: only MCPServers opens it.
var Families = []string{"web_search", "web_fetch", "code_execution", "tool_search", "advisor", "file_search",
	"code_interpreter", "image_generation", "computer_use"}

// DefaultModels is the built-in model allowlist with each model's max output tokens, from agentbox
// internal/keys/models.go (opened there 2026-11-26).
var DefaultModels = map[string]map[string]int64{
	"anthropic": {
		"claude-fable-5-2": 128_000, "claude-mythos-5-2": 128_000, "claude-fable-5-1": 128_000, "claude-mythos-5-1": 128_000,
		"claude-fable-5": 128_000, "claude-opus-5-5": 128_000, "claude-opus-5": 128_000, "claude-opus-4-8": 128_000,
		"claude-opus-4-7": 128_000, "claude-opus-4-6": 128_000, "claude-sonnet-5-5": 128_000, "claude-sonnet-5": 128_000,
		"claude-sonnet-4-6": 128_000, "claude-haiku-5-5": 128_000, "claude-haiku-4-5": 64_000,
	},
	"openai": {
		"gpt-6.2-astra": 128_000, "gpt-6.2-sol": 128_000, "gpt-6-astra": 128_000, "gpt-6.1-sol": 128_000,
		"gpt-6.1-terra": 128_000, "gpt-6-luna": 128_000, "gpt-6-sol": 128_000, "gpt-5.6-sol": 128_000,
		"gpt-5.6-terra": 128_000, "gpt-5.6-luna": 128_000, "gpt-5.5": 128_000, "gpt-5.4": 128_000, "gpt-5.4-mini": 128_000,
		"gpt-5.4-nano": 128_000, "gpt-5.3-codex": 128_000, "gpt-5.2": 128_000, "gpt-5.1": 128_000, "gpt-5": 128_000,
		"gpt-5-mini": 128_000, "gpt-5-nano": 128_000,
	},
}
