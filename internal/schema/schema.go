package schema

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Package schema holds the closed request schemas the gateway checks every model request against.
//
// Adapted from agentbox internal/keys/schema.go (github.com/dbabi/agentbox, Apache-2.0, same owner): the schemas are
// the same; a Policy replaces agentbox's fixed server-tool hook and opens URL sources and MCP servers on request.
//
// The closed request schemas: every object a request may hold, with the
// keys it may carry and what each value must be. A key outside them is refused; nothing in a request can make the
// vendor fetch anything. The shapes follow the vendors' own references (opened 2026-11-26):
// platform.claude.com/docs/en/api/messages and .../api/beta-headers, code.claude.com/docs/en/llm-gateway-protocol
// (what Claude Code sends a gateway: ?beta=true, HEAD /api/hello, role:"system" entries, adaptive thinking,
// output_config.effort, cache_control), and OpenAI's Responses and Chat Completions references, as Codex uses them.

// Rejection is one refusal: what was refused (field, url_field, server_tool, model, ...), the JSON pointer of the
// field, a closed-vocabulary name the reply may echo (a model, a block or tool type), the vendor's own wording for it
// (Claude Code's retry matches it), and the max_tokens cap. None of it is a value from the request except a name in
// the vendors' grammar, so a refusal and its audit record never carry a secret.
type Rejection struct {
	What, Ptr, Name, Wording string
	Limit                    int64
}

// path is a JSON pointer under construction. The checks push onto one shared slice, from root(): key and idx write the
// slot past p, so a path is valid only during the check it was made for, and a refusal turns it into a string at
// once. So a path costs memory only as deep as the value, never a copy at every level.
type path []string

func root() path                 { return make(path, 0, 2*MaxDepth) }
func (p path) key(k string) path { return append(p, k) }
func (p path) idx(i int) path    { return append(p, strconv.Itoa(i)) }
func (p path) ptr() string       { return "/" + strings.Join(p, "/") }

// reSeg is a path segment a refusal's wording may name: a field in the vendors' grammar, or an index.
var reSeg = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]{0,63}|[0-9]{1,9})$`)

// maxWordPath bounds the path a wording names.
const maxWordPath = 256

// dotted is the vendor's own way of naming a field in an error: output_config.effort, messages.3.content.0. It is ""
// when a segment is outside reSeg or the path is longer than maxWordPath: the client's own keys come back only in
// that grammar.
func (p path) dotted() string {
	d := strings.Join(p, ".")
	if len(d) > maxWordPath {
		return ""
	}
	for _, s := range p {
		if !reSeg.MatchString(s) {
			return ""
		}
	}
	return d
}

// at is the vendor's wording msg for the field at p: "<dotted>: msg", or msg alone when p can't be named.
func (p path) at(msg string) string {
	if d := p.dotted(); d != "" {
		return d + ": " + msg
	}
	return msg
}

// A spec checks one value at p.
type spec func(v any, p path) *Rejection

// obj is an object with exactly these keys allowed. An unknown key is the vendor's own 400 ("Extra inputs are not
// permitted"), which Claude Code reads as a capability its next request leaves out.
type obj map[string]spec

func (o obj) check(v any, p path) *Rejection {
	m, ok := v.(map[string]any)
	if !ok {
		return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be an object")}
	}
	for _, k := range sortedKeys(m) {
		s, ok := o[k]
		if !ok {
			return extra(p.key(k))
		}
		if s == nil {
			continue
		}
		if r := s(m[k], p.key(k)); r != nil {
			return r
		}
	}
	return nil
}

func (o obj) spec() spec { return o.check }

func extra(p path) *Rejection {
	return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Extra inputs are not permitted")}
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// any value at all; the URL scan still runs over it unless it is opaque.
func anyv(any, path) *Rejection { return nil }

func str(v any, p path) *Rejection {
	if _, ok := v.(string); !ok {
		return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be a valid string")}
	}
	return nil
}

func boolean(v any, p path) *Rejection {
	if _, ok := v.(bool); !ok {
		return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be a valid boolean")}
	}
	return nil
}

func num(v any, p path) *Rejection {
	if _, ok := v.(json.Number); !ok {
		return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be a valid number")}
	}
	return nil
}

func oneOf(vals ...string) spec {
	return func(v any, p path) *Rejection {
		if s, ok := v.(string); !ok || !slices.Contains(vals, s) {
			return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be " + strings.Join(vals, ", "))}
		}
		return nil
	}
}

func list(each spec) spec {
	return func(v any, p path) *Rejection {
		a, ok := v.([]any)
		if !ok {
			return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be a valid list")}
		}
		for i, e := range a {
			if r := each(e, p.idx(i)); r != nil {
				return r
			}
		}
		return nil
	}
}

// mapOf is an object whose every value each takes.
func mapOf(each spec) spec {
	return func(v any, p path) *Rejection {
		m, ok := v.(map[string]any)
		if !ok {
			return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be an object")}
		}
		for _, k := range sortedKeys(m) {
			if r := each(m[k], p.key(k)); r != nil {
				return r
			}
		}
		return nil
	}
}

// scalar is a string, number, boolean or null.
func scalar(v any, p path) *Rejection {
	switch v.(type) {
	case map[string]any, []any:
		return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be a valid string, number or boolean")}
	}
	return nil
}

// strOr is a string, or else s.
func strOr(s spec) spec {
	return func(v any, p path) *Rejection {
		if _, ok := v.(string); ok {
			return nil
		}
		return s(v, p)
	}
}

// listOr is a list of each, or else one value s takes.
func listOr(each, s spec) spec {
	l := list(each)
	return func(v any, p path) *Rejection {
		if _, ok := v.([]any); ok {
			return l(v, p)
		}
		return s(v, p)
	}
}

// opt is s, or null: a vendor's reply may hold null for a field it left empty, and a later turn sends it back as it came.
func opt(s spec) spec {
	return func(v any, p path) *Rejection {
		if v == nil {
			return nil
		}
		return s(v, p)
	}
}

// tagged is an object whose "type" picks its schema; a type not in the map is refused as what with the type echoed.
func tagged(what string, byType map[string]obj) spec {
	return func(v any, p path) *Rejection {
		m, ok := v.(map[string]any)
		if !ok {
			return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be an object")}
		}
		t, _ := m["type"].(string)
		o, ok := byType[t]
		if !ok {
			return typeRej(what, p, t)
		}
		return o.check(m, p)
	}
}

var reName = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

// typeRej refuses a block or tool type; only a name in the vendors' grammar is echoed.
func typeRej(what string, p path, t string) *Rejection {
	r := &Rejection{What: what, Ptr: p.key("type").ptr()}
	if reName.MatchString(t) {
		r.Name = t
		r.Wording = p.key("type").at("Input tag '" + t + "' found using 'type' does not match any of the expected tags")
	}
	return r
}

// The Anthropic Messages schema. cache_control and citations hold no URL a client can set to make the vendor fetch.
var (
	cacheControl = obj{"type": oneOf("ephemeral"), "ttl": oneOf("5m", "1h")}.spec()
	textBlock    = obj{"type": nil, "text": str, "cache_control": cacheControl, "citations": list(anyv)}
	// a source is inline bytes: base64 or text; url only when the policy allows it, never file or a container upload
	source = tagged("source_type", map[string]obj{
		"base64": {"type": nil, "media_type": str, "data": str},
		"text":   {"type": nil, "media_type": str, "data": str},
		"url":    {"type": nil, "url": str}, // only when the policy allows it: urlScan refuses it otherwise
	})
	imageBlock = obj{"type": nil, "source": source, "cache_control": cacheControl}
	docBlock   = obj{"type": nil, "source": source, "cache_control": cacheControl, "title": str, "context": str,
		"citations": obj{"enabled": boolean}.spec()}
	resultContent = strOr(list(tagged("block_type", map[string]obj{"text": textBlock, "image": imageBlock, "document": docBlock})))
	blocks        = map[string]obj{
		"text": textBlock, "image": imageBlock, "document": docBlock,
		"tool_use":          {"type": nil, "id": str, "name": str, "input": nil, "cache_control": cacheControl},
		"tool_result":       {"type": nil, "tool_use_id": str, "content": resultContent, "is_error": boolean, "cache_control": cacheControl},
		"thinking":          {"type": nil, "thinking": str, "signature": str},
		"redacted_thinking": {"type": nil, "data": str},
	}
	effort     = oneOf("low", "medium", "high", "xhigh", "max")
	toolChoice = obj{"type": oneOf("auto", "any", "tool", "none"), "name": str, "disable_parallel_tool_use": boolean}.spec()
	thinking   = obj{"type": oneOf("adaptive", "enabled", "disabled", "between_tools"), "budget_tokens": num,
		"display": oneOf("summarized", "omitted", "updates")}.spec()
	outputConfig = obj{"effort": effort, "format": obj{"type": oneOf("json_schema"), "schema": nil}.spec(),
		"task_budget": obj{"type": oneOf("tokens"), "total": num, "remaining": num}.spec()}.spec()
	// context editing clears old blocks on the vendor's side; it fetches nothing (beta context-management-2025-06-27)
	contextManagement = obj{"edits": list(tagged("field", map[string]obj{
		"clear_tool_uses_20250919": {"type": nil, "trigger": nil, "keep": nil, "clear_at_least": nil, "exclude_tools": list(str), "clear_tool_inputs": boolean},
		"clear_thinking_20251015":  {"type": nil, "keep": nil},
	}))}.spec()
	metadata = obj{"user_id": str}.spec()
	system   = strOr(list(tagged("block_type", map[string]obj{"text": textBlock})))
)

// message is one messages entry; its content may replay the blocks of the server tools allowed says the policy names.
func message(allowed func(string) bool) spec {
	text := maps.Clone(textBlock)
	text["citations"] = cites(anthropicCites, allowed)
	client := maps.Clone(blocks)
	client["text"] = text
	block := tagged("block_type", client)
	content := strOr(list(func(v any, p path) *Rejection {
		m, _ := v.(map[string]any)
		if t, _ := m["type"].(string); client[t] == nil { // a client block first (#44), then a server tool's own
			if o := replayOf(m, anthropicReplays, allowed); o != nil {
				return o.check(m, p)
			}
		}
		return block(v, p)
	}))
	// a role:"system" entry mid-conversation (Claude Code sends them, code.claude.com/docs/en/llm-gateway-protocol):
	// text only, and an output_config with effort alone for the per-turn effort entry
	sys := strOr(list(tagged("block_type", map[string]obj{"text": text})))
	return func(v any, p path) *Rejection {
		m, _ := v.(map[string]any)
		switch m["role"] {
		case "user", "assistant":
			return obj{"role": nil, "content": content}.check(v, p)
		case "system":
			return obj{"role": nil, "content": sys, "output_config": obj{"effort": effort}.spec(), "cache_control": cacheControl}.check(v, p)
		}
		return &Rejection{What: "field", Ptr: p.key("role").ptr(), Wording: p.key("role").at("Input should be 'user', 'assistant' or 'system'")}
	}
}

// replay is a server tool's own block, citation or item, which a later turn sends back as the vendor sent it (#44): the
// family that made it, "" for a server_tool_use (its name's family, useFamily), and its schema.
type replay struct {
	family string
	o      obj
}

// useFamily is the family of each server_tool_use name: a family's own tool, and its sub-tools by name.
var useFamily = map[string]string{"web_search": "web_search", "web_fetch": "web_fetch", "code_execution": "code_execution",
	"bash_code_execution": "code_execution", "text_editor_code_execution": "code_execution", "tool_search_tool_regex": "tool_search",
	"tool_search_tool_bm25": "tool_search", "advisor": "advisor"}

// replayOf is the schema of v when the table of its position, in, has v's type and the policy names its family; nil
// otherwise. No table has a client's own type.
func replayOf(v any, in map[string]replay, allowed func(string) bool) obj {
	m, _ := v.(map[string]any)
	t, _ := m["type"].(string)
	r, ok := in[t]
	if !ok {
		return nil
	}
	f := r.family
	if f == "" {
		n, _ := m["name"].(string)
		f = useFamily[n]
	}
	if f == "" || !allowed(f) {
		return nil
	}
	return r.o
}

// cites is a list of citations or annotations: a server tool's own, by in, or else any (the URL scan ran over it).
func cites(in map[string]replay, allowed func(string) bool) spec {
	return list(func(v any, p path) *Rejection {
		if o := replayOf(v, in, allowed); o != nil {
			return o.check(v, p)
		}
		return nil
	})
}

// The server tools' own output, as a later turn sends it back (#44): the shapes of the SDKs generated from the
// vendors' OpenAPI specs (anthropic-sdk-typescript BetaContentBlockParam, openai-python ResponseInputItemParam, both
// read on github.com on 2026-11-30), and the block and item types Claude Code 2.1.332 and Codex 0.172.0 read. Each is
// closed, and nothing in it is open but a tool call's input: the URL scan skips them where the schemas route them
// (replayAt), since their URLs and file ids are the vendor's own. opt marks a field the vendor may send as null.
var (
	inlineSource = tagged("source_type", map[string]obj{"base64": {"type": nil, "media_type": str, "data": str},
		"text": {"type": nil, "media_type": str, "data": str}})
	errorCode = obj{"type": nil, "error_code": str}
	errorText = obj{"type": nil, "error_code": str, "error_message": opt(str)}
	result    = func(content map[string]obj) obj { // a server tool's result block, with its tool's own content
		return obj{"type": nil, "tool_use_id": str, "content": tagged("block_type", content), "cache_control": cacheControl}
	}
	outFiles = func(t string) spec { return list(obj{"type": oneOf(t), "file_id": str}.spec()) }
	// who called a server tool: the model, or the code that code execution ran (programmatic tool calling)
	caller = tagged("block_type", map[string]obj{"direct": {"type": nil}, "code_execution_20250825": {"type": nil, "tool_id": str},
		"code_execution_20260120": {"type": nil, "tool_id": str}})
	// Anthropic's message content
	anthropicReplays = map[string]replay{
		"server_tool_use": {"", obj{"type": nil, "id": str, "name": str, "input": nil, "cache_control": cacheControl, "caller": caller}},
		"web_search_tool_result": {"web_search", obj{"type": nil, "tool_use_id": str, "cache_control": cacheControl, "caller": caller, "content": listOr(
			obj{"type": oneOf("web_search_result"), "url": str, "title": str, "encrypted_content": str, "page_age": opt(str)}.spec(),
			tagged("block_type", map[string]obj{"web_search_tool_result_error": errorCode}))}},
		"web_fetch_tool_result": {"web_fetch", obj{"type": nil, "tool_use_id": str, "cache_control": cacheControl, "caller": caller,
			"content": tagged("block_type", map[string]obj{
				"web_fetch_result": {"type": nil, "url": str, "retrieved_at": opt(str), "content": obj{"type": oneOf("document"),
					"source": inlineSource, "title": opt(str), "context": opt(str), "citations": opt(obj{"enabled": boolean}.spec())}.spec()},
				"web_fetch_tool_result_error": errorCode})}},
		"code_execution_tool_result": {"code_execution", result(map[string]obj{
			"code_execution_result": {"type": nil, "stdout": str, "stderr": str, "return_code": num, "content": outFiles("code_execution_output")},
			"encrypted_code_execution_result": {"type": nil, "encrypted_stdout": str, "stderr": str, "return_code": num,
				"content": outFiles("code_execution_output")},
			"code_execution_tool_result_error": errorCode})},
		"bash_code_execution_tool_result": {"code_execution", result(map[string]obj{
			"bash_code_execution_result": {"type": nil, "stdout": str, "stderr": str, "return_code": num,
				"content": outFiles("bash_code_execution_output")},
			"bash_code_execution_tool_result_error": errorCode})},
		"text_editor_code_execution_tool_result": {"code_execution", result(map[string]obj{
			"text_editor_code_execution_view_result": {"type": nil, "content": str, "file_type": oneOf("text", "image", "pdf"),
				"num_lines": opt(num), "start_line": opt(num), "total_lines": opt(num)},
			"text_editor_code_execution_create_result": {"type": nil, "is_file_update": boolean},
			"text_editor_code_execution_str_replace_result": {"type": nil, "lines": opt(list(str)), "new_lines": opt(num), "new_start": opt(num),
				"old_lines": opt(num), "old_start": opt(num)},
			"text_editor_code_execution_tool_result_error": errorText})},
		"tool_search_tool_result": {"tool_search", result(map[string]obj{
			"tool_search_tool_search_result": {"type": nil, "tool_references": list(obj{"type": oneOf("tool_reference"), "tool_name": str}.spec())},
			"tool_search_tool_result_error":  errorText})},
		"advisor_tool_result": {"advisor", result(map[string]obj{
			"advisor_result":            {"type": nil, "text": str, "stop_reason": opt(str)},
			"advisor_redacted_result":   {"type": nil, "encrypted_content": str, "stop_reason": opt(str)},
			"advisor_tool_result_error": errorCode})},
		"mcp_tool_use": {"mcp", obj{"type": nil, "id": str, "name": str, "server_name": str, "input": nil, "cache_control": cacheControl}},
		// an MCP result's text may come back with citations null, as the vendor sent it; the URL scan skips a replay, so a
		// citation in it is refused
		"mcp_tool_result": {"mcp", obj{"type": nil, "tool_use_id": str, "is_error": boolean, "cache_control": cacheControl,
			"content": strOr(list(tagged("block_type", map[string]obj{"text": {"type": nil, "text": str, "citations": opt(list(refused))}})))}},
	}
	// the citations of an Anthropic message's text block
	anthropicCites = map[string]replay{"web_search_result_location": {"web_search", obj{"type": nil, "url": str, "title": opt(str),
		"encrypted_index": str, "cited_text": str}}}
	// OpenAI's input items, as the vendor sent them in turn 1's output
	safetyChecks = list(obj{"id": str, "code": opt(str), "message": opt(str)}.spec())
	// one computer action, with every action type's fields: click, double_click, drag, keypress, move, screenshot, scroll, type, wait
	computerAction = obj{"type": oneOf("click", "double_click", "drag", "keypress", "move", "screenshot", "scroll", "type", "wait"),
		"button": str, "x": num, "y": num, "path": list(obj{"x": num, "y": num}.spec()), "keys": opt(list(str)), "scroll_x": num,
		"scroll_y": num, "text": str}.spec()
	responsesReplays = map[string]replay{
		"web_search_call": {"web_search", obj{"type": nil, "id": str, "status": str, "action": tagged("block_type", map[string]obj{
			"search":    {"type": nil, "query": str, "queries": list(str), "sources": list(obj{"type": oneOf("url"), "url": str}.spec())},
			"open_page": {"type": nil, "url": opt(str)}, "find": {"type": nil, "url": str, "pattern": str},
			"find_in_page": {"type": nil, "url": str, "pattern": str}})}},
		"file_search_call": {"file_search", obj{"type": nil, "id": str, "status": str, "queries": list(str), "results": opt(list(obj{
			"file_id": opt(str), "filename": opt(str), "score": opt(num), "text": opt(str), "attributes": opt(mapOf(scalar))}.spec()))}},
		"code_interpreter_call": {"code_interpreter", obj{"type": nil, "id": str, "status": str, "code": opt(str), "container_id": str,
			"outputs": opt(list(tagged("block_type", map[string]obj{"logs": {"type": nil, "logs": str}, "image": {"type": nil, "url": str}})))}},
		"image_generation_call": {"image_generation", obj{"type": nil, "id": str, "status": str, "result": opt(str), "revised_prompt": opt(str),
			"action": opt(str), "background": opt(str), "output_format": opt(str), "quality": opt(str), "size": opt(str),
			"error": opt(obj{"code": opt(str), "message": str, "param": opt(str), "type": str,
				"moderation_details": opt(obj{"categories": list(str), "moderation_stage": str}.spec())}.spec()),
			"svg_usage": opt(obj{"input_tokens": num, "model": str, "output_tokens": num, "reasoning_tokens": num, "total_tokens": num}.spec())}},
		// one action, or a batch of them
		"computer_call": {"computer_use", obj{"type": nil, "id": str, "call_id": str, "status": str, "pending_safety_checks": safetyChecks,
			"action": opt(computerAction), "actions": opt(list(computerAction))}},
	}
	// the annotations of an output_text part in a Responses message item
	responsesAnnotations = map[string]replay{
		"url_citation":  {"web_search", obj{"type": nil, "url": str, "title": str, "start_index": num, "end_index": num}},
		"file_citation": {"file_search", obj{"type": nil, "file_id": str, "filename": str, "index": num}},
		"container_file_citation": {"code_interpreter", obj{"type": nil, "container_id": str, "file_id": str, "filename": str,
			"start_index": num, "end_index": num}},
	}
	// the client's own screenshot after a computer_call: an input item only when computer_use is allowed
	computerCallOutput = obj{"type": nil, "id": str, "call_id": str, "status": str, "acknowledged_safety_checks": safetyChecks,
		"output": obj{"type": oneOf("computer_screenshot"), "image_url": str, "file_id": str}.spec()}
)

// never are request fields refused whatever their value: each makes the vendor reach out, or keep state a later
// request could name. mcp_servers passes only when the policy allows it.
var never = []string{"mcp_servers", "container", "previous_response_id", "conversation", "background", "prompt"}

// urlKeys are the URL-bearing keys refused at any depth. Only an image_url, or the url inside one, that holds a data:
// URL passes, unless the policy allows URL sources (urlAllowed); OpenAI's input_file passes only with file_data.
var urlKeys = []string{"url", "image_url", "file_url", "file_id"}

// opaque are the subtrees the URL scan skips: what the client's own tools take and return as arguments, and the JSON
// schemas it sends. A tool whose schema has a url property, or a tool_use whose input holds one, asks no vendor to
// fetch it: the client runs those tools itself, and their egress goes through the proxy.
func opaque(p path, pol *Policy) bool {
	n := len(p)
	switch {
	case toolSchema(p),
		n == 5 && p[0] == "messages" && p[2] == "content" && p[4] == "input", // a tool_use's arguments
		n == 3 && (p[0] == "output_config" || p[0] == "text") && p[1] == "format" && p[2] == "schema",
		n == 2 && p[0] == "response_format" && p[1] == "json_schema",
		n == 1 && p[0] == "mcp_servers" && pol.MCPServers: // the policy lets the vendor reach these servers
		return true
	}
	return false
}

// toolSchema reports whether p is where a client tool's own JSON schema sits (#45): the input_schema, parameters or
// function.parameters of an entry in the body's tools list, in an input item's (additional_tools, tool_search_output),
// or in a namespace's in either. A tools key elsewhere opens nothing: tool_choice.tools only names tools.
func toolSchema(p path) bool {
	if len(p) > 2 && (p[0] == "input" || p[0] == "instructions") {
		p = p[2:]
	}
	n := 0
	for ; len(p) > 2 && p[0] == "tools"; n++ {
		p = p[2:]
	}
	return n > 0 && (len(p) == 1 && (p[0] == "input_schema" || p[0] == "parameters") || len(p) == 2 && p[0] == "function" && p[1] == "parameters")
}

// replayAt is the table of the replays at p (#45): where the schemas route a server tool's own output, in message
// content and its text blocks' citations, and in input items and their messages' annotations. nil elsewhere.
func replayAt(p path) map[string]replay {
	in := len(p) > 1 && (p[0] == "input" || p[0] == "instructions")
	msg := len(p) > 3 && p[0] == "messages" && p[2] == "content"
	switch {
	case msg && len(p) == 4:
		return anthropicReplays
	case msg && len(p) == 6 && p[4] == "citations":
		return anthropicCites
	case in && len(p) == 2:
		return responsesReplays
	case in && len(p) == 6 && p[2] == "content" && p[4] == "annotations":
		return responsesAnnotations
	}
	return nil
}

// urlAllowed reports whether the policy lets key k of x, a URL string, through: an image or document block's url
// source, OpenAI's input_image image_url and input_file file_url, and the url inside a chat image_url part.
func urlAllowed(x map[string]any, k string, parent map[string]any, pol *Policy) bool {
	if _, ok := x[k].(string); !ok {
		return false
	}
	t, _ := x["type"].(string)
	pt, _ := parent["type"].(string)
	switch {
	case k == "url" && t == "url" && pt == "image", k == "image_url" && t == "input_image", k == "url" && t == "" && pt == "image_url":
		return pol.URLImages
	case k == "url" && t == "url" && pt == "document", k == "file_url" && t == "input_file":
		return pol.URLDocuments
	}
	return false
}

// urlScan refuses a URL-bearing key anywhere outside the opaque subtrees and the policy's allowed URL sources. It also
// skips the replayed output of a server tool the policy names, where the schemas route it (replayAt). parent is the
// object that holds v, if any.
func urlScan(v any, p path, parent map[string]any, pol *Policy) *Rejection {
	if opaque(p, pol) {
		return nil
	}
	switch x := v.(type) {
	case map[string]any:
		if replayOf(x, replayAt(p), pol.allowed) != nil {
			return nil
		}
		for _, k := range sortedKeys(x) {
			if slices.Contains(urlKeys, k) {
				if s, ok := x[k].(string); ok && (k == "url" || k == "image_url") && strings.HasPrefix(s, "data:") {
					continue
				}
				if urlAllowed(x, k, parent, pol) {
					continue
				}
				if _, ok := x[k].(map[string]any); ok && k == "image_url" {
					if r := urlScan(x[k], p.key(k), x, pol); r != nil {
						return r
					}
					continue
				}
				return &Rejection{What: "url_field", Ptr: p.key(k).ptr()}
			}
			if r := urlScan(x[k], p.key(k), x, pol); r != nil {
				return r
			}
		}
	case []any:
		for i, e := range x {
			if r := urlScan(e, p.idx(i), parent, pol); r != nil {
				return r
			}
		}
	}
	return nil
}

// serverFamilies are every server-tool family the schemas know: Families, and MCP.
var serverFamilies = append(slices.Clone(Families), "mcp")

// serverFamily names the vendor-side tool a typed tool entry asks for, or "" when the type is not a server tool. A
// server tool passes only if the policy names its family, and the gateway audits it.
func serverFamily(t string) string {
	for _, f := range serverFamilies {
		if t == f || strings.HasPrefix(t, f+"_") {
			return f
		}
	}
	return ""
}

// refused is a field refused whatever its value, as never refuses one at the top.
func refused(_ any, p path) *Rejection { return &Rejection{What: "field", Ptr: p.ptr()} }

// serverConfig closes the fields of an allowed server tool's config that name vendor-side state (#46): an existing
// container, files and vector stores, which hold what another request or anyone in the org put there, and no policy
// field lists any. A container must be a new one. A server tool has no JSON schema or tools list of its own either:
// the URL scan skips a client tool's schema by its position alone (toolSchema), and these four keys are where it
// looks. Every other field is the vendor's to check, and the URL scan ran over it.
var serverConfig = map[string]spec{
	"container": func(v any, p path) *Rejection {
		if _, ok := v.(map[string]any); !ok {
			return refused(v, p) // a container's id: one that already exists, with its files
		}
		return obj{"type": oneOf("auto"), "memory_limit": str, "file_ids": refused}.check(v, p)
	},
	"container_id": refused, "file_ids": refused, "files": refused, "vector_store_ids": refused,
	"input_schema": refused, "parameters": refused, "function": refused, "tools": refused,
}

// tools is a tools list: client tools by client's schema, and server tools the policy allows, collected in used.
func tools(client map[string]obj, allowed func(string) bool, used *[]string) spec {
	return list(func(v any, p path) *Rejection {
		m, ok := v.(map[string]any)
		if !ok {
			return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("Input should be an object")}
		}
		t, _ := m["type"].(string)
		if o, ok := client[t]; ok && (t != "tool_search" || m["execution"] == "client") {
			return o.check(m, p)
		}
		if f := serverFamily(t); f != "" {
			if allowed == nil || !allowed(f) {
				r := typeRej("server_tool", p, t)
				r.Wording = ""
				return r
			}
			for _, k := range sortedKeys(m) {
				if s := serverConfig[k]; s != nil {
					if r := s(m[k], p.key(k)); r != nil {
						return r
					}
				}
			}
			if !slices.Contains(*used, f) {
				*used = append(*used, f)
			}
			return nil
		}
		return typeRej("tool_type", p, t)
	})
}

var anthropicClientTool = obj{"type": nil, "name": str, "description": str, "input_schema": nil, "cache_control": cacheControl,
	"strict": boolean, "eager_input_streaming": boolean}

func anthropicBody(countTokens bool, pol *Policy, used *[]string) obj {
	allowed := pol.allowed
	o := obj{"model": str, "messages": list(message(allowed)), "system": system, "tools": tools(map[string]obj{"": anthropicClientTool,
		"custom": anthropicClientTool}, allowed, used), "tool_choice": toolChoice, "thinking": thinking, "output_config": outputConfig,
		"cache_control": cacheControl, "context_management": contextManagement}
	if pol.MCPServers {
		o["mcp_servers"] = list(obj{"type": oneOf("url"), "url": str, "name": str, "authorization_token": str, "tool_configuration": anyv}.spec())
	}
	if !countTokens {
		for k, s := range map[string]spec{"max_tokens": num, "metadata": metadata, "stop_sequences": list(str), "stream": boolean,
			"temperature": num, "top_k": num, "top_p": num} {
			o[k] = s
		}
	}
	return o
}

// The OpenAI Responses schema, as Codex sends it with its agentbox model provider, and Chat Completions.
var (
	inputPart = map[string]obj{
		"input_text":  {"type": nil, "text": str},
		"output_text": {"type": nil, "text": str, "annotations": list(anyv), "logprobs": nil},
		"refusal":     {"type": nil, "refusal": str},
		"input_image": {"type": nil, "image_url": str, "detail": oneOf("low", "high", "auto")},
		"input_file":  {"type": nil, "file_data": str, "file_url": str, "filename": str}, // file_url: urlScan gates it
	}
	parts      = strOr(list(tagged("block_type", inputPart)))
	inputItems = map[string]obj{
		"message":                 {"type": nil, "id": str, "role": oneOf("user", "assistant", "system", "developer"), "content": parts, "status": str},
		"function_call":           {"type": nil, "id": str, "call_id": str, "name": str, "arguments": str, "status": str, "namespace": str},
		"function_call_output":    {"type": nil, "id": str, "call_id": str, "output": parts, "status": str},
		"custom_tool_call":        {"type": nil, "id": str, "call_id": str, "name": str, "input": str, "status": str, "namespace": str},
		"custom_tool_call_output": {"type": nil, "id": str, "call_id": str, "output": parts},
		// a client tool_search turn, replayed: Codex ran the search and sends back the tools it found. Each item must say
		// execution "client" (responsesBody refuses one that says none)
		"tool_search_call":   {"type": nil, "id": str, "call_id": str, "execution": oneOf("client"), "arguments": anyv, "status": str},
		"tool_search_output": {"type": nil, "id": str, "call_id": str, "execution": oneOf("client"), "status": str, "tools": nil}, // responsesBody checks its tools
		"reasoning": {"type": nil, "id": str, "summary": list(obj{"type": oneOf("summary_text"), "text": str}.spec()),
			"content": list(obj{"type": oneOf("reasoning_text"), "text": str}.spec()), "encrypted_content": str, "status": str},
	}
	// defer_loading: Codex 0.172 sends it on each tool a client search found (#63); the vendor loads such a tool only
	// when a search finds it
	openaiTool = obj{"type": nil, "name": str, "description": str, "parameters": nil, "strict": boolean, "defer_loading": boolean}
	customTool = obj{"type": nil, "name": str, "description": str, "format": nil, "defer_loading": boolean}
	textConfig = obj{"format": obj{"type": oneOf("text", "json_schema", "json_object"), "name": str, "schema": nil, "strict": boolean,
		"description": str}.spec(), "verbosity": oneOf("low", "medium", "high")}.spec()
	// OpenAI's tool_choice: allowed_tools names its tools as a tools list does (#45), so a server tool there is the
	// policy's to allow, and is recorded
	toolChoiceAny = func(tools spec) spec {
		return func(v any, p path) *Rejection {
			if s, ok := v.(string); ok {
				return oneOf("auto", "none", "required")(s, p)
			}
			return obj{"type": oneOf("function", "custom", "allowed_tools"), "name": str, "mode": oneOf("auto", "required"), "tools": tools}.check(v, p)
		}
	}
	reasoning = obj{"effort": oneOf("none", "minimal", "low", "medium", "high", "xhigh"), "summary": oneOf("auto", "concise", "detailed", "none"),
		"generate_summary": oneOf("auto", "concise", "detailed"), "context": str}.spec()
	strMap   = mapOf(str)
	chatPart = map[string]obj{
		"text":      {"type": nil, "text": str},
		"image_url": {"type": nil, "image_url": obj{"url": str, "detail": oneOf("low", "high", "auto")}.spec()},
		"file":      {"type": nil, "file": obj{"file_data": str, "filename": str}.spec()},
		"refusal":   {"type": nil, "refusal": str},
	}
	chatMessage = obj{"role": oneOf("system", "developer", "user", "assistant", "tool"), "content": func(v any, p path) *Rejection {
		if v == nil {
			return nil // an assistant turn with tool_calls only
		}
		return strOr(list(tagged("block_type", chatPart)))(v, p)
	}, "name": str, "tool_call_id": str, "refusal": anyv, "tool_calls": list(obj{"id": str, "type": oneOf("function"),
		"function": obj{"name": str, "arguments": str}.spec()}.spec())}.spec()
	chatTool = obj{"type": nil, "function": obj{"name": str, "description": str, "parameters": nil, "strict": boolean}.spec()}
	one      = func(v any, p path) *Rejection {
		if n, ok := v.(json.Number); !ok || n.String() != "1" {
			return &Rejection{What: "field", Ptr: p.ptr(), Wording: p.at("only 1 is allowed")}
		}
		return nil
	}
)

// clientSearchObj is a tool_search entry that says execution "client" (tools checks it): Codex runs that search
// itself over its own deferred tools. Any other tool_search is the vendor's, a server tool.
var clientSearchObj = obj{"type": nil, "execution": oneOf("client"), "description": str, "parameters": nil}

// responsesTools are a Responses tools list: client tools, server tools the policy allows, and namespaces of either,
// as Codex groups its tools.
func responsesTools(allowed func(string) bool, used *[]string) spec {
	ns := obj{"type": nil, "name": str, "description": str}
	t := tools(map[string]obj{"function": openaiTool, "custom": customTool, "namespace": ns, "tool_search": clientSearchObj}, allowed, used)
	ns["tools"] = t
	return t
}

func responsesBody(allowed func(string) bool, used *[]string) obj {
	items := maps.Clone(inputItems)
	// Codex's own item for its tools (codex 0.171, which sends x-openai-internal-codex-responses-lite)
	items["tool_search_output"] = maps.Clone(items["tool_search_output"])
	items["tool_search_output"]["tools"] = responsesTools(allowed, used) // a server tool can't come back in a search result
	items["additional_tools"] = obj{"type": nil, "id": str, "role": oneOf("developer", "system", "user"), "tools": responsesTools(allowed, used)}
	out := maps.Clone(inputPart["output_text"]) // a message may cite a server tool's own output
	out["annotations"] = cites(responsesAnnotations, allowed)
	ps := maps.Clone(inputPart)
	ps["output_text"] = out
	items["message"] = maps.Clone(items["message"])
	items["message"]["content"] = strOr(list(tagged("block_type", ps)))
	if allowed("computer_use") {
		items["computer_call_output"] = computerCallOutput
	}
	if allowed("tool_search") { // OpenAI's own search, replayed: execution "server", and a call_id that may be null
		for _, t := range []string{"tool_search_call", "tool_search_output"} {
			items[t] = maps.Clone(items[t])
			items[t]["execution"], items[t]["call_id"] = oneOf("client", "server"), opt(str)
		}
	}
	inputItem := func(v any, p path) *Rejection {
		m, ok := v.(map[string]any)
		if ok && m["type"] == nil && m["role"] != nil {
			return items["message"].check(m, p) // an easy message: role and content, no type
		}
		t, _ := m["type"].(string)
		if items[t] == nil { // a client item first (#44), then a server tool's own
			if o := replayOf(m, responsesReplays, allowed); o != nil {
				return o.check(m, p) // replayed since store is false
			}
		}
		if _, ok := m["execution"]; !ok && (t == "tool_search_call" || t == "tool_search_output") {
			// a search says who ran it (#63): the vendor may take one that does not for its own
			return &Rejection{What: "field", Ptr: p.key("execution").ptr(), Wording: p.key("execution").at("Field required")}
		}
		return tagged("block_type", items)(v, p)
	}
	ts := responsesTools(allowed, used)
	return obj{"model": str, "instructions": strOr(list(inputItem)), "input": strOr(list(inputItem)),
		"tools": ts, "client_metadata": strMap,
		"tool_choice": toolChoiceAny(ts), "parallel_tool_calls": boolean, "reasoning": reasoning, "store": boolean, "stream": boolean,
		"stream_options": obj{"include_obfuscation": boolean}.spec(), "include": list(oneOf("reasoning.encrypted_content", "message.output_text.logprobs")),
		"prompt_cache_key": str, "prompt_cache_retention": oneOf("in-memory", "24h"), "text": textConfig, "max_output_tokens": num,
		"max_tool_calls": num, "temperature": num, "top_p": num, "top_logprobs": num, "metadata": strMap, "truncation": oneOf("auto", "disabled"),
		"user": str, "safety_identifier": str, "service_tier": oneOf("auto", "default")}
}

func chatBody(allowed func(string) bool, used *[]string) obj {
	ts := tools(map[string]obj{"function": chatTool}, allowed, used)
	return obj{"model": str, "messages": list(chatMessage), "max_tokens": num, "max_completion_tokens": num, "temperature": num,
		"top_p": num, "stop": strOr(list(str)), "stream": boolean, "stream_options": obj{"include_usage": boolean, "include_obfuscation": boolean}.spec(),
		"tools": ts, "tool_choice": toolChoiceAny(ts), "parallel_tool_calls": boolean,
		"response_format":  obj{"type": oneOf("text", "json_object", "json_schema"), "json_schema": nil}.spec(),
		"reasoning_effort": oneOf("none", "minimal", "low", "medium", "high", "xhigh"), "store": boolean, "user": str, "seed": num,
		"frequency_penalty": num, "presence_penalty": num, "logprobs": boolean, "top_logprobs": num, "n": one, "metadata": strMap,
		"service_tier": oneOf("auto", "default"), "prompt_cache_key": str, "safety_identifier": str, "verbosity": oneOf("low", "medium", "high")}
}

// Endpoint is one route the gateway serves: the vendors' own paths, under /anthropic or /openai.
type Endpoint struct {
	Vendor, Method, Path string
	BetaQuery            bool // ?beta=true allowed: Claude Code posts to /v1/messages?beta=true
	CountTokens          bool
}

// Endpoints are the routes by the path an agent sends.
var Endpoints = map[string]Endpoint{
	"/anthropic/v1/messages":              {Vendor: "anthropic", Method: "POST", Path: "/v1/messages", BetaQuery: true},
	"/anthropic/v1/messages/count_tokens": {Vendor: "anthropic", Method: "POST", Path: "/v1/messages/count_tokens", BetaQuery: true, CountTokens: true},
	"/openai/v1/responses":                {Vendor: "openai", Method: "POST", Path: "/v1/responses"},
	"/openai/v1/chat/completions":         {Vendor: "openai", Method: "POST", Path: "/v1/chat/completions"},
	"/openai/v1/models":                   {Vendor: "openai", Method: "GET", Path: "/v1/models"},
}

// Hello is Claude Code's connection-warming probe (code.claude.com/docs/en/llm-gateway-protocol: "a HEAD /api/hello
// connection-warming probe ... it can reject without breaking anything"): the gateway answers it itself.
const Hello = "/anthropic/api/hello"

// Betas are the anthropic-beta values the gateway forwards: capabilities that make the vendor fetch nothing and keep
// no state a later request names. On any other value the gateway answers the vendor's 400 with
// `capability_rejected: beta_header:<value>`, and Claude Code retries without it. Not here on purpose: OAuth, MCP,
// files, skills, code execution, the advisor, compaction and server-side fallbacks, whose body fields are refused
// anyway. The policy adds the betas of the server tools and MCP it allows (familyBetas).
var Betas = []string{
	"claude-code-20250219", "interleaved-thinking-2025-05-14", "context-1m-2025-08-07", "effort-2025-11-24",
	"fine-grained-tool-streaming-2025-05-14", "token-efficient-tools-2025-02-19", "extended-cache-ttl-2025-04-11",
	"prompt-caching-2024-07-31", "token-counting-2024-11-01", "context-management-2025-06-27", "structured-outputs-2025-11-13",
	"task-budgets-2026-03-13", "mid-conversation-output-config-2026-07-01", "mid-conversation-system-clear-at-2026-08-21",
	"thinking-display-updates-2026-08-18", "cache-diagnosis-2026-04-07",
}

// familyBetas are the betas each allowed server-tool family, or MCP, needs (platform.claude.com/docs/en/api/beta-headers).
var familyBetas = map[string][]string{
	"web_fetch":      {"web-fetch-2025-09-10"},
	"code_execution": {"code-execution-2025-05-22", "code-execution-2025-08-25"},
	"mcp":            {"mcp-client-2025-04-04", "mcp-client-2025-11-20"},
}

// OpenAIBetas are the OpenAI-Beta values the gateway forwards.
var OpenAIBetas = []string{"responses=experimental"}

var reBeta = regexp.MustCompile(`^[a-z0-9][a-z0-9=_.-]{0,63}$`)

// CheckBetas refuses the first beta value of vendor's header outside what pol allows, echoing it only in the
// vendor's grammar.
func CheckBetas(vendor string, vals []string, pol *Policy) *Rejection {
	allow := OpenAIBetas
	if vendor == "anthropic" {
		allow = slices.Clone(Betas)
		for _, f := range pol.families() {
			allow = append(allow, familyBetas[f]...)
		}
		allow = append(allow, pol.ExtraBetas...)
	}
	for _, h := range vals {
		for _, b := range strings.Split(h, ",") {
			b = strings.TrimSpace(b)
			if b == "" || slices.Contains(allow, b) {
				continue
			}
			r := &Rejection{What: "beta_header"}
			if reBeta.MatchString(b) {
				r.Name, r.Wording = b, "capability_rejected: beta_header:"+b
			}
			return r
		}
	}
	return nil
}

// Checked is a request that passed: what the gateway forwards and audits.
type Checked struct {
	Model  string
	MaxOut int64    // the max output tokens the request may use: its own, or the cap
	Stream bool     // the reply streams (SSE)
	Server []string // the server-tool families it uses, which the policy allows
	Body   []byte   // what goes upstream: the request's own bytes, except OpenAI's with store forced to false
}

// Validate checks one request body for ep under pol.
func Validate(ep Endpoint, body []byte, pol *Policy) (Checked, *Rejection) {
	c := Checked{Body: body}
	if ep.Method == "GET" {
		if len(body) != 0 {
			return c, &Rejection{What: "field", Ptr: "/", Wording: "a GET request has no body"}
		}
		return c, nil
	}
	if pol.MCPServers && ep.Vendor != "anthropic" {
		q := *pol
		q.MCPServers = false // MCPServers opens Anthropic's remote MCP only: OpenAI's hosted mcp tool has no opening
		pol = &q
	}
	if !utf8.Valid(body) {
		return c, &Rejection{What: "field", Ptr: "/", Wording: "the request body is not valid UTF-8"}
	}
	v, err := decodeLimited(body, MaxDepth, MaxValues)
	if r := decodeRej(err); r != nil {
		return c, r
	}
	top, ok := v.(map[string]any)
	if !ok {
		return c, &Rejection{What: "field", Ptr: "/", Wording: "the request body must be a JSON object"}
	}
	for _, k := range never {
		if _, ok := top[k]; ok && !(k == "mcp_servers" && pol.MCPServers && ep.Vendor == "anthropic") {
			return c, &Rejection{What: "field", Ptr: path{k}.ptr()}
		}
	}
	if r := urlScan(top, root(), nil, pol); r != nil {
		return c, r
	}
	var schema obj
	switch {
	case ep.Vendor == "anthropic":
		schema = anthropicBody(ep.CountTokens, pol, &c.Server)
	case ep.Path == "/v1/responses":
		schema = responsesBody(pol.allowed, &c.Server)
	default:
		schema = chatBody(pol.allowed, &c.Server)
	}
	if r := schema.check(top, root()); r != nil {
		return c, r
	}
	c.Model, _ = top["model"].(string)
	maxOut, ok := pol.model(ep.Vendor, c.Model)
	if !ok {
		r := &Rejection{What: "model", Ptr: "/model"}
		if reName.MatchString(c.Model) {
			r.Name = c.Model
		}
		return c, r
	}
	c.MaxOut = maxOut
	c.Stream, _ = top["stream"].(bool)
	for _, k := range []string{"max_tokens", "max_output_tokens", "max_completion_tokens"} {
		n, ok := top[k].(json.Number)
		if !ok {
			continue
		}
		i, err := n.Int64()
		if err != nil || i < 0 || i > maxOut {
			return c, &Rejection{What: "max_tokens", Ptr: path{k}.ptr(), Limit: maxOut}
		}
		c.MaxOut = i
	}
	if ep.Vendor == "openai" && top["store"] != false {
		top["store"] = false // nothing kept on the vendor's side for a later request to name
		c.Body = encodeJSON(top)
	}
	return c, nil
}
