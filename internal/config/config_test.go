package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/schema"
)

var (
	k1 = canary.Mint()
	k2 = canary.Mint()
)

// listen and sessions are base()'s members of those names, which a case may replace whole.
const listen = `"listen":["unix:/tmp/gw.sock","127.0.0.1:18120","[::1]:18120"]`

func sessions() string {
	return `"sessions":[{"name":"one","key":"` + k1 + `","canaries":["ghp_` + strings.Repeat("Ab", 18) + `"]},{"name":"two","key":"` + k2 + `"}]`
}

func base() string {
	return `{` + listen + `,"proxy_listen":["127.0.0.1:18121"],
	"audit_log":"/tmp/audit.jsonl","audit_max_bytes":1073741824,"audit_keep":1000,
	"upstreams":{"anthropic":{"key_env":"A_KEY"},"openai":{"base_url":"http://stand-in.test:18129/v1x","key_env":"O_KEY"}},
	"unsafe_test_hosts":{"stand-in.test":["127.0.0.1"]},"deny_prefixes":["168.63.129.16/32","2a00:1:dead::/48"],
	` + sessions() + `,
	"policy":{"server_tools":["web_search"],"url_images":true},
	"caps":{"max_body_bytes":1024,"session_requests":2,"proxy_idle_s":9},
	"proxy":{"allow":["registry.npmjs.org:443","PyPI.org:443"],"nat64_prefixes":["2a00:1:64::/96"]}}`
}

func env(k string) string {
	return map[string]string{"A_KEY": "  sk-ant-real-0123456789\n", "O_KEY": "sk-proj-real-0123456789abcdef"}[k]
}

func TestParse(t *testing.T) {
	c, err := Parse([]byte(base()), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Listen) != 3 || c.Listen[0] != (Listener{"unix", "/tmp/gw.sock"}) || c.Listen[2].Addr != "[::1]:18120" {
		t.Errorf("listen %v", c.Listen)
	}
	if c.Upstreams["anthropic"].Key != "sk-ant-real-0123456789" || c.Upstreams["anthropic"].Base.String() != "https://api.anthropic.com" {
		t.Errorf("anthropic %+v", c.Upstreams["anthropic"])
	}
	if c.Upstreams["openai"].Base.String() != "http://stand-in.test:18129/v1x" {
		t.Errorf("openai %v", c.Upstreams["openai"].Base)
	}
	if c.Caps.MaxBody != 1024 || c.Caps.MaxReply != 64<<20 || c.MaxConns != 64 || c.ProxyIdle != 9*time.Second || c.SocketMode != 0o600 {
		t.Errorf("caps %+v %d %v", c.Caps, c.MaxConns, c.ProxyIdle)
	}
	if s := c.Sessions.Find(k1); s == nil || s.Name != "one" || len(s.Canaries) != 1 {
		t.Errorf("session one %+v", s)
	}
	if !c.Policy.URLImages || c.Policy.URLDocuments || len(c.Policy.ServerTools) != 1 {
		t.Errorf("policy %+v", c.Policy)
	}
	if len(c.ProxyAllow) != 2 || c.ProxyAllow[1].String() != "pypi.org:443" || !c.RequireSession {
		t.Errorf("proxy %v %v", c.ProxyAllow, c.RequireSession)
	}
	if len(c.NAT64) != 1 || c.NAT64[0].String() != "2a00:1:64::/96" {
		t.Errorf("nat64_prefixes %v", c.NAT64)
	}
	if len(c.Deny) != 2 || c.Deny[0].String() != "168.63.129.16/32" || c.Deny[1].String() != "2a00:1:dead::/48" {
		t.Errorf("deny_prefixes %v", c.Deny)
	}
	if c.AuditMaxBytes != 1<<30 || c.AuditKeep != 1000 { // each at its most
		t.Errorf("audit rotation %d %d", c.AuditMaxBytes, c.AuditKeep)
	}
	least := strings.Replace(base(), `"audit_max_bytes":1073741824,"audit_keep":1000`, `"audit_max_bytes":1048576,"audit_keep":1`, 1)
	if c, err := Parse([]byte(least), env); err != nil || c.AuditMaxBytes != 1<<20 || c.AuditKeep != 1 {
		t.Errorf("audit rotation at its least: %v", err)
	}
	if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "unsafe_test_hosts") {
		t.Errorf("warnings %v", c.Warnings)
	}
}

// TestParseRefuses: each config is refused, and for its own reason: each case names the start of the error it must
// get, so a case refused by another check fails (#70). The no-sessions case once emptied the list by adding a field,
// so it was refused for that field, and the sessions check never ran.
func TestParseRefuses(t *testing.T) {
	for name, k := range map[string]struct{ old, new, want string }{
		"an unknown field":         {`"audit_log"`, `"audt_log":"x","audit_log"`, `json: unknown field "audt_log"`},
		"no listener":              {`"listen":["unix:/tmp/gw.sock","127.0.0.1:18120","[::1]:18120"]`, `"listen":[]`, `listen: at least one listener is required`},
		"a public listener":        {`"127.0.0.1:18120"`, `"0.0.0.0:18120"`, `listen: "0.0.0.0:18120": want unix:/path or a loopback`},
		"a LAN listener":           {`"127.0.0.1:18120"`, `"192.168.1.5:18120"`, `listen: "192.168.1.5:18120": want unix:/path or a loopback`},
		"localhost by name":        {`"127.0.0.1:18120"`, `"localhost:18120"`, `listen: "localhost:18120": want unix:/path or a loopback`},
		"a relative socket":        {`"unix:/tmp/gw.sock"`, `"unix:gw.sock"`, `listen: "unix:gw.sock": a Unix socket needs an absolute path`},
		"no port":                  {`"127.0.0.1:18120"`, `"127.0.0.1"`, `listen: "127.0.0.1": want unix:/path or a loopback`},
		"a socket open to others":  {`"audit_log"`, `"socket_mode":"0666","audit_log"`, `socket_mode "0666": want octal like 0600 or 0660, never open to others`},
		"no audit log":             {`"audit_log":"/tmp/audit.jsonl",`, ``, `audit_log is required`},
		"audit_max_bytes < 1 MiB":  {`"audit_max_bytes":1073741824`, `"audit_max_bytes":1048575`, `audit_max_bytes: 1048575: want 0 (no rotation) or 1048576 to 1073741824`},
		"audit_max_bytes > 1 GiB":  {`"audit_max_bytes":1073741824`, `"audit_max_bytes":1073741825`, `audit_max_bytes: 1073741825: want 0 (no rotation) or 1048576 to 1073741824`},
		"audit_keep 0":             {`"audit_keep":1000`, `"audit_keep":0`, `audit_keep: 0: want 1 to 1000 with audit_max_bytes, and 0 without`},
		"audit_keep 1001":          {`"audit_keep":1000`, `"audit_keep":1001`, `audit_keep: 1001: want 1 to 1000 with audit_max_bytes, and 0 without`},
		"audit_keep alone":         {`"audit_max_bytes":1073741824,`, ``, `audit_keep: 1000: want 1 to 1000 with audit_max_bytes, and 0 without`},
		"plain http upstream":      {`"key_env":"A_KEY"`, `"base_url":"http://api.anthropic.com","key_env":"A_KEY"`, `upstreams.anthropic.base_url: https only`},
		"an unknown vendor":        {`"openai":{`, `"gemini":{`, `upstreams: "gemini": only anthropic and openai`},
		"no key source":            {`{"key_env":"A_KEY"}`, `{}`, `upstreams.anthropic: key_env or key_file is required`},
		"two key sources":          {`{"key_env":"A_KEY"}`, `{"key_env":"A_KEY","key_file":"/x"}`, `upstreams.anthropic: key_env or key_file, not both`},
		"a missing key file":       {`{"key_env":"A_KEY"}`, `{"key_file":"/nonexistent/key"}`, `upstreams.anthropic.key_file: open /nonexistent/key`},
		"a test host off loopback": {`["127.0.0.1"]`, `["10.0.0.1"]`, `unsafe_test_hosts: stand-in.test: "10.0.0.1" is not a loopback address`},
		"localhost as a test host": {`"unsafe_test_hosts":{`, `"unsafe_test_hosts":{"localhost":["127.0.0.1"],`, `unsafe_test_hosts: "localhost" is no host name`},
		"no sessions":              {sessions(), `"sessions":[]`, `sessions: at least one session is required`},
		"a short session key":      {k2, "short", `sessions: session two: value 0 is not 24 to 512 URL-safe characters`},
		"a duplicate session":      {`"name":"two"`, `"name":"one"`, `sessions: session 1: a unique name is required`},
		"an unknown server tool":   {`["web_search"]`, `["web_crawl"]`, `policy.server_tools: "web_crawl": want one of`},
		"mcp in server_tools":      {`["web_search"]`, `["mcp"]`, `policy.server_tools: "mcp": want one of`}, // #35: only mcp_servers opens MCP
		// each models case also names a model that serves, so no other check refuses it
		"an unknown models vendor": {`"policy":{`, `"policy":{"models":{"anthropic":{"claude-opus-5-5":32000},"gemini":{"gemini-3-pro":65536}},`, `policy.models: "gemini": only anthropic and openai`},
		"a model of 0 max tokens":  {`"policy":{`, `"policy":{"models":{"anthropic":{"claude-opus-5-5":32000,"claude-haiku-4-5":0}},`, `policy.models.anthropic.claude-haiku-4-5: max output tokens must be at least 1`},
		"a vendor on the proxy":    {`"registry.npmjs.org:443"`, `"api.openai.com:443"`, `proxy.allow: api.openai.com:443: the vendors' APIs go through the gateway`},
		"an IP on the proxy":       {`"registry.npmjs.org:443"`, `"1.2.3.4:443"`, `proxy.allow: "1.2.3.4:443": host is an IP address`},
		"a negative cap":           {`"max_body_bytes":1024`, `"max_body_bytes":-1`, `caps.max_body_bytes: -1: want 0 (the default) to`},
		"trailing data":            {`"2a00:1:64::/96"]}}`, `"2a00:1:64::/96"]}}{}`, `trailing data after the JSON object`},
		"a NAT64 prefix of /33":    {`"2a00:1:64::/96"`, `"2a00:1:64::/33"`, `proxy.nat64_prefixes: "2a00:1:64::/33": a NAT64 prefix is /32`},
		"an IPv4 NAT64 prefix":     {`"2a00:1:64::/96"`, `"10.0.0.0/8"`, `proxy.nat64_prefixes: "10.0.0.0/8" is no IPv6 prefix`},
		"a NAT64 address, no /len": {`"2a00:1:64::/96"`, `"2a00:1:64::1"`, `proxy.nat64_prefixes: netip.ParsePrefix("2a00:1:64::1")`},
		"a TCP admin_listen":       {`"audit_log"`, `"admin_listen":"127.0.0.1:18122","admin_uids":[0],"audit_log"`, `admin_listen: "127.0.0.1:18122": want unix:/path: the admin socket checks its peer's uid`},
		"a relative admin socket":  {`"audit_log"`, `"admin_listen":"unix:admin.sock","admin_uids":[0],"audit_log"`, `admin_listen: "unix:admin.sock": a Unix socket needs an absolute path`},
		"admin_listen, no uids":    {`"audit_log"`, `"admin_listen":"unix:/tmp/admin.sock","audit_log"`, `admin_uids: at least one uid is required with admin_listen`},
		"a negative admin uid":     {`"audit_log"`, `"admin_listen":"unix:/tmp/admin.sock","admin_uids":[-1],"audit_log"`, `json: cannot unmarshal number -1 into Go struct field File.admin_uids`},
	} {
		b := strings.Replace(base(), k.old, k.new, 1)
		if b == base() {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		_, err := Parse([]byte(b), env)
		t.Logf("%-24s %v", name+":", err)
		if err == nil || !strings.HasPrefix(err.Error(), "config: "+k.want) {
			t.Errorf("%s: %v, want %q", name, err, "config: "+k.want)
		}
	}
	// no sessions: the sessions check, not an unknown field, refuses it (#70's case)
	if _, err := Parse([]byte(strings.Replace(base(), sessions(), `"sessions":[]`, 1)), env); err == nil ||
		err.Error() != "config: sessions: at least one session is required" {
		t.Errorf("no sessions: %v", err)
	}
	// a deny prefix with host bits, an IPv4-mapped one (answers are checked unmapped) and one with no /len, each with
	// the error Configuration.md quotes
	for edit, want := range map[string]string{
		`"168.63.129.16/24"`:         `config: deny_prefixes: "168.63.129.16/24" has bits set past /24`,
		`"::ffff:168.63.129.16/128"`: `config: deny_prefixes: "::ffff:168.63.129.16/128" is IPv4-mapped: write an IPv4 prefix as IPv4`,
		`"168.63.129.16"`:            `config: deny_prefixes: netip.ParsePrefix("168.63.129.16"): no '/'`,
	} {
		if _, err := Parse([]byte(strings.Replace(base(), `"168.63.129.16/32"`, edit, 1)), env); err == nil || err.Error() != want {
			t.Errorf("deny_prefixes %s: %v, want %s", edit, err, want)
		}
	}
	// a real key reused as a session key
	b := strings.Replace(base(), k2, "sk-proj-real-0123456789abcdef", 1)
	if _, err := Parse([]byte(b), env); err == nil || !strings.Contains(err.Error(), "config: session two: a real upstream key used as a session value") {
		t.Errorf("a real key as a session key: %v", err)
	}
	if _, err := Parse([]byte(base()), func(k string) string { return map[string]string{"A_KEY": "bad\x01key", "O_KEY": "x"}[k] }); err == nil ||
		!strings.Contains(err.Error(), "config: upstreams.anthropic: the key holds a byte outside printable ASCII") {
		t.Errorf("a key with a control byte: %v", err)
	}
}

// TestDuplicateListeners: a listener used twice, in one list or across both, is refused (#65). check said "config ok",
// and serve then stopped at bind: a Unix path's second bind found the first listener live ("is in use"), and a TCP
// address's failed with "address already in use". A path is compared with "//" and "/./" read as "/", and never with
// ".." folded: after a symlink, /opt/bin/.. need not be /opt. An address is compared with its IPv4-mapped form unmapped
// and its zone dropped. Port 0 is never a repeat: each such listener gets a port of its own. Each listener is kept in
// the form serve binds: a path as written, which the kernel reads through its symlinks, and an address unmapped with no
// zone, which listenLoopback takes. So the sun_path check (#66) measures the path that binds. The admin socket's path
// counts as a listener's.
func TestDuplicateListeners(t *testing.T) {
	proxy := `"proxy_listen":["127.0.0.1:18121"]`
	for _, k := range []struct{ proxyListen, want string }{
		{`"unix:/tmp/gw.sock"`, `"unix:/tmp/gw.sock": /tmp/gw.sock is already a listener`},
		{`"127.0.0.1:18120"`, `"127.0.0.1:18120": 127.0.0.1:18120 is already a listener`},
		{`"[::ffff:127.0.0.1]:18120"`, `"[::ffff:127.0.0.1]:18120": 127.0.0.1:18120 is already a listener`},
		{`"unix:/tmp//./gw.sock"`, `"unix:/tmp//./gw.sock": /tmp/gw.sock is already a listener`},
		{`"unix:/./tmp/././gw.sock"`, `"unix:/./tmp/././gw.sock": /tmp/gw.sock is already a listener`},
		{`"unix:/tmp/gw.sock\u0000x"`, `"unix:/tmp/gw.sock\x00x": a Unix socket path holds no NUL byte`}, // a bind would cut it at the NUL
		{`"[::1%lo0]:18120"`, `"[::1%lo0]:18120": [::1]:18120 is already a listener`},
		{`"127.0.0.1:18121","127.0.0.1:18121"`, `"127.0.0.1:18121": 127.0.0.1:18121 is already a listener`},
		{`"unix:/tmp/px:0","unix:/tmp/px:0"`, `"unix:/tmp/px:0": /tmp/px:0 is already a listener`}, // a path, not a port
		{`"127.0.0.1:0","127.0.0.1:0","127.0.0.2:18120"`, ""},                                      // two ephemeral ports, and another address
		{`"unix:/opt/bin/../run/gw.sock","unix:/opt/run/gw.sock"`, ""},                             // two files if /opt/bin is a symlink
	} {
		_, err := Parse([]byte(strings.Replace(base(), proxy, `"proxy_listen":[`+k.proxyListen+`]`, 1)), env)
		t.Logf("proxy_listen [%s]: %v", k.proxyListen, err)
		if k.want == "" && err != nil || k.want != "" && (err == nil || !strings.Contains(err.Error(), "config: proxy_listen: "+k.want)) {
			t.Errorf("proxy_listen [%s]: %v, want %q", k.proxyListen, err, k.want)
		}
	}
	// within listen
	_, err := Parse([]byte(strings.Replace(base(), `"[::1]:18120"`, `"127.0.0.1:18120"`, 1)), env)
	t.Logf("listen [unix:/tmp/gw.sock 127.0.0.1:18120 127.0.0.1:18120]: %v", err)
	if err == nil || !strings.Contains(err.Error(), `config: listen: "127.0.0.1:18120": 127.0.0.1:18120 is already a listener`) {
		t.Errorf("a repeat within listen: %v", err)
	}
	// the admin socket (#15) binds after the others, so a listener at its path is a repeat too
	_, err = Parse([]byte(strings.Replace(base(), `"audit_log"`, `"admin_listen":"unix:/tmp//gw.sock","admin_uids":[0],"audit_log"`, 1)), env)
	t.Logf("admin_listen unix:/tmp//gw.sock: %v", err)
	if err == nil || !strings.Contains(err.Error(), `config: listen: "unix:/tmp/gw.sock": /tmp/gw.sock is already a listener`) {
		t.Errorf("a listener at the admin socket's path: %v", err)
	}
	// the forms serve binds: each path as written, each address unmapped with no zone
	c, err := Parse([]byte(strings.Replace(base(), `"listen":["unix:/tmp/gw.sock","127.0.0.1:18120","[::1]:18120"],`+proxy,
		`"listen":["unix:/tmp/app/bin/../run/gw.sock","[::ffff:127.0.0.1]:18120"],"proxy_listen":["unix:/tmp//./px.sock","[::1%lo0]:18121"]`, 1)), env)
	if err != nil {
		t.Fatalf("the forms bound: %v", err)
	}
	got := fmt.Sprint(c.Listen, c.ProxyListen)
	t.Logf("the forms bound: %s", got)
	if got != "[{unix /tmp/app/bin/../run/gw.sock} {tcp 127.0.0.1:18120}] [{unix /tmp//./px.sock} {tcp [::1]:18121}]" {
		t.Errorf("the forms bound: %s", got)
	}
}

// TestCheckRejectsUnservable: a config that check passed but that cannot serve is refused (#66). A socket mode with no
// owner write, or group bits with no group write, locks out the clients it names: a connect needs write permission. An
// IP literal in base_url fails every request, since the dialer dials only names, and so does a host that is no ASCII
// host name: net/http maps "１２７.０.０.１" to the IP literal 127.0.0.1 before it dials, and "." would ask DNS for the
// root. A socket path as long as sun_path (104 bytes on macOS, 108 on Linux), as written, fails its bind, which needs a
// NUL after the path. A models list with no model in it, for a vendor in upstreams, refuses every request.
func TestCheckRejectsUnservable(t *testing.T) {
	most := len(syscall.RawSockaddrUnix{}.Path) - 1 // the longest path a bind takes, before its NUL
	path := func(n int) string { return "/tmp/" + strings.Repeat("s", n-len("/tmp/")) }
	for _, k := range []struct{ name, old, new, want string }{
		{"socket_mode 0400", `"audit_log"`, `"socket_mode":"0400","audit_log"`, `socket_mode "0400": a client needs write`},
		{"socket_mode 0000", `"audit_log"`, `"socket_mode":"0000","audit_log"`, `socket_mode "0000": a client needs write`},
		{"socket_mode 0640", `"audit_log"`, `"socket_mode":"0640","audit_log"`, `socket_mode "0640": a client needs write`},
		{"socket_mode 0060", `"audit_log"`, `"socket_mode":"0060","audit_log"`, `socket_mode "0060": a client needs write`},
		{"socket_mode 0620", `"audit_log"`, `"socket_mode":"0620","audit_log"`, ""},
		{"base_url https://1.2.3.4", `"key_env":"A_KEY"`, `"base_url":"https://1.2.3.4","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://1.2.3.4": the host is an IP address`},
		{"base_url https://[::1]:8443", `"key_env":"A_KEY"`, `"base_url":"https://[::1]:8443","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://[::1]:8443": the host is an IP address`},
		{"base_url https://:443, no host name", `"key_env":"A_KEY"`, `"base_url":"https://:443","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://:443": want scheme://host[:port][/path]`},
		{"base_url https://., the root", `"key_env":"A_KEY"`, `"base_url":"https://.","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://.": want a host name of two labels or more`},
		{"base_url https://.:443", `"key_env":"A_KEY"`, `"base_url":"https://.:443","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://.:443": want a host name of two labels or more`},
		{"base_url with fullwidth digits", `"key_env":"A_KEY"`, `"base_url":"https://１２７.０.０.１:9","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://１２７.０.０.１:9": want a host name of two labels or more`},
		{"base_url with ideographic full stops", `"key_env":"A_KEY"`, `"base_url":"https://127。0。0。1:9","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://127。0。0。1:9": want a host name of two labels or more`},
		{"base_url with one label", `"key_env":"A_KEY"`, `"base_url":"https://upstream","key_env":"A_KEY"`, `upstreams.anthropic.base_url "https://upstream": want a host name of two labels or more`},
		{"a rooted base_url", `"key_env":"A_KEY"`, `"base_url":"https://api.anthropic.com.","key_env":"A_KEY"`, ""}, // the dialer keeps its dot (#64)
		{"an overlong socket path", `"unix:/tmp/gw.sock"`, `"unix:` + path(most+1) + `"`, fmt.Sprintf(`a Unix socket path is at most %d bytes`, most)},
		{"the longest socket path", `"unix:/tmp/gw.sock"`, `"unix:` + path(most) + `"`, ""},
		{"a socket path overlong as written", `"unix:/tmp/gw.sock"`, `"unix:/tmp` + strings.Repeat("/.", 60) + `/gw.sock"`, fmt.Sprintf(`a Unix socket path is at most %d bytes here, and this one is 132`, most)}, // 12 bytes as /tmp/gw.sock
		{"models {}", `"policy":{`, `"policy":{"models":{},`, `policy.models: it names no model`},
		{"models with an empty vendor only", `"policy":{`, `"policy":{"models":{"anthropic":{}},`, `policy.models: it names no model`},
		{"models with one vendor shut out", `"policy":{`, `"policy":{"models":{"anthropic":{},"openai":{"gpt-5.5":128000}},`, ""},
	} {
		b := strings.Replace(base(), k.old, k.new, 1)
		if b == base() {
			t.Fatalf("%s: the edit changed nothing", k.name)
		}
		_, err := Parse([]byte(b), env)
		t.Logf("%s: %v", k.name, err)
		if k.want == "" && err != nil || k.want != "" && (err == nil || !strings.Contains(err.Error(), k.want)) {
			t.Errorf("%s: %v, want %q", k.name, err, k.want)
		}
	}
	// models only for a vendor with no upstream: its requests get 502 upstream_key, and the other vendor's 403 model
	one := strings.Replace(base(), `,"openai":{"base_url":"http://stand-in.test:18129/v1x","key_env":"O_KEY"}`, "", 1)
	for _, models := range []string{`{"openai":{"gpt-5.5":128000}}`, `{"anthropic":{},"openai":{"gpt-5.5":128000}}`} {
		b := strings.Replace(one, `"policy":{`, `"policy":{"models":`+models+",", 1)
		if one == base() || b == one {
			t.Fatal("the edit changed nothing")
		}
		_, err := Parse([]byte(b), env)
		t.Logf("models %s, no openai upstream: %v", models, err)
		if err == nil || !strings.Contains(err.Error(), "policy.models: it names no model of a vendor in upstreams") {
			t.Errorf("models %s, no openai upstream: %v", models, err)
		}
	}
}

// The admin socket (#15): with admin_listen and admin_uids, listen and sessions may be empty, and the store starts
// empty. Without admin_listen, each is required again, each by its own check.
func TestParseAdmin(t *testing.T) {
	bare := strings.Replace(strings.Replace(base(), listen, `"listen":[]`, 1), sessions(), `"sessions":[]`, 1)
	c, err := Parse([]byte(strings.Replace(bare, `"audit_log"`, `"admin_listen":"unix:/tmp/admin.sock","admin_uids":[0,1000],"audit_log"`, 1)), env)
	if err != nil {
		t.Fatal(err)
	}
	if c.AdminListen != "/tmp/admin.sock" || !slices.Equal(c.AdminUIDs, []uint32{0, 1000}) || len(c.Listen) != 0 || len(c.Sessions.All()) != 0 {
		t.Errorf("admin_listen %q, admin_uids %v, %d listeners, %d sessions", c.AdminListen, c.AdminUIDs, len(c.Listen), len(c.Sessions.All()))
	}
	for _, tc := range []struct{ cfg, want string }{
		{bare, "config: listen: at least one listener is required"},
		{strings.Replace(base(), sessions(), `"sessions":[]`, 1), "config: sessions: at least one session is required"},
	} {
		if _, err := Parse([]byte(tc.cfg), env); err == nil || err.Error() != tc.want {
			t.Errorf("no admin_listen: %v, want %q", err, tc.want)
		}
	}
}

// A policy per session (#16): policies names more policies, each with policy's fields and checks, and a session names
// one by its policy field. A session that names none has no policy of its own (nil), so the default applies. A named
// policy is whole: search opens web_search and web_fetch, and not policy's url_images. The config stays strict, in a
// named policy and in a session, and each misuse is refused with its own text. Every field of the default and of a
// named policy reaches the parsed policy as written.
func TestParsePolicies(t *testing.T) {
	policies := `"policies":{"search":{"server_tools":["web_search","web_fetch"]},"closed":{}},`
	named := strings.NewReplacer(`"policy":{`, policies+`"policy":{`, `"name":"one",`, `"name":"one","policy":"search",`).Replace(base())
	c, err := Parse([]byte(named), env)
	if err != nil {
		t.Fatal(err)
	}
	one, two := c.Sessions.Find(k1), c.Sessions.Find(k2)
	if one == nil || one.Policy == nil || one.Policy != c.Policies["search"] ||
		!slices.Equal(one.Policy.ServerTools, []string{"web_search", "web_fetch"}) || one.Policy.URLImages {
		t.Error("session one: no session, or its policy is not search's whole") // never %v: a session holds its key
	}
	if two == nil || two.Policy != nil {
		t.Error("session two names no policy, and has one of its own")
	}
	if cl := c.Policies["closed"]; len(c.Policies) != 2 || cl == nil || cl.ServerTools != nil || cl.URLImages || cl.Models != nil {
		t.Errorf("policies: %v, want search and closed, closed with nothing open", c.Policies)
	}
	if !c.Policy.URLImages || len(c.Policy.ServerTools) != 1 {
		t.Errorf("the default policy: %+v", c.Policy)
	}
	for name, k := range map[string]struct{ old, new, want string }{
		"an unknown policy":         {`"policy":"search"`, `"policy":"serch"`, `sessions: session one: policy "serch" is not in policies`},
		"no policies":               {policies, ``, `sessions: session one: policy "search" is not in policies`},
		"an unknown server tool":    {`"web_fetch"]}`, `"web_crawl"]}`, `policies.search.server_tools: "web_crawl": want one of`},
		"mcp in server_tools":       {`"web_fetch"]}`, `"mcp"]}`, `policies.search.server_tools: "mcp": want one of`},
		"an unknown field":          {`"closed":{}`, `"closed":{"server_tool":[]}`, `json: unknown field "server_tool"`},
		"a session's unknown field": {`"policy":"search"`, `"polcy":"search"`, `json: unknown field "polcy"`},
		"models with no model":      {`"closed":{}`, `"closed":{"models":{}}`, `policies.closed.models: it names no model of a vendor in upstreams`},
		"a model of 0 max tokens": {`"closed":{}`, `"closed":{"models":{"anthropic":{"claude-opus-5-5":0}}}`,
			`policies.closed.models.anthropic.claude-opus-5-5: max output tokens must be at least 1`},
		"a policy with no name": {`"closed":{}`, `"":{}`, `policies: each policy needs a name`},
	} {
		b := strings.Replace(named, k.old, k.new, 1)
		if b == named {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		_, err := Parse([]byte(b), env)
		t.Logf("%-26s %v", name+":", err)
		if err == nil || !strings.HasPrefix(err.Error(), "config: "+k.want) {
			t.Errorf("%s: %v, want %q", name, err, "config: "+k.want)
		}
	}
	// A dropped models would allow every built-in model; any other dropped field would close what the file opens.
	all := `{"server_tools":["web_fetch"],"url_images":true,"url_documents":true,"mcp_servers":true,` +
		`"models":{"anthropic":{"claude-opus-5-5":1000}},"extra_betas":["files-api-2025-04-14"]}`
	every := strings.Replace(base(), `"policy":{"server_tools":["web_search"],"url_images":true}`, `"policy":`+all+`,"policies":{"all":`+all+`}`, 1)
	if c, err = Parse([]byte(every), env); err != nil {
		t.Fatal(err)
	}
	want := &schema.Policy{ServerTools: []string{"web_fetch"}, URLImages: true, URLDocuments: true, MCPServers: true,
		Models: map[string]map[string]int64{"anthropic": {"claude-opus-5-5": 1000}}, ExtraBetas: []string{"files-api-2025-04-14"}}
	for n, p := range map[string]*schema.Policy{"policy": c.Policy, "policies.all": c.Policies["all"]} {
		if !reflect.DeepEqual(p, want) {
			t.Errorf("%s: %+v, want every field as written, %+v", n, p, want)
		}
	}
}

// A cap past its most is refused before it is converted (#51). Unchecked, max_reply_bytes 2^63-1 wrapped the reply
// cap's +1 negative, so every buffered reply went out empty, and body_timeout_s 9300000000 overflowed time.Duration to
// a negative timeout, which turned the body timeout off. Each cap's most is still taken, and converts exactly.
func TestCapOverflowRejected(t *testing.T) {
	caps := `"caps":{"max_body_bytes":1024,"session_requests":2,"proxy_idle_s":9}`
	for _, edit := range []string{`"max_reply_bytes":9223372036854775807`, `"body_timeout_s":9300000000`,
		`"max_body_bytes":9223372036854775807`, `"proxy_idle_s":9300000000`, `"max_bodies":9223372036854775807`,
		`"max_conns":9223372036854775807`, `"session_requests":9223372036854775807`, `"session_conns":9223372036854775807`,
		`"session_sockets_conns":9223372036854775807`, `"session_sockets_conns":1048577`} {
		b := strings.Replace(base(), caps, `"caps":{`+edit+`}`, 1)
		if b == base() {
			t.Fatal("the edit changed nothing")
		}
		if c, err := Parse([]byte(b), env); err == nil {
			t.Errorf("%s: accepted, as %+v, max_conns %d, proxy_idle %v", edit, c.Caps, c.MaxConns, c.ProxyIdle)
		}
	}
	most := `"caps":{"max_body_bytes":1073741824,"max_reply_bytes":1073741824,"max_bodies":1048576,"body_timeout_s":86400,
		"max_conns":1048576,"session_requests":1048576,"session_conns":1048576,"proxy_idle_s":86400,"session_sockets_conns":1048576}`
	c, err := Parse([]byte(strings.Replace(base(), caps, most, 1)), env)
	if err != nil {
		t.Fatalf("each cap at its most: %v", err)
	}
	if c.Caps.MaxBody != 1<<30 || c.Caps.MaxReply != 1<<30 || c.Caps.MaxBodies != 1<<20 || c.Caps.BodyTimeout != 24*time.Hour ||
		c.MaxConns != 1<<20 || c.ProxyIdle != 24*time.Hour || c.SocketsConns != 1<<20 {
		t.Errorf("each cap at its most: %+v, max_conns %d, proxy_idle %v, session_sockets_conns %d", c.Caps, c.MaxConns, c.ProxyIdle, c.SocketsConns)
	}
}

// Session sockets (#82): warmpool's own config (its docs/design/egress.md, 4.7, with key_env for its key file) parses,
// with session_dir, relay_uids [0] and the cap across every session socket at its default, 512, and no warning. With
// listen too, it warns that an added session is also taken there. A session_dir of 43 bytes passes. Each other misuse
// of session_dir or relay_uids is refused with its own text.
func TestParseSessionDir(t *testing.T) {
	warmpool := `{
	"admin_listen": "unix:/run/warmpool-gw/admin.sock",
	"admin_uids": [0],
	"session_dir": "/run/warmpool-gw/s",
	"relay_uids": [0],
	"audit_log": "/var/lib/warmpool-gw/audit.jsonl",
	"audit_max_bytes": 67108864,
	"audit_keep": 8,
	"upstreams": {"anthropic": {"key_env": "A_KEY"}},
	"proxy": {"allow": ["registry.npmjs.org:443", "proxy.golang.org:443", "sum.golang.org:443"]},
	"caps": {"session_conns": 64},
	"deny_prefixes": ["168.63.129.16/32"]
}`
	c, err := Parse([]byte(warmpool), env)
	if err != nil {
		t.Fatal(err)
	}
	if c.SessionDir != "/run/warmpool-gw/s" || !slices.Equal(c.RelayUIDs, []uint32{0}) || c.SocketsConns != 512 || c.MaxConns != 64 ||
		len(c.Listen)+len(c.ProxyListen) != 0 || len(c.Warnings) != 0 {
		t.Errorf("warmpool's config: session_dir %q, relay_uids %v, session_sockets_conns %d, max_conns %d, %d listeners, warnings %v",
			c.SessionDir, c.RelayUIDs, c.SocketsConns, c.MaxConns, len(c.Listen)+len(c.ProxyListen), c.Warnings)
	}
	c, err = Parse([]byte(strings.Replace(warmpool, `"admin_uids"`, `"listen": ["127.0.0.1:18120"], "admin_uids"`, 1)), env)
	if err != nil || len(c.Warnings) != 1 || c.Warnings[0] != "session_dir with listen or proxy_listen: a session added over the admin socket is also taken on those listeners, by its key alone" {
		t.Errorf("with listen: %v, warnings %v", err, c.Warnings)
	}
	d43, d44 := "/"+strings.Repeat("d", 42), "/"+strings.Repeat("d", 43)
	if c, err := Parse([]byte(strings.Replace(warmpool, `"/run/warmpool-gw/s"`, `"`+d43+`"`, 1)), env); err != nil || c.SessionDir != d43 {
		t.Errorf("a session_dir of 43 bytes: %v", err)
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"no admin_listen": {`"admin_listen": "unix:/run/warmpool-gw/admin.sock",`, ``,
			"config: session_dir: needs admin_listen: only a session added there gets sockets"},
		"a relative session_dir": {`"/run/warmpool-gw/s"`, `"run/warmpool-gw/s"`,
			`config: session_dir: "run/warmpool-gw/s": want a clean absolute path`},
		"an unclean session_dir": {`"/run/warmpool-gw/s"`, `"/run/warmpool-gw/s/"`,
			`config: session_dir: "/run/warmpool-gw/s/": want a clean absolute path`},
		"a session_dir over 43 bytes": {`"/run/warmpool-gw/s"`, `"` + d44 + `"`,
			`config: session_dir: "` + d44 + `": at most 43 bytes, so <session_dir>/<name>/proxy.sock fits a Unix socket path`},
		"no relay_uids":                  {`"relay_uids": [0],`, ``, "config: relay_uids: at least one uid is required with session_dir"},
		"empty relay_uids":               {`"relay_uids": [0]`, `"relay_uids": []`, "config: relay_uids: at least one uid is required with session_dir"},
		"relay_uids without session_dir": {`"session_dir": "/run/warmpool-gw/s",`, ``, "config: relay_uids: only with session_dir"},
		"a negative relay uid": {`"relay_uids": [0]`, `"relay_uids": [-1]`,
			"config: json: cannot unmarshal number -1 into Go struct field File.relay_uids of type uint32"},
		"a relay uid past 2^32-1": {`"relay_uids": [0]`, `"relay_uids": [4294967296]`,
			"config: json: cannot unmarshal number 4294967296 into Go struct field File.relay_uids of type uint32"},
	} {
		b := strings.Replace(warmpool, tc.old, tc.new, 1)
		if b == warmpool {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		if _, err := Parse([]byte(b), env); err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "key")
	os.WriteFile(kf, []byte("sk-from-file-0123456789\n"), 0o600)
	p := filepath.Join(dir, "gw.json")
	os.WriteFile(p, []byte(strings.Replace(base(), `{"key_env":"A_KEY"}`, `{"key_file":"`+kf+`"}`, 1)), 0o600)
	c, err := Load(p, env)
	if err != nil || c.Upstreams["anthropic"].Key != "sk-from-file-0123456789" || c.Path != p {
		t.Fatalf("%v %+v", err, c)
	}
	// no key: the vendor is refused at request time, with a warning now
	c, err = Parse([]byte(base()), func(k string) string { return map[string]string{"O_KEY": "sk-proj-real-0123456789abcdef"}[k] })
	if err != nil || c.Upstreams["anthropic"].Key != "" || len(c.Warnings) != 2 {
		t.Fatalf("an unset key: %v %v", err, c.Warnings)
	}
	if _, err := Load(filepath.Join(dir, "none.json"), env); err == nil {
		t.Fatal("loaded a missing file")
	}
}

// A reload (#17) applies the sessions, the policy each names (#16), the default policy, the proxy allowlist and the
// caps but max_conns and session_sockets_conns. A change to anything else, policies too, is refused, naming the field
// and no value: the real key too.
func TestReloadable(t *testing.T) {
	c, err := Parse([]byte(base()), env)
	if err != nil {
		t.Fatal(err)
	}
	k3 := canary.Mint()
	for _, tc := range []struct{ old, new, field string }{
		{"", "", ""},
		{sessions(), `"sessions":[{"name":"three","key":"` + k3 + `"}]`, ""},
		{`"url_images":true`, `"url_images":false,"mcp_servers":true`, ""},
		{`"max_body_bytes":1024,"session_requests":2,"proxy_idle_s":9`, `"max_reply_bytes":4096,"session_conns":1,"body_timeout_s":5`, ""},
		{`,"PyPI.org:443"`, "", ""},
		{`"127.0.0.1:18120"`, `"127.0.0.1:18122"`, "Listen"},
		{`"audit_log"`, `"metrics_listen":["127.0.0.1:9464"],"audit_log"`, "MetricsListen"}, // a listener too (#18)
		{`"session_requests":2`, `"session_requests":2,"max_conns":3`, "MaxConns"},
		{`"session_requests":2`, `"session_requests":2,"session_sockets_conns":3`, "SocketsConns"},
		{`"audit_keep":1000`, `"audit_keep":999`, "AuditKeep"},
		{`"key_env":"A_KEY"`, `"key_env":"O_KEY"`, "Upstreams"},
		{`"168.63.129.16/32",`, "", "Deny"},
		{`"stand-in.test":["127.0.0.1"]`, `"stand-in.test":["127.0.0.2"]`, "TestHosts"},
		{`"nat64_prefixes"`, `"require_session":false,"nat64_prefixes"`, "RequireSession"},
		{`"policy":{`, `"policies":{"closed":{}},"policy":{`, "Policies"},
	} {
		n, err := Parse([]byte(strings.Replace(base(), tc.old, tc.new, 1)), env)
		if err != nil {
			t.Fatalf("%s: %v", tc.new, err)
		}
		err = c.Reloadable(n)
		switch {
		case tc.field == "" && err != nil:
			t.Errorf("%s: %v, want it reloadable", tc.new, err)
		case tc.field != "" && (err == nil || !strings.HasPrefix(err.Error(), "config: "+tc.field+": ")):
			t.Errorf("%s: %v, want a refusal that names %s", tc.new, err, tc.field)
		case err != nil && (strings.Contains(err.Error(), "sk-") || strings.Contains(err.Error(), "127.0.0")):
			t.Errorf("%s: the refusal quotes a value: %v", tc.new, err)
		}
	}
	// with policies as it was, each reading's own, a session may name another of them
	pols := strings.Replace(base(), `"policy":{`, `"policies":{"closed":{}},"policy":{`, 1)
	if c, err = Parse([]byte(pols), env); err != nil {
		t.Fatal(err)
	}
	n, err := Parse([]byte(strings.Replace(pols, `"name":"one",`, `"name":"one","policy":"closed",`, 1)), env)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Reloadable(n); err != nil {
		t.Errorf("a session that names a policy of policies now: %v, want it reloadable", err)
	}
}

// TestParseMetrics: metrics_listen takes what listen takes, a Unix socket or a loopback address and port, and nothing
// else, and none is the default: no metrics (#18). A listener named twice across it and the others is refused, as one
// in listen and proxy_listen is (#65).
func TestParseMetrics(t *testing.T) {
	c, err := Parse([]byte(base()), env)
	if err != nil || len(c.MetricsListen) != 0 {
		t.Fatalf("by default: %v", err)
	}
	with := func(v string) []byte {
		return []byte(strings.Replace(base(), `"audit_log"`, `"metrics_listen":[`+v+`],"audit_log"`, 1))
	}
	c, err = Parse(with(`"unix:/tmp/metrics.sock","[::ffff:127.0.0.1]:9464"`), env)
	if err != nil || fmt.Sprint(c.MetricsListen) != "[{unix /tmp/metrics.sock} {tcp 127.0.0.1:9464}]" {
		t.Fatalf("metrics_listen: %v", err)
	}
	for _, k := range []struct{ v, want string }{
		{`"0.0.0.0:9464"`, `"0.0.0.0:9464": want unix:/path or a loopback address:port`},
		{`"[::]:9464"`, `"[::]:9464": want unix:/path or a loopback address:port`},
		{`"192.168.1.5:9464"`, `"192.168.1.5:9464": want unix:/path or a loopback address:port`},
		{`"localhost:9464"`, `"localhost:9464": want unix:/path or a loopback address:port`},
		{`"unix:metrics.sock"`, `"unix:metrics.sock": a Unix socket needs an absolute path`},
		{`"127.0.0.1:18121"`, `"127.0.0.1:18121": 127.0.0.1:18121 is already a listener`},    // the proxy's
		{`"unix:/tmp//gw.sock"`, `"unix:/tmp//gw.sock": /tmp/gw.sock is already a listener`}, // the gateway's
	} {
		_, err := Parse(with(k.v), env)
		t.Logf("metrics_listen [%s]: %v", k.v, err)
		if err == nil || !strings.Contains(err.Error(), "config: metrics_listen: "+k.want) {
			t.Errorf("metrics_listen [%s]: %v, want %q", k.v, err, k.want)
		}
	}
}
