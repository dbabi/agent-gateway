package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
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

func TestParseRefuses(t *testing.T) {
	for name, edit := range map[string][2]string{
		"an unknown field":         {`"audit_log"`, `"audt_log":"x","audit_log"`},
		"a public listener":        {`"127.0.0.1:18120"`, `"0.0.0.0:18120"`},
		"a LAN listener":           {`"127.0.0.1:18120"`, `"192.168.1.5:18120"`},
		"localhost by name":        {`"127.0.0.1:18120"`, `"localhost:18120"`},
		"a relative socket":        {`"unix:/tmp/gw.sock"`, `"unix:gw.sock"`},
		"no port":                  {`"127.0.0.1:18120"`, `"127.0.0.1"`},
		"a socket open to others":  {`"audit_log"`, `"socket_mode":"0666","audit_log"`},
		"no audit log":             {`"audit_log":"/tmp/audit.jsonl",`, ``},
		"audit_max_bytes < 1 MiB":  {`"audit_max_bytes":1073741824`, `"audit_max_bytes":1048575`},
		"audit_max_bytes > 1 GiB":  {`"audit_max_bytes":1073741824`, `"audit_max_bytes":1073741825`},
		"audit_keep 0":             {`"audit_keep":1000`, `"audit_keep":0`},
		"audit_keep 1001":          {`"audit_keep":1000`, `"audit_keep":1001`},
		"audit_keep alone":         {`"audit_max_bytes":1073741824,`, ``},
		"plain http upstream":      {`"key_env":"A_KEY"`, `"base_url":"http://api.anthropic.com","key_env":"A_KEY"`},
		"an unknown vendor":        {`"openai":{`, `"gemini":{`},
		"no key source":            {`{"key_env":"A_KEY"}`, `{}`},
		"two key sources":          {`{"key_env":"A_KEY"}`, `{"key_env":"A_KEY","key_file":"/x"}`},
		"a missing key file":       {`{"key_env":"A_KEY"}`, `{"key_file":"/nonexistent/key"}`},
		"a test host off loopback": {`["127.0.0.1"]`, `["10.0.0.1"]`},
		"a short session key":      {k2, "short"},
		"a duplicate session":      {`"name":"two"`, `"name":"one"`},
		"an unknown server tool":   {`["web_search"]`, `["web_crawl"]`},
		"mcp in server_tools":      {`["web_search"]`, `["mcp"]`}, // #35: only mcp_servers opens MCP
		"a vendor on the proxy":    {`"registry.npmjs.org:443"`, `"api.openai.com:443"`},
		"an IP on the proxy":       {`"registry.npmjs.org:443"`, `"1.2.3.4:443"`},
		"a negative cap":           {`"max_body_bytes":1024`, `"max_body_bytes":-1`},
		"trailing data":            {`"2a00:1:64::/96"]}}`, `"2a00:1:64::/96"]}}{}`},
		"a NAT64 prefix of /33":    {`"2a00:1:64::/96"`, `"2a00:1:64::/33"`},
		"an IPv4 NAT64 prefix":     {`"2a00:1:64::/96"`, `"10.0.0.0/8"`},
		"a NAT64 address, no /len": {`"2a00:1:64::/96"`, `"2a00:1:64::1"`},
		"a TCP admin_listen":       {`"audit_log"`, `"admin_listen":"127.0.0.1:18122","admin_uids":[0],"audit_log"`},
		"a relative admin socket":  {`"audit_log"`, `"admin_listen":"unix:admin.sock","admin_uids":[0],"audit_log"`},
		"admin_listen, no uids":    {`"audit_log"`, `"admin_listen":"unix:/tmp/admin.sock","audit_log"`},
		"a negative admin uid":     {`"audit_log"`, `"admin_listen":"unix:/tmp/admin.sock","admin_uids":[-1],"audit_log"`},
	} {
		b := strings.Replace(base(), edit[0], edit[1], 1)
		if b == base() {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		if _, err := Parse([]byte(b), env); err == nil {
			t.Errorf("%s: accepted", name)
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
	if _, err := Parse([]byte(b), env); err == nil || !strings.Contains(err.Error(), "real upstream key") {
		t.Errorf("a real key as a session key: %v", err)
	}
	if _, err := Parse([]byte(base()), func(k string) string { return map[string]string{"A_KEY": "bad\x01key", "O_KEY": "x"}[k] }); err == nil {
		t.Error("a key with a control byte: accepted")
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
	if err != nil || c.Upstreams["anthropic"].Key != "sk-from-file-0123456789" {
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
