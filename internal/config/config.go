// Package config is agent-gateway's one config file: JSON, every field checked, unknown fields refused. Real keys
// never sit in it: each upstream names an environment variable or a file that holds its key.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dbabi/agent-gateway/internal/egress"
	"github.com/dbabi/agent-gateway/internal/gateway"
	"github.com/dbabi/agent-gateway/internal/schema"
	"github.com/dbabi/agent-gateway/internal/session"
)

// File is the config file as written.
type File struct {
	Listen      []string            `json:"listen"`       // "unix:/path" or a loopback "127.0.0.1:port"
	ProxyListen []string            `json:"proxy_listen"` // the CONNECT proxy's listeners; none: no proxy
	SocketMode  string              `json:"socket_mode"`  // octal, for Unix sockets; default "0600"
	AuditLog    string              `json:"audit_log"`
	Upstreams   map[string]Upstream `json:"upstreams"`
	Sessions    []Session           `json:"sessions"`
	Policy      Policy              `json:"policy"`   // the default policy
	Policies    map[string]Policy   `json:"policies"` // more, by name: a session that names one gets it instead (#16)
	Caps        Caps                `json:"caps"`
	Proxy       Proxy               `json:"proxy"`
	// DenyPrefixes are more networks no answer may be in, such as Azure's public 168.63.129.16/32. Every pinned dial
	// checks them, the vendors' too, as it checks the box's own addresses and networks.
	DenyPrefixes []string `json:"deny_prefixes"`
	// UnsafeTestHosts answers these names with these loopback addresses, with no DNS and no public-address check: for
	// stand-in upstreams in tests. Never in production.
	UnsafeTestHosts map[string][]string `json:"unsafe_test_hosts"`
	// AdminListen is the admin socket, "unix:/path", which adds, revokes and lists sessions at run time, for callers
	// whose uid is in AdminUIDs. With it, listen and sessions may be empty.
	AdminListen string   `json:"admin_listen"`
	AdminUIDs   []uint32 `json:"admin_uids"`
	// SessionDir holds two sockets for each session the admin socket adds, <session_dir>/<name>/gw.sock and proxy.sock,
	// which take only that session's key, from peers whose uid is in RelayUIDs (#82).
	SessionDir string   `json:"session_dir"`
	RelayUIDs  []uint32 `json:"relay_uids"`
	// AuditMaxBytes caps one audit file, and AuditKeep counts the old files kept (#85). Both 0: no rotation.
	AuditMaxBytes int64 `json:"audit_max_bytes"`
	AuditKeep     int   `json:"audit_keep"`
	// MetricsListen serves Prometheus's text format on GET /metrics (#18), in listen's forms; none: no metrics.
	MetricsListen []string `json:"metrics_listen"`
}

// Upstream is one vendor.
type Upstream struct {
	BaseURL string `json:"base_url"`
	KeyEnv  string `json:"key_env"`
	KeyFile string `json:"key_file"`
}

// Session is one agent session: its name, its placeholder key, more canaries, and the name of its policy, if not the
// default.
type Session struct {
	Name     string   `json:"name"`
	Key      string   `json:"key"`
	Canaries []string `json:"canaries"`
	Policy   string   `json:"policy"`
}

// Policy is schema.Policy as written.
type Policy struct {
	ServerTools  []string                    `json:"server_tools"`
	URLImages    bool                        `json:"url_images"`
	URLDocuments bool                        `json:"url_documents"`
	MCPServers   bool                        `json:"mcp_servers"`
	Models       map[string]map[string]int64 `json:"models"`
	ExtraBetas   []string                    `json:"extra_betas"`
}

// Caps are the gateway's and the proxy's caps; a zero field takes its default.
type Caps struct {
	MaxBodyBytes    int64 `json:"max_body_bytes"`
	MaxReplyBytes   int64 `json:"max_reply_bytes"`
	MaxBodies       int   `json:"max_bodies"`
	BodyTimeoutSec  int   `json:"body_timeout_s"`
	MaxConns        int   `json:"max_conns"`        // per listener, model API and proxy each, and each session socket
	SessionRequests int   `json:"session_requests"` // in-flight model requests per session
	SessionConns    int   `json:"session_conns"`    // proxy tunnels per session
	ProxyIdleSec    int   `json:"proxy_idle_s"`
	// SessionSocketsConns caps the connections across every session socket together.
	SessionSocketsConns int `json:"session_sockets_conns"`
}

// Proxy is the CONNECT proxy's allowlist.
type Proxy struct {
	Allow []string `json:"allow"`
	// RequireSession: a CONNECT must carry a session key in Proxy-Authorization. Default true.
	RequireSession *bool `json:"require_session"`
	// NAT64Prefixes are the network's own NAT64 prefixes, such as "2001:db8:64::/96": an answer under one is public
	// only if the IPv4 address it carries is. The gateway's own dials use the same check.
	NAT64Prefixes []string `json:"nat64_prefixes"`
}

// Listener is one parsed listen address.
type Listener struct {
	Network, Addr string // "unix" and a path, or "tcp" and a loopback address:port
}

// Config is a checked File, with the keys loaded.
type Config struct {
	Listen, ProxyListen []Listener
	MetricsListen       []Listener // none: no metrics
	SocketMode          os.FileMode
	AuditLog            string
	AuditMaxBytes       int64 // 0: the log never rotates; hello lists deny_bounds only when it does, with session_dir
	AuditKeep           int
	Upstreams           map[string]gateway.Upstream
	Sessions            *session.Store
	Policy              *schema.Policy            // the default
	Policies            map[string]*schema.Policy // by name, for the sessions that name one, and the admin socket's adds
	Caps                gateway.Caps
	MaxConns            int
	ProxyAllow          []egress.Entry
	RequireSession      bool
	NAT64               []netip.Prefix
	Deny                []netip.Prefix
	ProxyIdle           time.Duration
	TestHosts           map[string][]netip.Addr
	AdminListen         string // the admin socket's path, or "" for none
	AdminUIDs           []uint32
	SessionDir          string // the session sockets' directory, or "" for none
	RelayUIDs           []uint32
	SocketsConns        int // the cap across every session socket
	Warnings            []string
	Path                string // the file Load read, which a reload reads again (#17); "" from Parse
}

// reloads are the fields a reload applies (#17); every other field takes a restart, and a reload that changes one is
// refused whole. A field added to Config is in the second group unless it is named here.
var reloads = []string{"Sessions", "Policy", "Caps", "ProxyAllow", "ProxyIdle", "Warnings"}

// Reloadable is nil if n, the config file read again, differs from c only in what a reload applies: the sessions, the
// policy each names (#16), their caps, the default policy, the proxy allowlist, and the caps other than max_conns and
// session_sockets_conns, which size the listeners' connection slots. policies takes a restart: a session the admin
// socket added keeps the policy it was added with. Otherwise it names the first field n changes, never its value.
func (c *Config) Reloadable(n *Config) error {
	a, b := reflect.ValueOf(c).Elem(), reflect.ValueOf(n).Elem()
	for i := range a.NumField() {
		f := a.Type().Field(i)
		if !slices.Contains(reloads, f.Name) && !reflect.DeepEqual(a.Field(i).Interface(), b.Field(i).Interface()) {
			return fmt.Errorf("config: %s: a reload can't change it; restart instead", f.Name)
		}
	}
	return nil
}

// maxSessionDir keeps <session_dir>/<name>/proxy.sock, with a name of 48 bytes, within a Unix socket's path on macOS:
// 103 bytes (104 with its NUL). Linux allows 107.
const maxSessionDir = 103 - len("/") - 48 - len("/proxy.sock")

// DefaultBase are the vendors' API base URLs.
var DefaultBase = map[string]string{"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com"}

// VendorHosts are the vendors' API hosts, which the proxy refuses.
var VendorHosts = []string{"api.anthropic.com", "api.openai.com"}

// Load reads and checks the file at path. getenv reads an upstream's key_env (os.Getenv in production).
func Load(path string, getenv func(string) string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b, getenv)
	if err == nil {
		c.Path = path
	}
	return c, err
}

// Parse checks a config file's bytes.
func Parse(b []byte, getenv func(string) string) (*Config, error) {
	var f File
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if d.More() {
		return nil, errors.New("config: trailing data after the JSON object")
	}
	c := &Config{Upstreams: map[string]gateway.Upstream{}, TestHosts: map[string][]netip.Addr{}}
	var err error
	seen := map[Listener]bool{} // the admin socket's too: it binds after the others, and none binds twice (#65)
	if f.AdminListen != "" {
		l, err := listeners("admin_listen", []string{f.AdminListen}, seen)
		if err != nil {
			return nil, err
		}
		if l[0].Network != "unix" {
			return nil, fmt.Errorf("config: admin_listen: %q: want unix:/path: the admin socket checks its peer's uid, which only a Unix socket has", f.AdminListen)
		}
		if len(f.AdminUIDs) == 0 { // no default uid: a missing list fails closed
			return nil, errors.New("config: admin_uids: at least one uid is required with admin_listen")
		}
		c.AdminListen, c.AdminUIDs = l[0].Addr, f.AdminUIDs
	}
	switch p := f.SessionDir; {
	case p == "" && len(f.RelayUIDs) > 0:
		return nil, errors.New("config: relay_uids: only with session_dir")
	case p == "":
	case c.AdminListen == "":
		return nil, errors.New("config: session_dir: needs admin_listen: only a session added there gets sockets")
	case !filepath.IsAbs(p) || filepath.Clean(p) != p:
		return nil, fmt.Errorf("config: session_dir: %q: want a clean absolute path", p)
	case len(p) > maxSessionDir:
		return nil, fmt.Errorf("config: session_dir: %q: at most %d bytes, so <session_dir>/<name>/proxy.sock fits a Unix socket path", p, maxSessionDir)
	case len(f.RelayUIDs) == 0: // no default uid: a missing list fails closed
		return nil, errors.New("config: relay_uids: at least one uid is required with session_dir")
	default:
		c.SessionDir, c.RelayUIDs = p, f.RelayUIDs
	}
	if len(f.Listen) == 0 && c.AdminListen == "" {
		return nil, errors.New("config: listen: at least one listener is required")
	}
	if c.Listen, err = listeners("listen", f.Listen, seen); err != nil {
		return nil, err
	}
	if c.ProxyListen, err = listeners("proxy_listen", f.ProxyListen, seen); err != nil {
		return nil, err
	}
	if c.MetricsListen, err = listeners("metrics_listen", f.MetricsListen, seen); err != nil {
		return nil, err
	}
	if c.SessionDir != "" && len(c.Listen)+len(c.ProxyListen) > 0 {
		c.Warnings = append(c.Warnings, "session_dir with listen or proxy_listen: a session added over the admin socket is also taken on those listeners, by its key alone")
	}
	c.SocketMode = 0o600
	if f.SocketMode != "" {
		m, err := strconv.ParseUint(f.SocketMode, 8, 32)
		if err != nil || m&^0o777 != 0 || m&0o007 != 0 {
			return nil, fmt.Errorf("config: socket_mode %q: want octal like 0600 or 0660, never open to others", f.SocketMode)
		}
		if m&0o200 == 0 || m&0o070 != 0 && m&0o020 == 0 { // a connect needs write permission on the socket
			return nil, fmt.Errorf("config: socket_mode %q: a client needs write permission to connect: the owner's, and the group's with any group bit", f.SocketMode)
		}
		c.SocketMode = os.FileMode(m)
	}
	if f.AuditLog == "" {
		return nil, errors.New("config: audit_log is required")
	}
	c.AuditLog = f.AuditLog
	// Below 1 MiB, a rotation every few records renames every old file under the audit log's lock, which every request
	// waits on; 1 GiB is the byte caps' most.
	if m := f.AuditMaxBytes; m != 0 && (m < 1<<20 || m > 1<<30) {
		return nil, fmt.Errorf("config: audit_max_bytes: %d: want 0 (no rotation) or %d to %d", m, 1<<20, 1<<30)
	}
	if k := f.AuditKeep; k < 0 || k > 1000 || (k == 0) != (f.AuditMaxBytes == 0) {
		return nil, fmt.Errorf("config: audit_keep: %d: want 1 to 1000 with audit_max_bytes, and 0 without", k)
	}
	c.AuditMaxBytes, c.AuditKeep = f.AuditMaxBytes, f.AuditKeep
	for h, as := range f.UnsafeTestHosts {
		if _, err := egress.ParseEntry(h + ":1"); err != nil {
			return nil, fmt.Errorf("config: unsafe_test_hosts: %q is no host name", h)
		}
		for _, a := range as {
			ip, err := netip.ParseAddr(a)
			if err != nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("config: unsafe_test_hosts: %s: %q is not a loopback address", h, a)
			}
			c.TestHosts[h] = append(c.TestHosts[h], ip)
		}
		c.Warnings = append(c.Warnings, "unsafe_test_hosts: "+h+" resolves to loopback with no check; never use this in production")
	}
	var secrets []string
	for v, u := range f.Upstreams {
		base, ok := DefaultBase[v]
		if !ok {
			return nil, fmt.Errorf("config: upstreams: %q: only anthropic and openai", v)
		}
		if u.BaseURL != "" {
			base = u.BaseURL
		}
		bu, err := url.Parse(base)
		if err != nil || bu.Hostname() == "" || bu.User != nil || bu.RawQuery != "" || bu.Fragment != "" {
			return nil, fmt.Errorf("config: upstreams.%s.base_url %q: want scheme://host[:port][/path]", v, base)
		}
		if _, err := netip.ParseAddr(bu.Hostname()); err == nil {
			return nil, fmt.Errorf("config: upstreams.%s.base_url %q: the host is an IP address; the gateway dials only names, whose every answer it checks", v, base)
		}
		// proxy.allow's host rule, so the name dialed is the one checked: net/http maps a non-ASCII host to ASCII first,
		// fullwidth digits to an IP literal, and "." asks DNS for the root. A final dot roots a name; the dialer keeps it.
		if _, err := egress.ParseEntry(strings.TrimSuffix(bu.Hostname(), ".") + ":1"); err != nil {
			return nil, fmt.Errorf("config: upstreams.%s.base_url %q: want a host name of two labels or more, in ASCII letters, digits and hyphens (an IDN in its xn-- form)", v, base)
		}
		_, test := c.TestHosts[bu.Hostname()]
		if bu.Scheme != "https" && !(bu.Scheme == "http" && test) {
			return nil, fmt.Errorf("config: upstreams.%s.base_url: https only (plain http only for an unsafe_test_hosts name)", v)
		}
		key, err := loadKey(v, u, getenv)
		if err != nil {
			return nil, err
		}
		if key == "" {
			c.Warnings = append(c.Warnings, "upstreams."+v+": no key set; its requests are refused")
		}
		secrets = append(secrets, key)
		c.Upstreams[v] = gateway.Upstream{Base: bu, Key: key}
	}
	if len(f.Sessions) == 0 && c.AdminListen == "" {
		return nil, errors.New("config: sessions: at least one session is required")
	}
	cp := f.Caps
	// Each cap is checked before it is used, so none wraps: the gateway adds 1 to a byte cap, and seconds become
	// nanoseconds in a time.Duration. A count past 1<<20 is more files than Linux lets a process hold open by default
	// (nr_open), and a day is longer than any body or idle tunnel should take.
	for _, k := range []struct {
		name    string
		v, most int64
	}{
		{"max_body_bytes", cp.MaxBodyBytes, 1 << 30}, {"max_reply_bytes", cp.MaxReplyBytes, 1 << 30},
		{"max_bodies", int64(cp.MaxBodies), 1 << 20}, {"body_timeout_s", int64(cp.BodyTimeoutSec), 86400},
		{"max_conns", int64(cp.MaxConns), 1 << 20}, {"session_requests", int64(cp.SessionRequests), 1 << 20},
		{"session_conns", int64(cp.SessionConns), 1 << 20}, {"proxy_idle_s", int64(cp.ProxyIdleSec), 86400},
		{"session_sockets_conns", int64(cp.SessionSocketsConns), 1 << 20},
	} {
		if k.v < 0 || k.v > k.most {
			return nil, fmt.Errorf("config: caps.%s: %d: want 0 (the default) to %d", k.name, k.v, k.most)
		}
	}
	caps := gateway.DefaultCaps
	set64(&caps.MaxBody, cp.MaxBodyBytes)
	set64(&caps.MaxReply, cp.MaxReplyBytes)
	setInt(&caps.MaxBodies, cp.MaxBodies)
	if cp.BodyTimeoutSec > 0 {
		caps.BodyTimeout = time.Duration(cp.BodyTimeoutSec) * time.Second
	}
	c.Caps = caps
	c.MaxConns, c.ProxyIdle, c.SocketsConns = 64, 5*time.Minute, 512 // 512: warmpool's relay's total
	setInt(&c.MaxConns, cp.MaxConns)
	setInt(&c.SocketsConns, cp.SessionSocketsConns)
	if cp.ProxyIdleSec > 0 {
		c.ProxyIdle = time.Duration(cp.ProxyIdleSec) * time.Second
	}
	reqs, conns := 8, 32
	setInt(&reqs, cp.SessionRequests)
	setInt(&conns, cp.SessionConns)
	if c.Policy, err = policy("policy", f.Policy, c.Upstreams); err != nil {
		return nil, err
	}
	c.Policies = map[string]*schema.Policy{}
	for _, n := range slices.Sorted(maps.Keys(f.Policies)) {
		if n == "" { // "" is the default's, for a session that names none
			return nil, errors.New("config: policies: each policy needs a name")
		}
		if c.Policies[n], err = policy("policies."+n, f.Policies[n], c.Upstreams); err != nil {
			return nil, err
		}
	}
	var ss []session.Session
	for _, s := range f.Sessions {
		p := c.Policies[s.Policy]
		if s.Policy != "" && p == nil {
			return nil, fmt.Errorf("config: sessions: session %s: policy %q is not in policies", s.Name, s.Policy)
		}
		ss = append(ss, session.Session{Name: s.Name, Key: s.Key, Canaries: s.Canaries, Policy: p})
	}
	if c.Sessions, err = session.NewStore(ss, reqs, conns); err != nil {
		return nil, fmt.Errorf("config: sessions: %w", err)
	}
	for _, s := range ss { // an added session's values get the same check in Store.Add
		for _, k := range secrets {
			if k != "" && slices.Contains(s.Secrets(), k) {
				return nil, fmt.Errorf("config: session %s: a real upstream key used as a session value", s.Name)
			}
		}
	}
	for _, a := range f.Proxy.Allow {
		e, err := egress.ParseEntry(a)
		if err != nil {
			return nil, fmt.Errorf("config: proxy.allow: %v", err)
		}
		if slices.Contains(VendorHosts, e.Host) {
			return nil, fmt.Errorf("config: proxy.allow: %s: the vendors' APIs go through the gateway, never the proxy", e)
		}
		c.ProxyAllow = append(c.ProxyAllow, e)
	}
	for _, s := range f.Proxy.NAT64Prefixes {
		p, err := egress.ParseNAT64(s)
		if err != nil {
			return nil, fmt.Errorf("config: proxy.nat64_prefixes: %v", err)
		}
		c.NAT64 = append(c.NAT64, p)
	}
	for _, s := range f.DenyPrefixes {
		p, err := egress.ParseDeny(s)
		if err != nil {
			return nil, fmt.Errorf("config: deny_prefixes: %v", err)
		}
		c.Deny = append(c.Deny, p)
	}
	c.RequireSession = f.Proxy.RequireSession == nil || *f.Proxy.RequireSession
	if len(c.ProxyListen) > 0 && !c.RequireSession {
		c.Warnings = append(c.Warnings, "proxy.require_session is false: any local process may use the proxy")
	}
	return c, nil
}

// policy checks one policy as written, the default or a named one: field is where it sits, for its errors. A policy
// is whole: a named one takes nothing from the default.
func policy(field string, p Policy, ups map[string]gateway.Upstream) (*schema.Policy, error) {
	for _, t := range p.ServerTools {
		if !slices.Contains(schema.Families, t) {
			return nil, fmt.Errorf("config: %s.server_tools: %q: want one of %s", field, t, strings.Join(schema.Families, ", "))
		}
	}
	named := 0
	for v, ms := range p.Models {
		if _, ok := DefaultBase[v]; !ok {
			return nil, fmt.Errorf("config: %s.models: %q: only anthropic and openai", field, v)
		}
		for m, n := range ms {
			if n < 1 {
				return nil, fmt.Errorf("config: %s.models.%s.%s: max output tokens must be at least 1", field, v, m)
			}
		}
		if _, ok := ups[v]; ok { // a vendor with no upstream gets 502 upstream_key whatever its models
			named += len(ms)
		}
	}
	if p.Models != nil && named == 0 { // {} replaces the built-in list with nothing: every request is refused
		return nil, fmt.Errorf("config: %s.models: it names no model of a vendor in upstreams, so every request would be refused; leave it out for the built-in list", field)
	}
	return &schema.Policy{ServerTools: p.ServerTools, URLImages: p.URLImages, URLDocuments: p.URLDocuments,
		MCPServers: p.MCPServers, Models: p.Models, ExtraBetas: p.ExtraBetas}, nil
}

func set64(dst *int64, v int64) {
	if v > 0 {
		*dst = v
	}
}

func setInt(dst *int, v int) {
	if v > 0 {
		*dst = v
	}
}

// loadKey reads an upstream's key from key_env or key_file (exactly one), trimmed of surrounding whitespace.
func loadKey(v string, u Upstream, getenv func(string) string) (string, error) {
	var key string
	switch {
	case u.KeyEnv != "" && u.KeyFile != "":
		return "", fmt.Errorf("config: upstreams.%s: key_env or key_file, not both", v)
	case u.KeyEnv != "":
		key = getenv(u.KeyEnv)
	case u.KeyFile != "":
		b, err := os.ReadFile(u.KeyFile)
		if err != nil {
			return "", fmt.Errorf("config: upstreams.%s.key_file: %w", v, err)
		}
		key = string(b)
	default:
		return "", fmt.Errorf("config: upstreams.%s: key_env or key_file is required", v)
	}
	key = strings.TrimSpace(key)
	for _, r := range key {
		if r <= ' ' || r > '~' {
			return "", fmt.Errorf("config: upstreams.%s: the key holds a byte outside printable ASCII", v)
		}
	}
	return key, nil
}

// listeners parses listen addresses: "unix:<path>" or a loopback IP literal with a port. A host name (even
// localhost) is refused: what it resolves to is not this file's to say. Each comes out in the form serve binds: a path
// as written, since the kernel follows a symlink before it applies "..", and an address unmapped with no zone. One
// already in seen, from either list or admin_listen, is refused: it could not bind twice (#65). A path is compared
// with only "//" and "/./" read as "/", which name the same file whatever the links.
func listeners(field string, as []string, seen map[Listener]bool) ([]Listener, error) {
	var out []Listener
	for _, a := range as {
		var l, key Listener
		ephemeral := false // port 0: each such listener gets a port of its own, so it is never a repeat
		if p, ok := strings.CutPrefix(a, "unix:"); ok {
			if p == "" || !strings.HasPrefix(p, "/") {
				return nil, fmt.Errorf("config: %s: %q: a Unix socket needs an absolute path", field, a)
			}
			if strings.IndexByte(p, 0) >= 0 { // a bind reads the path only up to a NUL, so it would bind another file
				return nil, fmt.Errorf("config: %s: %q: a Unix socket path holds no NUL byte", field, a)
			}
			// a bind puts the path and a NUL in sun_path: 104 bytes on macOS, 108 on Linux
			if most := len(syscall.RawSockaddrUnix{}.Path) - 1; len(p) > most {
				return nil, fmt.Errorf("config: %s: %q: a Unix socket path is at most %d bytes here, and this one is %d", field, a, most, len(p))
			}
			l, key = Listener{"unix", p}, Listener{"unix", p}
			for strings.Contains(key.Addr, "//") || strings.Contains(key.Addr, "/./") {
				key.Addr = strings.ReplaceAll(strings.ReplaceAll(key.Addr, "//", "/"), "/./", "/")
			}
		} else {
			ap, err := netip.ParseAddrPort(a)
			if err != nil || !ap.Addr().IsLoopback() {
				return nil, fmt.Errorf("config: %s: %q: want unix:/path or a loopback address:port such as 127.0.0.1:18120", field, a)
			}
			l, ephemeral = Listener{"tcp", netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()).String()}, ap.Port() == 0
			key = l
		}
		if seen[key] && !ephemeral {
			return nil, fmt.Errorf("config: %s: %q: %s is already a listener", field, a, key.Addr)
		}
		seen[key] = true
		out = append(out, l)
	}
	return out, nil
}
