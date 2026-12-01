package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/session"
)

func TestCheckAddr(t *testing.T) {
	for a, want := range map[string]string{
		"93.184.216.34": "", "2606:2800:220:1::1": "", "1.1.1.1": "",
		"127.0.0.1": "private4", "10.1.2.3": "private4", "169.254.169.254": "private4", "100.64.0.1": "private4",
		"192.168.1.1": "private4", "0.0.0.0": "private4", "224.0.0.1": "private4", "255.255.255.255": "private4",
		"::1": "private6", "fe80::1": "private6", "fd00::1": "private6", "::ffff:127.0.0.1": "private6", "ff02::1": "private6",
		"64:ff9b::7f00:1": "nat64_private", "64:ff9b::5db8:d822": "", "2002:7f00:1::": "6to4_private", "2002:5db8:d822::": "",
	} {
		if got := CheckAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %q, want %q", a, got, want)
		}
	}
	if CheckAddr(netip.MustParseAddr("fe80::1%eth0")) != "zoned" {
		t.Error("a zoned address passed")
	}
}

// TestCheckAddrIPv6Reserved: an IPv6 address is public only in 2000::/3 and outside the special-purpose ranges, or
// under a NAT64 prefix with a public IPv4 address in it (#50).
func TestCheckAddrIPv6Reserved(t *testing.T) {
	// a network's own NAT64 prefix, as proxy.nat64_prefixes names it. The addresses under one carry 169.254.169.254
	// (a9fe:a9fe) or 93.184.216.34 (5db8:d822), placed as RFC 6052 2.2 says, with bits 64-71 skipped.
	own := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	for _, k := range []struct {
		addr  string
		nat64 []netip.Prefix
		want  string
	}{
		{"::169.254.169.254", nil, "not_global6"}, // IPv4-compatible, ::/96 (deprecated)
		{"::127.0.0.1", nil, "not_global6"},
		{"::93.184.216.34", nil, "not_global6"},    // even with a public IPv4 address in it
		{"::ffff:0:127.0.0.1", nil, "not_global6"}, // IPv4-translated, ::ffff:0:0:0/96
		{"100:0:0:1::1", nil, "not_global6"},       // past 100::/64
		{"1::1", nil, "not_global6"},
		{"e000::1", nil, "not_global6"},
		{"2a00:1:64::a9fe:a9fe", nil, ""}, // it looks global: only its network knows the prefix is NAT64
		{"2a00:1:64::a9fe:a9fe", own("2a00:1:64::/96"), "nat64_private"},
		{"2a00:1:64::5db8:d822", own("2a00:1:64::/96"), ""},
		{"2a00:1:64:0:a9:fea9:fe00:0", own("2a00:1:64::/64"), "nat64_private"},
		{"2a00:1:64:5db8:d8:2200::", own("2a00:1:64::/48"), ""},
		{"2a00:1:a9:fea9:fe::", own("2a00:1::/40"), "nat64_private"},
		{"2a00:1:a9fe:a9fe::", own("2a00:1::/32"), "nat64_private"},
		{"fd00:64::a9fe:a9fe", own("fd00:64::/96"), "nat64_private"},
		{"fd00:64::5db8:d822", own("fd00:64::/96"), ""}, // a unique-local prefix of the network's own reaches the internet
		{"fd00:64::5db8:d822", nil, "private6"},
		{"64:ff9b::a9fe:a9fe", own("2a00:1:64::/96"), "nat64_private"}, // the well-known prefix still counts
	} {
		got := CheckAddr(netip.MustParseAddr(k.addr), k.nat64...)
		under := "no prefix of its own"
		if len(k.nat64) > 0 {
			under = "under " + k.nat64[0].String()
		}
		t.Logf("%-28s %-21s %q", k.addr, under, got)
		if got != k.want {
			t.Errorf("%s under %v: %q, want %q", k.addr, k.nat64, got, k.want)
		}
	}
	for _, s := range []string{"2a00:1:64::/96", "2a00:1::/32", "fd00:64::/56"} {
		if _, err := ParseNAT64(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"2a00:1:64::/33", "2a00:1:64::/128", "10.0.0.0/8", "::ffff:0:0/96", "2a00:1:64::1/96", "fe80::%eth0/64", "x"} {
		if p, err := ParseNAT64(s); err == nil {
			t.Errorf("%s: accepted as %v", s, p)
		}
	}
}

func TestParseEntry(t *testing.T) {
	for in, want := range map[string]string{"registry.npmjs.org:443": "registry.npmjs.org:443", "PyPI.org:443": "pypi.org:443",
		"a-b.c.example:8443": "a-b.c.example:8443"} {
		e, err := ParseEntry(in)
		if err != nil || e.String() != want {
			t.Errorf("%s: %v %v", in, e, err)
		}
	}
	for _, bad := range []string{"", "pypi.org", "localhost:443", "1.2.3.4:443", "[::1]:443", "pypi.org:0", "pypi.org:065",
		"pypi.org:70000", "*.pypi.org:443", "pypi.org.:443", "py_pi.org:443", "-a.org:443", "xn--bcher-kva.example:443x", "bücher.example:443",
		"0x7f.1:443", strings.Repeat("a", 64) + ".org:443"} {
		if e, err := ParseEntry(bad); err == nil {
			t.Errorf("%q: accepted as %v", bad, e)
		}
	}
}

// resolver answers from a map, by the name with its final dot cut; a missing name is NXDOMAIN, "fail.example" a
// resolver error.
type resolver map[string][]string

func (r resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "fail.example" {
		return nil, errors.New("server misbehaving")
	}
	as, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var out []netip.Addr
	for _, a := range as {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

var names = resolver{
	"pub.example":    {"93.184.216.34", "::ffff:93.184.216.35", "93.184.216.34"},
	"mixed.example":  {"93.184.216.34", "10.0.0.1"},
	"rebind.example": {"127.0.0.1"},
	"meta.example":   {"169.254.169.254"},
	"empty.example":  {},
	"two.example":    {"93.184.216.1", "93.184.216.2"},
	"kelvin.example": {"93.184.216.34"},
	"nat64.example":  {"2a00:1:64::5db8:d822", "2a00:1:64::a9fe:a9fe"},
	"own4.example":   {"93.184.215.99"}, // one of box's addresses
}

// box is the interface list every test's Dialer reads (own: boxAddrs), never this machine's: a public IPv4 address in
// its /24, a public IPv6 address in its /64, a DHCPv6 /128, loopback and link-local.
var box = prefixes([]string{"93.184.215.99/24", "2600:ffff:200::abcd/64", "2600:ffff:300::5/128", "127.0.0.1/8", "::1/128",
	"fe80::1/64"})

func boxAddrs() ([]netip.Prefix, error) { return box, nil }

func TestAddrs(t *testing.T) {
	d := &Dialer{Resolver: names, Fixed: map[string][]netip.Addr{"stand-in.test": {netip.MustParseAddr("127.0.0.1")}}, own: boxAddrs}
	as, err := d.Addrs(context.Background(), "pub.example")
	if err != nil || len(as) != 2 || as[0].String() != "93.184.216.34" || as[1].String() != "93.184.216.35" {
		t.Fatalf("pub: %v %v (want the answers unmapped and deduplicated, in order)", as, err)
	}
	for host, reason := range map[string]string{"mixed.example": NonPublic, "rebind.example": NonPublic, "meta.example": NonPublic,
		"none.example": NoSuchName, "empty.example": NoSuchName, "fail.example": Unresolved, "127.0.0.1": NonPublic, "::1": NonPublic} {
		_, err := d.Addrs(context.Background(), host)
		var rf *Refused
		if !errors.As(err, &rf) || rf.Reason != reason {
			t.Errorf("%s: %v, want %s", host, err, reason)
		}
	}
	if as, err := d.Addrs(context.Background(), "stand-in.test"); err != nil || as[0].String() != "127.0.0.1" {
		t.Errorf("a fixed name: %v %v", as, err)
	}
	// under the network's own NAT64 prefix, an answer that carries 169.254.169.254 refuses the whole name (#50)
	d.NAT64 = []netip.Prefix{netip.MustParsePrefix("2a00:1:64::/96")}
	var rf *Refused
	if as, err := d.Addrs(context.Background(), "nat64.example"); !errors.As(err, &rf) || rf.Reason != NonPublic {
		t.Errorf("an answer under nat64_prefixes that carries 169.254.169.254: %v %v", as, err)
	}
}

// searchResolver resolves as Go's own resolver does with a resolv.conf search list (net's dnsConfig.nameList): a name
// that ends in a dot is tried alone. Any other is tried under each search domain too: after the name itself if it has
// at least ndots dots, before it if not. The first name with an answer wins. zone holds rooted names, and "*.<domain>."
// answers for any name under the domain. It records the names it is asked for, and the names it tries.
type searchResolver struct {
	search       []string
	ndots        int
	zone         map[string]string
	asked, tried []string
}

func (r *searchResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.asked = append(r.asked, host)
	names := []string{host}
	if !strings.HasSuffix(host, ".") {
		names = nil
		for _, s := range r.search {
			names = append(names, host+"."+s+".")
		}
		if strings.Count(host, ".") >= r.ndots {
			names = append([]string{host + "."}, names...)
		} else {
			names = append(names, host+".")
		}
	}
	for _, n := range names {
		r.tried = append(r.tried, n)
		if a, ok := r.zone[n]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		for k, a := range r.zone {
			if domain, ok := strings.CutPrefix(k, "*"); ok && strings.HasSuffix(n, domain) {
				return []netip.Addr{netip.MustParseAddr(a)}, nil
			}
		}
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// TestRootedLookup: Addrs asks the resolver for the name rooted, with a final dot, so no resolv.conf search domain
// answers for it (#64). Unrooted, the resolver tries <name>.<search domain> too: after the name with the default
// ndots:1, so a name that does not exist resolves under a search domain's wildcard, and before it with ndots:5 (the
// Kubernetes default), so the wildcard answers even for a name that exists, and a private one refuses it.
func TestRootedLookup(t *testing.T) {
	zone := map[string]string{"pub.example.": "93.184.216.34", "*.corp.test.": "93.184.216.99", "*.lan.test.": "10.0.0.1"}
	for _, k := range []struct {
		host   string
		ndots  int
		search string
		want   string // the one address, or why the name is refused
	}{
		{"only-search.example", 1, "corp.test", NoSuchName}, // it exists only as only-search.example.corp.test
		{"pub.example", 5, "corp.test", "93.184.216.34"},    // not the wildcard's 93.184.216.99
		{"pub.example", 5, "lan.test", "93.184.216.34"},     // not non_public for the wildcard's 10.0.0.1
		{"pub.example.", 1, "corp.test", "93.184.216.34"},   // already rooted: asked as it is
	} {
		r := &searchResolver{search: []string{k.search}, ndots: k.ndots, zone: zone}
		as, err := (&Dialer{Resolver: r, own: boxAddrs}).Addrs(context.Background(), k.host)
		got := fmt.Sprint(as)
		var rf *Refused
		if errors.As(err, &rf) {
			got = rf.Reason
		} else if len(as) == 1 {
			got = as[0].String()
		}
		t.Logf("%-20s ndots:%d search %-9s asked %q, tried %q: %s", k.host, k.ndots, k.search, r.asked, r.tried, got)
		rooted := strings.TrimSuffix(k.host, ".") + "."
		if got != k.want || !slices.Equal(r.asked, []string{rooted}) || !slices.Equal(r.tried, []string{rooted}) {
			t.Errorf("%s with ndots:%d and search %s: %s, asked %q, tried %q; want %s, with only %q asked and tried",
				k.host, k.ndots, k.search, got, r.asked, r.tried, k.want, rooted)
		}
	}
	// a Fixed name is looked up as written, and never asked of the resolver
	r := &searchResolver{zone: zone}
	d := &Dialer{Resolver: r, Fixed: map[string][]netip.Addr{"stand-in.test": {netip.MustParseAddr("127.0.0.1")}}, own: boxAddrs}
	if as, err := d.Addrs(context.Background(), "stand-in.test"); err != nil || len(as) != 1 || len(r.asked) != 0 {
		t.Errorf("a fixed name: %v %v, asked %q", as, err, r.asked)
	}
}

// answers is one name for testAnswers: its answers, and the check that refuses it ("" if none does).
type answers struct {
	host string
	as   []string
	want string
}

// testAnswers resolves each row's name with d and a resolver of the rows, and logs the check that refused it.
func testAnswers(t *testing.T, d *Dialer, rows []answers) {
	t.Helper()
	r := resolver{}
	for _, k := range rows {
		r[k.host] = k.as
	}
	d.Resolver = r
	for _, k := range rows {
		as, err := d.Addrs(context.Background(), k.host)
		var rf *Refused
		got := ""
		switch {
		case errors.As(err, &rf) && rf.Reason == NonPublic && rf.Err != nil: // "<host> answered <addr> (<check>)"
			_, got, _ = strings.Cut(strings.TrimSuffix(rf.Err.Error(), ")"), " (")
		case err != nil:
			got = err.Error()
		}
		t.Logf("%-14s %-30s %q", k.host, strings.Join(k.as, " "), got)
		if got != k.want || k.want == "" && len(as) != len(k.as) {
			t.Errorf("%s answering %v: %q %v, want %q", k.host, k.as, got, as, k.want)
		}
	}
}

// TestAddrsOwn: an answer that is one of the box's addresses, or in the network of one of its global ones, refuses the
// whole name, and so does an answer that carries such an IPv4 address under NAT64 or 6to4 (#83). An IPv6 network
// counts as at least its /64. The box's interfaces are read at each lookup, after the name resolves: if they cannot
// be, the name is refused.
func TestAddrsOwn(t *testing.T) {
	d := &Dialer{NAT64: []netip.Prefix{netip.MustParsePrefix("2a00:1:64::/96")}, own: boxAddrs,
		Fixed: map[string][]netip.Addr{"stand-in.test": {netip.MustParseAddr("127.0.0.1")}}}
	testAnswers(t, d, []answers{
		{"addr4.example", []string{"93.184.215.99"}, "own_address"},
		{"mapped.example", []string{"::ffff:93.184.215.99"}, "own_address"},
		{"addr6.example", []string{"2600:ffff:200::abcd"}, "own_address"},
		{"lan4.example", []string{"93.184.215.7"}, "own_prefix"},
		{"lan6.example", []string{"2600:ffff:200::99"}, "own_prefix"},
		{"dhcp6.example", []string{"2600:ffff:300::77"}, "own_prefix"}, // the /64 of the box's /128
		{"nat64.example", []string{"64:ff9b::5db8:d763"}, "wraps 93.184.215.99 own_address"},
		{"own64.example", []string{"2a00:1:64::5db8:d763"}, "wraps 93.184.215.99 own_address"},
		{"6to4.example", []string{"2002:5db8:d707::1"}, "wraps 93.184.215.7 own_prefix"},
		{"mixed.example", []string{"93.184.216.34", "93.184.215.7"}, "own_prefix"}, // one own answer refuses the name
		{"pub.example", []string{"93.184.216.34"}, ""},
		{"next6.example", []string{"2600:ffff:201::99"}, ""}, // outside each of the box's /64s
	})
	// a fixed name gets no check, though loopback is the box's own
	if as, err := d.Addrs(context.Background(), "stand-in.test"); err != nil || len(as) != 1 || as[0].String() != "127.0.0.1" {
		t.Errorf("a fixed name: %v %v", as, err)
	}
	// with no interface list, a name that resolves is refused; a fixed name, an IP literal and NXDOMAIN read none
	d.own = func() ([]netip.Prefix, error) { return nil, errors.New("netlink: permission denied") }
	for _, k := range [][2]string{{"pub.example", Unresolved}, {"none.example", NoSuchName}, {"stand-in.test", ""},
		{"93.184.215.99", NonPublic}} {
		as, err := d.Addrs(context.Background(), k[0])
		var rf *Refused
		got := ""
		if errors.As(err, &rf) {
			got = rf.Reason
		}
		t.Logf("no interface list: %-14s %v %v", k[0], as, err)
		if got != k[1] || k[1] == "" && err != nil {
			t.Errorf("no interface list: %s: %v %v, want %q", k[0], as, err, k[1])
		}
	}
}

// TestAddrsDeny: an answer in deny_prefixes refuses the whole name, and so does an answer that carries such an IPv4
// address under NAT64 or 6to4 (#83). ParseDeny takes an IPv4 or IPv6 prefix of any length with no bit set past it,
// and refuses an IPv4-mapped one, which no answer could match: answers are checked unmapped.
func TestAddrsDeny(t *testing.T) {
	d := &Dialer{Deny: prefixes([]string{"168.63.129.16/32", "2a00:1:dead::/48"}), own: boxAddrs}
	testAnswers(t, d, []answers{
		{"wire.example", []string{"168.63.129.16"}, "deny_prefixes"},
		{"mapped.example", []string{"::ffff:168.63.129.16"}, "deny_prefixes"},
		{"dead.example", []string{"2a00:1:dead:1::1"}, "deny_prefixes"},
		{"nat64.example", []string{"64:ff9b::a83f:8110"}, "wraps 168.63.129.16 deny_prefixes"},
		{"6to4.example", []string{"2002:a83f:8110::1"}, "wraps 168.63.129.16 deny_prefixes"},
		{"next4.example", []string{"168.63.129.17"}, ""},
		{"next6.example", []string{"2a00:1:deaf::1"}, ""},
	})
	for _, s := range []string{"168.63.129.16/32", "2a00:1:dead::/48", "0.0.0.0/0"} {
		if p, err := ParseDeny(s); err != nil || p.String() != s {
			t.Errorf("%s: %v %v", s, p, err)
		}
	}
	for _, s := range []string{"::ffff:168.63.129.16/128", "168.63.129.16/24", "168.63.129.16", "fe80::%eth0/64", "x"} {
		if p, err := ParseDeny(s); err == nil {
			t.Errorf("%s: accepted as %v", s, p)
		}
	}
}

// TestOwnAddrs reads this machine's interface list, as Addrs does in production: it holds loopback's 127.0.0.1/8, and
// every entry is a valid prefix with IPv4 unmapped. It logs counts only, never an address.
func TestOwnAddrs(t *testing.T) {
	own, err := ownAddrs()
	if err != nil {
		t.Fatal(err)
	}
	n4 := 0
	for i, p := range own {
		if !p.IsValid() || p.Addr().Is4In6() {
			t.Errorf("entry %d of %d: valid %v, IPv4-mapped %v", i, len(own), p.IsValid(), p.Addr().Is4In6())
		}
		if p.Addr().Is4() {
			n4++
		}
	}
	t.Logf("%d interface addresses: %d IPv4, %d IPv6", len(own), n4, len(own)-n4)
	if !slices.Contains(own, netip.MustParsePrefix("127.0.0.1/8")) {
		t.Errorf("no 127.0.0.1/8 among the %d entries", len(own))
	}
}

// Dial tries the checked answers in order and dials only IP literals.
func TestDial(t *testing.T) {
	var tried []string
	d := &Dialer{Resolver: names, own: boxAddrs, dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		tried = append(tried, addr)
		if addr == "93.184.216.1:443" {
			return nil, syscall.ECONNREFUSED
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}
	c, err := d.Dial(context.Background(), "two.example", 443)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if strings.Join(tried, ",") != "93.184.216.1:443,93.184.216.2:443" {
		t.Fatalf("tried %v", tried)
	}
	d.dial = func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	var de *DialError
	if _, err := d.Dial(context.Background(), "two.example", 443); !errors.As(err, &de) || de.What != Reset {
		t.Fatalf("all refused: %v", err)
	}
	d.dial = func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.Dial(ctx, "pub.example", 443); !errors.As(err, &de) || de.What != Timeout {
		t.Fatalf("timeout: %v", err)
	}
	if _, err := d.DialContext(context.Background(), "udp", "pub.example:53"); err == nil {
		t.Fatal("udp dialed")
	}
	if _, err := d.DialContext(context.Background(), "tcp", "pub.example:x"); err == nil {
		t.Fatal("a bad port dialed")
	}
	var rf *Refused
	if _, err := d.DialContext(context.Background(), "tcp", "rebind.example:443"); !errors.As(err, &rf) {
		t.Fatalf("rebind: %v", err)
	}
}

// harness is a Proxy on a loopback listener whose dials all land on one echo server, whatever public address the check
// passed.
type harness struct {
	p    *Proxy
	addr string
	log  *lockedBuf
	key  string
	echo net.Listener
}

func newHarness(t testing.TB, mod func(*Proxy)) *harness {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	key := canary.Mint()
	st, _ := session.NewStore([]session.Session{{Name: "s1", Key: key}}, 4, 2)
	lb := &lockedBuf{}
	al := audit.New(lb)
	al.Forbid(key)
	d := &Dialer{Resolver: names, own: boxAddrs, dial: func(ctx context.Context, n, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "93.184.216.1:") {
			return nil, syscall.ECONNREFUSED
		}
		return new(net.Dialer).DialContext(ctx, n, echo.Addr().String())
	}}
	allow := []Entry{{"pub.example", 443}, {"mixed.example", 443}, {"none.example", 443}, {"two.example", 443}, {"api.anthropic.com", 443},
		{"own4.example", 443}}
	p := &Proxy{Allow: allow, Dialer: d, Sessions: st, RequireSession: true, Audit: al, MaxConns: 8, Idle: 2 * time.Second,
		Vendors: []string{"api.anthropic.com", "api.openai.com"}}
	if mod != nil {
		mod(p)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(ln)
	t.Cleanup(func() { ln.Close(); echo.Close() })
	return &harness{p: p, addr: ln.Addr().String(), log: lb, key: key, echo: echo}
}

// lockedBuf is the audit log's sink, read while the proxy writes.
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
func (l *lockedBuf) reset()         { l.mu.Lock(); defer l.mu.Unlock(); l.b.Reset() }

func basic(key string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("agent:"+key))
}

// hexLabels is key in hex, cut into DNS labels of 60 bytes: a host name a CONNECT may name, which the audit log reads
// as the key.
func hexLabels(key string) string {
	var labels []string
	for x := hex.EncodeToString([]byte(key)); x != ""; x = x[min(60, len(x)):] {
		labels = append(labels, x[:min(60, len(x))])
	}
	return strings.Join(labels, ".")
}

// connect sends one request head, and first in the same write, and returns the reply and the open conn.
func (h *harness) connect(t *testing.T, target, auth string, first ...byte) (*http.Response, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	head := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if auth != "" {
		head += "Proxy-Authorization: " + auth + "\r\n"
	}
	c.Write(append([]byte(head+"\r\n"), first...))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	return resp, c, br
}

func TestProxyRefusals(t *testing.T) {
	h := newHarness(t, nil)
	for _, c := range []struct {
		name, target, auth string
		status             int
		code               string
	}{
		{"no session", "pub.example:443", "", 407, "proxy_auth"},
		{"a wrong key", "pub.example:443", basic(canary.Mint()), 407, "proxy_auth"},
		{"an IP literal", "93.184.216.34:443", basic(h.key), 403, "not_allowlisted"},
		{"a loopback literal", "127.0.0.1:22", basic(h.key), 403, "not_allowlisted"},
		{"an LLM vendor, even if allowlisted", "api.anthropic.com:443", basic(h.key), 403, "llm_vendor"},
		{"not on the list", "evil.example:443", basic(h.key), 403, "not_allowlisted"},
		{"the session key in hex as the host", hexLabels(h.key) + ".example:443", basic(h.key), 403, "not_allowlisted"},
		{"a listed host on another port", "pub.example:80", basic(h.key), 403, "not_allowlisted"},
		{"a non-public answer", "mixed.example:443", basic(h.key), 403, "non_public"},
		{"the box's own address", "own4.example:443", basic(h.key), 403, "non_public"}, // #83
		{"no such name", "none.example:443", "Bearer " + h.key, 502, "resolve_failed"},
	} {
		resp, conn, br := h.connect(t, c.target, c.auth)
		b, _ := io.ReadAll(resp.Body)
		// serveConn closes the connection only after it gives back its slots: at EOF the next row finds them free
		if _, err := io.Copy(io.Discard, br); err != nil {
			t.Errorf("%s: %v, want EOF", c.name, err)
		}
		conn.Close()
		if resp.StatusCode != c.status || !strings.HasPrefix(resp.Header.Get("Agent-Gateway-Denial"), "code="+c.code) {
			t.Errorf("%s: %d %q, want %d %s", c.name, resp.StatusCode, resp.Header.Get("Agent-Gateway-Denial"), c.status, c.code)
		}
		if c.status == 407 && resp.Header.Get("Proxy-Authenticate") == "" {
			t.Errorf("%s: no Proxy-Authenticate", c.name)
		}
		var body struct {
			Error struct{ Code string }
		}
		if json.Unmarshal(b, &body) != nil || body.Error.Code != c.code {
			t.Errorf("%s: body code %q", c.name, body.Error.Code)
		}
	}
	// plain HTTP is not proxied
	c, _ := net.Dial("tcp", h.addr)
	c.Write([]byte("GET http://pub.example/ HTTP/1.1\r\nHost: pub.example\r\nProxy-Authorization: " + basic(h.key) + "\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 405 {
		t.Fatalf("plain GET: %v %v", resp, err)
	}
	c.Close()
	if strings.Contains(h.log.String(), h.key) {
		t.Fatalf("the audit log holds the session key: %s", h.log)
	}
	// a refused target is named only in its canonical, grammar-checked form, and the box's own address in no record. A
	// target that holds a key is named in none either: its record is written whole without it, never swapped for an
	// audit_redacted line with no session and no code
	if !strings.Contains(h.log.String(), `"entry":"evil.example:443"`) || strings.Contains(h.log.String(), "93.184.216.34") ||
		strings.Contains(h.log.String(), "93.184.215.99") || strings.Contains(h.log.String(), "audit_redacted") {
		t.Fatalf("audit entries: %s", h.log)
	}
	if n := strings.Count(h.log.String(), `"decision":"deny"`); n != 12 {
		t.Fatalf("%d deny records, want 12:\n%s", n, h.log)
	}
}

// A session's own proxy socket (#82) takes only its key, whatever RequireSession says. Another session's key or canary,
// live or in its tomb, a config session's too, gets 403 wrong_session and an alert record that names both sessions; its
// deny record has the socket and an empty session. Any other key, or none, gets 407 proxy_auth with
// Proxy-Authenticate. The shared listener still takes every live session's key.
func TestProxySessionSocket(t *testing.T) {
	for _, require := range []bool{true, false} {
		h := newHarness(t, func(p *Proxy) { p.RequireSession = require })
		ka, kb, db, kc := canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint()
		h.p.Audit.Forbid(ka, kb, db, kc) // as the admin socket does
		for _, s := range []session.Session{{Name: "wp-alpha", Key: ka}, {Name: "wp-bravo", Key: kb, Canaries: []string{db}},
			{Name: "wp-charlie", Key: kc}} {
			if added, err := h.p.Sessions.Add(s, 0); !added || err != nil {
				t.Fatalf("Add %s: %v %v", s.Name, added, err)
			}
		}
		if revoked, err := h.p.Sessions.Revoke("wp-charlie"); !revoked || err != nil {
			t.Fatalf("Revoke: %v %v", revoked, err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go h.p.ServeSession(ln, h.p.Sessions.Find(ka), nil, nil)
		hs := *h
		hs.addr = ln.Addr().String()
		type alert struct {
			Owner string
			Live  bool
		}
		var want []alert
		for _, c := range []struct {
			what, auth string
			status     int
			owner      alert
		}{
			{"its own key", basic(ka), 200, alert{}},
			{"a live session's key", basic(kb), 403, alert{"wp-bravo", true}},
			{"a live session's canary", "Bearer " + db, 403, alert{"wp-bravo", true}},
			{"a revoked session's key", basic(kc), 403, alert{"wp-charlie", false}},
			{"a config session's key", basic(h.key), 403, alert{"s1", true}},
			{"a minted key", basic(canary.Mint()), 407, alert{}},
			{"no key", "", 407, alert{}},
		} {
			resp, conn, _ := hs.connect(t, "pub.example:443", c.auth)
			conn.Close()
			code := map[int]string{403: "wrong_session", 407: "proxy_auth"}[c.status]
			var body struct {
				Error struct{ Code string }
			}
			json.NewDecoder(resp.Body).Decode(&body)
			if resp.StatusCode != c.status || body.Error.Code != code || code != "" && resp.Header.Get("Agent-Gateway-Denial") != "code="+code {
				t.Errorf("require_session %v, %s: %d %q, body code %q; want %d %s", require, c.what, resp.StatusCode,
					resp.Header.Get("Agent-Gateway-Denial"), body.Error.Code, c.status, code)
			}
			if c.status == 407 && resp.Header.Get("Proxy-Authenticate") == "" {
				t.Errorf("require_session %v, %s: no Proxy-Authenticate", require, c.what)
			}
			if c.status == 403 {
				want = append(want, c.owner)
			}
		}
		if resp, conn, _ := h.connect(t, "pub.example:443", basic(kb)); resp.StatusCode != 200 {
			t.Errorf("require_session %v: another session's key on the shared listener: %d, want 200", require, resp.StatusCode)
		} else {
			conn.Close()
		}
		var alerts []alert
		denies := map[string]int{}
		for _, ln := range strings.Split(strings.TrimSpace(h.log.String()), "\n") {
			var r struct {
				Type, Decision, Code, Reason, Where, Socket, Owner string
				Session                                            *string
				Live                                               bool
			}
			json.Unmarshal([]byte(ln), &r)
			switch {
			case r.Type == "alert":
				if r.Reason != "wrong_session" || r.Where != "proxy.sock" || r.Socket != "wp-alpha" || r.Session != nil {
					t.Errorf("require_session %v: an alert record: %s", require, ln)
				}
				alerts = append(alerts, alert{r.Owner, r.Live})
			case r.Type == "connect" && r.Decision == "deny" && r.Socket != "":
				// a refusal of the key on the socket has no session, and a later one has the socket's own (#97)
				keyed := r.Code != "wrong_session" && r.Code != "proxy_auth"
				if r.Socket != "wp-alpha" || r.Session == nil || (*r.Session == "wp-alpha") != keyed {
					t.Errorf("require_session %v: a deny record on the socket: %s", require, ln)
				}
				denies[r.Code]++
			}
		}
		if !slices.Equal(alerts, want) || denies["wrong_session"] != len(want) || denies["proxy_auth"] != 2 {
			t.Errorf("require_session %v: alerts %v, want %v; deny records on the socket %v, want %d wrong_session and 2 proxy_auth",
				require, alerts, want, denies, len(want))
		}
		for _, k := range []string{ka, kb, db, kc, h.key} {
			if strings.Contains(h.log.String(), k) {
				t.Errorf("require_session %v: the audit log holds a session's value", require)
			}
		}
	}
}

// A session's own proxy socket puts its refusals' records under one quota and its wrong_session alerts under another
// (#97): of 4 CONNECTs with no key under a quota of 2, two get a record and two are counted; of 3 with another
// session's key, under an alert quota of 1, one gets its alert and two are counted, and their refusals, the quota
// spent, are counted too. Every refusal still gets its answer.
func TestProxySessionSocketQuotas(t *testing.T) {
	h := newHarness(t, nil)
	ka, kb := canary.Mint(), canary.Mint()
	h.p.Audit.Forbid(ka, kb)
	for _, s := range []session.Session{{Name: "wp-alpha", Key: ka}, {Name: "wp-bravo", Key: kb}} {
		if added, err := h.p.Sessions.Add(s, 0); !added || err != nil {
			t.Fatalf("Add %s: %v %v", s.Name, added, err)
		}
	}
	var mu sync.Mutex
	counted := map[string]int{}
	quota := func(burst int, of string) *audit.Quota {
		return audit.NewQuota(burst, 0, func(n int) { mu.Lock(); counted[of] += n; mu.Unlock() })
	}
	deny, alerts := quota(2, "deny"), quota(1, "alert")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go h.p.ServeSession(ln, h.p.Sessions.Find(ka), deny, alerts)
	hs := *h
	hs.addr = ln.Addr().String()
	for _, c := range []struct {
		auth   string
		n      int
		status int
	}{{"", 4, 407}, {basic(kb), 3, 403}} {
		for range c.n {
			resp, conn, _ := hs.connect(t, "pub.example:443", c.auth)
			conn.Close()
			if resp.StatusCode != c.status {
				t.Errorf("%d, want %d", resp.StatusCode, c.status)
			}
		}
	}
	deny.Flush()
	alerts.Flush()
	records, alertRecs := strings.Count(h.log.String(), `"decision":"deny"`), strings.Count(h.log.String(), `"type":"alert"`)
	mu.Lock()
	defer mu.Unlock()
	t.Logf("7 refusals and 3 alerts under quotas of 2 and 1: %d deny records, %d alert records, counted %v", records, alertRecs, counted)
	if records != 2 || alertRecs != 1 || counted["deny"] != 5 || counted["alert"] != 2 {
		t.Errorf("%d deny records and %d alert records, counted %v; want 2, 1 and map[alert:2 deny:5]", records, alertRecs, counted)
	}
}

// The proxy's refusals with no session are under the model API's quota on refusals before a session (#98): 10,000
// CONNECTs with no key, from 32 clients as fast as they go, leave PreSessionPerSec records at once and as many a second
// after, plus one suppressed record a second that counts the rest, every one. A CONNECT with the session's key during
// the flood is served at once, and the session's refusals are no part of the quota: 20 of them, during the flood, get
// 20 records. With require_session false, the refusals of requests with no key, here 2,000 plain-HTTP GETs, are under
// the same quota.
func TestProxyRefusalQuota(t *testing.T) {
	for _, tc := range []struct {
		require bool
		total   int
		req     string
		status  int
		code    string
	}{
		{true, 10000, "CONNECT pub.example:443 HTTP/1.1\r\nHost: pub.example:443\r\n\r\n", 407, "proxy_auth"},
		{false, 2000, "GET http://pub.example/ HTTP/1.1\r\nHost: pub.example\r\n\r\n", 405, "plain_http"},
	} {
		// MaxConns: room for every client's head, so the proxy closes none of them
		h := newHarness(t, func(p *Proxy) { p.MaxConns, p.RequireSession = 64, tc.require })
		var sent, refused, odd atomic.Int64
		start := time.Now()
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				for sent.Add(1) <= int64(tc.total) {
					c, err := net.Dial("tcp", h.addr)
					if err != nil {
						odd.Add(1)
						continue
					}
					c.SetDeadline(time.Now().Add(5 * time.Second))
					io.WriteString(c, tc.req)
					br := bufio.NewReader(c)
					if resp, err := http.ReadResponse(br, &http.Request{Method: strings.Fields(tc.req)[0]}); err == nil && resp.StatusCode == tc.status {
						io.Copy(io.Discard, br) // to EOF: the proxy closes first, so the TIME_WAIT is its side's, not a client port's
						refused.Add(1)
					} else {
						odd.Add(1)
					}
					c.Close()
				}
			})
		}
		var took time.Duration
		if tc.require { // the session's CONNECT, once the flood is going
			for refused.Load() < int64(tc.total/5) && time.Since(start) < 10*time.Second {
				time.Sleep(time.Millisecond)
			}
			t0 := time.Now()
			msg := append(record(sni("pub.example")), "the session's tunnel"...)
			resp, c, br := h.connect(t, "pub.example:443", basic(h.key), msg...)
			got := make([]byte, len(msg))
			_, err := io.ReadFull(br, got)
			took = time.Since(t0)
			c.Close()
			if resp.StatusCode != 200 || err != nil || !bytes.Equal(got, msg) || took > time.Second {
				t.Errorf("the session's CONNECT during the flood: %d, echo %v, in %v; want 200 and its bytes back within 1 s", resp.StatusCode, err, took)
			}
			for range 20 {
				resp, c, _ := h.connect(t, "evil.example:443", basic(h.key))
				c.Close()
				if resp.StatusCode != 403 {
					t.Errorf("the session's CONNECT to a host not allowed, during the flood: %d", resp.StatusCode)
				}
			}
		}
		wg.Wait()
		elapsed := time.Since(start)
		h.p.Flush()
		var records, counted, supp, session int
		for _, ln := range strings.Split(strings.TrimSpace(h.log.String()), "\n") {
			var r struct {
				Type, Decision, Code string
				Session              *string
				Suppressed           int
			}
			json.Unmarshal([]byte(ln), &r)
			switch {
			case r.Type == "connect" && r.Suppressed > 0:
				supp++
				counted += r.Suppressed
			case r.Type == "connect" && r.Decision == "deny" && r.Code == tc.code && r.Session != nil && *r.Session == "":
				records++
			case r.Type == "connect" && r.Decision == "deny" && r.Code == "not_allowlisted" && r.Session != nil && *r.Session == "s1":
				session++
			}
		}
		most := audit.PreSessionPerSec + int(elapsed.Seconds()*audit.PreSessionPerSec) + 1 // at once, then a second, and an edge
		t.Logf("require_session %v: %d refusals %s with no key in %v, %d other outcomes: %d records and %d suppressed records "+
			"that count %d more; the session's CONNECT served in %v", tc.require, refused.Load(), tc.code, elapsed.Round(time.Millisecond),
			odd.Load(), records, supp, counted, took.Round(time.Millisecond))
		if odd.Load() != 0 || refused.Load() != int64(tc.total) || records+counted != tc.total {
			t.Errorf("require_session %v: %d refusals, %d other outcomes: %d records plus %d counted; want %d, none, and every "+
				"refusal counted", tc.require, refused.Load(), odd.Load(), records, counted, tc.total)
		}
		if want := map[bool]int{true: 20}[tc.require]; session != want {
			t.Errorf("require_session %v: %d records of the session's refusals during the flood, want %d", tc.require, session, want)
		}
		if records > most || supp > int(elapsed.Seconds())+2 {
			t.Errorf("require_session %v: %d records and %d suppressed records in %v; want at most %d and %d", tc.require, records,
				supp, elapsed, most, int(elapsed.Seconds())+2)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// counted is a connection that counts the bytes written to it.
type counted struct {
	net.Conn
	n *atomic.Int64
}

func (c counted) Write(b []byte) (int, error) {
	k, err := c.Conn.Write(b)
	c.n.Add(int64(k))
	return k, err
}

// No connect record, no tunnel (#68): the refusal is 503 audit_unavailable, the ClientHello sent with the CONNECT
// never reaches the upstream the proxy dialed, and nothing comes back after the refusal.
func TestProxyAuditDown(t *testing.T) {
	var up atomic.Int64 // the bytes the proxy writes upstream
	h := newHarness(t, func(p *Proxy) {
		p.Audit = audit.New(failWriter{})
		dial := p.Dialer.dial
		p.Dialer.dial = func(ctx context.Context, n, addr string) (net.Conn, error) {
			c, err := dial(ctx, n, addr)
			if err != nil {
				return nil, err
			}
			return counted{c, &up}, nil
		}
	})
	resp, c, br := h.connect(t, "pub.example:443", basic(h.key), record(sni("pub.example"))...)
	defer c.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 503 || resp.Header.Get("Agent-Gateway-Denial") != "code=audit_unavailable" {
		t.Fatalf("%d %q, want 503 code=audit_unavailable", resp.StatusCode, resp.Header.Get("Agent-Gateway-Denial"))
	}
	if rest, _ := io.ReadAll(br); len(rest) != 0 { // to EOF: the proxy has closed the connection, so it is done with up
		t.Fatalf("after the refusal: %q", rest)
	}
	if n := up.Load(); n != 0 {
		t.Fatalf("with the audit log down, %d bytes reached the upstream", n)
	}
}

func TestProxyTunnel(t *testing.T) {
	h := newHarness(t, nil)
	resp, c, br := h.connect(t, "Pub.Example:443", basic(h.key))
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// a ClientHello for the CONNECT host, in any case, opens the tunnel; the echo sends it back
	msg := append(record(sni("Pub.Example")), "hello through the tunnel"...)
	c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo %q %v", got, err)
	}
	c.(*net.TCPConn).CloseWrite()
	if rest, _ := io.ReadAll(br); len(rest) != 0 {
		t.Fatalf("after close: %q", rest)
	}
	c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(h.log.String(), "connect_end") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	n := strconv.Itoa(len(msg))
	if !strings.Contains(h.log.String(), `"entry":"pub.example:443"`) || !strings.Contains(h.log.String(), `"up":`+n) ||
		!strings.Contains(h.log.String(), `"down":`+n) || !strings.Contains(h.log.String(), `"session":"s1"`) {
		t.Fatalf("audit: %s", h.log)
	}
	// the first answer refuses, the second takes it
	resp, c, _ = h.connect(t, "two.example:443", basic(h.key))
	c.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("fallback to the second answer: %d", resp.StatusCode)
	}
	// a first record as long as TLS allows passes, whether it came with the CONNECT or after the 200
	big := record(sni("pub.example"), ext(21, make([]byte, maxRecord-len(record(sni("pub.example"), ext(21)))))) // padding
	if len(big) != maxRecord {
		t.Fatalf("built a %d-byte record", len(big))
	}
	for _, early := range []bool{true, false} {
		var first []byte
		if early {
			first = big
		}
		resp, c, br := h.connect(t, "pub.example:443", basic(h.key), first...)
		if !early {
			c.Write(big)
		}
		got := make([]byte, len(big))
		_, err := io.ReadFull(br, got)
		c.Close()
		if err != nil || resp.StatusCode != 200 || !bytes.Equal(got, big) {
			t.Errorf("a %d-byte record, with the CONNECT %v: %d %v, echo %.40q", len(big), early, resp.StatusCode, err, got)
		}
	}
}

func TestProxyCaps(t *testing.T) {
	h := newHarness(t, func(p *Proxy) { p.Idle = 200 * time.Millisecond })
	// a session holds at most 2 tunnels
	_, c1, br1 := h.connect(t, "pub.example:443", basic(h.key))
	hello := record(sni("pub.example"))
	c1.Write(hello) // c1's tunnel opens: its idle close below is the tunnel's own
	if _, err := io.ReadFull(br1, make([]byte, len(hello))); err != nil {
		t.Fatalf("c1's echo: %v", err)
	}
	_, c2, _ := h.connect(t, "pub.example:443", basic(h.key))
	resp, c3, _ := h.connect(t, "pub.example:443", basic(h.key))
	if resp.StatusCode != 429 {
		t.Fatalf("third tunnel: %d", resp.StatusCode)
	}
	c3.Close()
	// an idle tunnel is closed, and frees its slot
	c1.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if _, err := c1.Read(make([]byte, 1)); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("idle tunnel: %v after %v", err, time.Since(start))
	}
	c1.Close()
	c2.Close()
	time.Sleep(100 * time.Millisecond)
	resp, c4, _ := h.connect(t, "pub.example:443", basic(h.key))
	c4.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("after the idle close: %d", resp.StatusCode)
	}
	// the box-wide cap: a tunnel holds the one slot
	g := newHarness(t, func(p *Proxy) { p.MaxConns = 1 })
	_, hold, hbr := g.connect(t, "pub.example:443", basic(g.key), hello...)
	defer hold.Close()
	if _, err := io.ReadFull(hbr, make([]byte, len(hello))); err != nil {
		t.Fatalf("the tunnel that holds the slot: %v", err)
	}
	resp, c5, _ := g.connect(t, "pub.example:443", basic(g.key))
	c5.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("over the box cap: %d", resp.StatusCode)
	}
	// a head over 16 KiB gets no answer
	c6, _ := net.Dial("tcp", h.addr)
	c6.Write([]byte("CONNECT pub.example:443 HTTP/1.1\r\nX: " + strings.Repeat("a", 20<<10) + "\r\n\r\n"))
	c6.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c6.Read(make([]byte, 1)); n != 0 {
		t.Fatal("an oversized head was answered")
	}
	c6.Close()
}

// A reload's allowlist and idle timeout apply to each CONNECT after it (#17), and a tunnel open before it keeps its own:
// with the idle timeout lowered from 5 s to 200 ms, a new tunnel that goes idle is closed within a second, while one
// opened before the reload, to a host the reload took off the list, still carries bytes after a second of quiet.
func TestProxyReload(t *testing.T) {
	h := newHarness(t, func(p *Proxy) { p.Idle = 5 * time.Second })
	tunnel := func(host string) (net.Conn, *bufio.Reader) {
		t.Helper()
		resp, c, br := h.connect(t, host+":443", basic(h.key))
		if resp.StatusCode != 200 {
			t.Fatalf("CONNECT %s: %d", host, resp.StatusCode)
		}
		hello := record(sni(host))
		c.Write(hello)
		if _, err := io.ReadFull(br, make([]byte, len(hello))); err != nil {
			t.Fatalf("%s's echo: %v", host, err)
		}
		return c, br
	}
	before, bbr := tunnel("pub.example")
	defer before.Close()
	h.p.Reload([]Entry{{"two.example", 443}}, 200*time.Millisecond)
	if resp, c, _ := h.connect(t, "pub.example:443", basic(h.key)); resp.StatusCode != 403 {
		t.Errorf("a CONNECT to the host the reload took off the list: %d, want 403", resp.StatusCode)
	} else {
		c.Close()
	}
	after, abr := tunnel("two.example")
	defer after.Close()
	after.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := abr.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a tunnel opened after the reload, idle: %v after 1 s, want it closed after the new 200 ms", err)
	}
	time.Sleep(time.Second)
	before.Write([]byte("x"))
	before.SetReadDeadline(time.Now().Add(time.Second))
	if b, err := bbr.ReadByte(); err != nil || b != 'x' {
		t.Errorf("the tunnel opened before the reload, after a second of quiet: %q %v, want its echo", b, err)
	}
}

// TestUnauthDoesNotStarve: a connection takes a box-wide slot only once its session key checks out. Until its head
// comes it is one of at most MaxConns that wait for theirs, and past that a new one closes the oldest, so connections
// that send nothing can't starve a session's CONNECT (#49).
func TestUnauthDoesNotStarve(t *testing.T) {
	h := newHarness(t, nil)
	n := h.p.MaxConns
	var closed atomic.Int32
	hold := func(k int) { // k connections that send nothing, each counted once the proxy closes it
		for range k {
			c, err := net.Dial("tcp", h.addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			go func() { io.Copy(io.Discard, c); closed.Add(1) }()
		}
	}
	// gone waits up to 2 s for want of the silent connections to close, then 50 ms more, and counts them
	gone := func(want int) int {
		for end := time.Now().Add(2 * time.Second); int(closed.Load()) < want && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		return int(closed.Load())
	}
	hold(2 * n) // as many as the box has slots, then as many again
	if k := gone(n); k != n {
		t.Fatalf("%d of %d silent connections closed, want %d", k, 2*n, n)
	}
	hello := record(sni("pub.example"))
	resp, c, br := h.connect(t, "pub.example:443", basic(h.key), hello...)
	defer c.Close()
	t.Logf("%d silent connections (%d of them closed by now), then a session's CONNECT: %s", 2*n, closed.Load(),
		strings.TrimSpace(resp.Status+" "+resp.Header.Get("Agent-Gateway-Denial")))
	if resp.StatusCode != 200 {
		t.Fatalf("a session's CONNECT after %d silent connections: %s", 2*n, resp.Status)
	}
	// a tunnel waits for no head, so a whole new round of silent connections leaves it open
	hold(n)
	gone(2 * n)
	c.Write([]byte("still open"))
	if _, err := io.ReadFull(br, make([]byte, len(hello)+len("still open"))); err != nil {
		t.Fatalf("the tunnel after %d more silent connections: %v", n, err)
	}
}

// TestHeadWait: a connection has 5 s to send its CONNECT head. It is closed sooner only to make room, when MaxConns
// connections wait for theirs and one more comes: the ones that sent theirs meanwhile don't count (#49).
func TestHeadWait(t *testing.T) {
	const want = 5 * time.Second // the head timeout the docs promise, not headTimeout: a change to it must fail here
	h := newHarness(t, func(p *Proxy) { p.MaxConns = 2 })
	start := time.Now()
	a, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	time.Sleep(50 * time.Millisecond) // a waits for its head
	for range 2 * h.p.MaxConns {      // twice MaxConns connections come and send theirs at once
		resp, c, _ := h.connect(t, "pub.example:443", "")
		c.Close()
		if resp.StatusCode != 407 {
			t.Fatalf("a CONNECT with no key: %s", resp.Status)
		}
	}
	b, err := net.Dial("tcp", h.addr) // a and b wait: MaxConns of them, none past it
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a.SetReadDeadline(start.Add(10 * time.Second))
	n, err := a.Read(make([]byte, 1))
	took := time.Since(start)
	t.Logf("a silent connection, while %d others sent their heads and 1 more waits for its own: read %d, %v after %v",
		2*h.p.MaxConns, n, err, took.Round(time.Millisecond))
	if n != 0 || err != io.EOF || took < want || took > want+time.Second {
		t.Fatalf("the silent connection ended after %v with %v, want EOF at its %v head timeout", took.Round(time.Millisecond),
			err, want)
	}
}

// TestKeylessOwnPool: with require_session false, a CONNECT with no key, or a wrong one, takes its slot from MaxConns
// of their own, so keyless connections that hold all of theirs leave a session's CONNECT its slot (#49).
func TestKeylessOwnPool(t *testing.T) {
	h := newHarness(t, func(p *Proxy) { p.RequireSession = false; p.Idle = time.Minute })
	for i := range h.p.MaxConns { // each holds its slot while the proxy waits 10 s for a ClientHello that never comes
		auth := ""
		if i%2 == 1 {
			auth = basic(canary.Mint()) // a wrong key is no key
		}
		resp, c, _ := h.connect(t, "pub.example:443", auth)
		t.Cleanup(func() { c.Close() })
		if resp.StatusCode != 200 {
			t.Fatalf("keyless CONNECT %d: %s", i, resp.Status)
		}
	}
	resp, c, _ := h.connect(t, "pub.example:443", "")
	c.Close()
	if d := resp.Header.Get("Agent-Gateway-Denial"); resp.StatusCode != 503 || d != "code=too_many_conns" {
		t.Fatalf("a keyless CONNECT past their %d slots: %s %s", h.p.MaxConns, resp.Status, d)
	}
	hello := record(sni("pub.example"))
	resp, c, br := h.connect(t, "pub.example:443", basic(h.key), hello...)
	defer c.Close()
	t.Logf("%d keyless CONNECTs hold their slots, then a session's CONNECT: %s", h.p.MaxConns,
		strings.TrimSpace(resp.Status+" "+resp.Header.Get("Agent-Gateway-Denial")))
	if resp.StatusCode != 200 {
		t.Fatalf("a session's CONNECT while keyless connections hold all their slots: %s", resp.Status)
	}
	if _, err := io.ReadFull(br, make([]byte, len(hello))); err != nil {
		t.Fatalf("the session's tunnel: %v", err)
	}
}

// TestProxyOneWayStream: a tunnel is idle only when no byte moves either way, so a download whose client sends nothing
// after its request, and an upload whose server answers only at its end, each run past Idle to the end (#47).
func TestProxyOneWayStream(t *testing.T) {
	const n = 30 // bytes, one each 50 ms: 1.5 s, five times Idle
	hello := record(sni("pub.example"))
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, len(hello)+1) // the ClientHello, then which way the stream goes
				if _, err := io.ReadFull(c, b[:len(hello)]); err != nil {
					return
				}
				c.Write([]byte{23, 3, 3, 0, n}) // the server's first record, which the proxy peeks before the tunnel opens
				if _, err := io.ReadFull(c, b[len(hello):]); err != nil {
					return
				}
				if b[len(hello)] == 'd' {
					for range n {
						time.Sleep(50 * time.Millisecond)
						c.Write([]byte{'d'})
					}
					return
				}
				k, _ := io.ReadFull(c, make([]byte, n)) // nothing goes down until the whole upload is here
				c.Write([]byte{byte(k)})
			}()
		}
	}()
	h := newHarness(t, func(p *Proxy) {
		p.Idle = 300 * time.Millisecond
		p.Dialer.dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, n, up.Addr().String())
		}
	})
	for _, way := range []string{"down", "up"} {
		resp, c, br := h.connect(t, "pub.example:443", basic(h.key), append(slices.Clone(hello), way[0])...)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: CONNECT %d", way, resp.StatusCode)
		}
		start := time.Now()
		want := append([]byte{23, 3, 3, 0, n}, bytes.Repeat([]byte{'d'}, n)...)
		if way == "up" {
			for range n {
				time.Sleep(50 * time.Millisecond)
				if _, err := c.Write([]byte{'u'}); err != nil {
					break
				}
			}
			want = []byte{23, 3, 3, 0, n, n}
		}
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		got, err := io.ReadAll(br)
		c.Close()
		t.Logf("%s: %d of %d bytes in %v, then %v", way, len(got), len(want), time.Since(start).Round(time.Millisecond), err)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", way, got, want)
		}
	}
}

// flaky is a listener whose first n Accepts fail as accept(2) does when the process is out of file descriptors.
type flaky struct {
	net.Listener
	n atomic.Int32
}

func (l *flaky) Accept() (net.Conn, error) {
	if l.n.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: l.Addr(), Err: os.NewSyscallError("accept", syscall.EMFILE)}
	}
	return l.Listener.Accept()
}

// TestServeRetriesEMFILE: an accept error, such as EMFILE when the process is out of file descriptors, is retried
// after a pause that doubles from 5 ms, as net/http's Serve does, so it never ends the proxy: only a closed listener
// does (#48).
func TestServeRetriesEMFILE(t *testing.T) {
	h := newHarness(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fl := &flaky{Listener: ln}
	fl.n.Store(3) // pauses of 5, 10 and 20 ms
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- h.p.Serve(fl) }()
	defer func() {
		select {
		case err := <-done:
			t.Logf("Serve ended: %v", err)
		default:
		}
	}()
	g := *h
	g.addr = ln.Addr().String()
	resp, c, br := g.connect(t, "pub.example:443", basic(h.key), record(sni("pub.example"))...)
	took := time.Since(start)
	defer c.Close()
	echo := make([]byte, len(record(sni("pub.example"))))
	if _, err := io.ReadFull(br, echo); err != nil || resp.StatusCode != 200 {
		t.Fatalf("after 3 EMFILEs: %s, echo %v", resp.Status, err)
	}
	if took < 35*time.Millisecond {
		t.Errorf("served %v after Serve began, before its 35 ms of pauses", took)
	}
	select {
	case err := <-done:
		t.Fatalf("Serve ended: %v", err)
	default:
	}
	ln.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve on a closed listener: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve went on after its listener closed")
	}
}

// newEdge stands in for a CDN edge that picks the site by SNI: a TLS server on loopback that serves any name, records
// each one it is asked for, and answers every request with "edge". It key-exchanges only with curves, if given.
func newEdge(t *testing.T, curves ...tls.CurveID) (addr string, seen func() []string) {
	t.Helper()
	var mu sync.Mutex
	var names []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "edge") }))
	srv.TLS = &tls.Config{CurvePreferences: curves, GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		names = append(names, hi.ServerName)
		return nil, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(names) }
}

// TestSNIMismatchRefused: a tunnel to an allowlisted host carries TLS to that host only. Every dial lands on an edge
// that serves any name, as a CDN does, so only the proxy's check of the ClientHello stands between a tunnel to
// pub.example and a TLS session with api.openai.com (#36).
func TestSNIMismatchRefused(t *testing.T) {
	edge, seen := newEdge(t)
	h := newHarness(t, func(p *Proxy) {
		p.Idle = 500 * time.Millisecond
		p.Allow = append(p.Allow, Entry{"kelvin.example", 443})
		p.Dialer.dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, n, edge)
		}
	})
	open := func() (net.Conn, *bufio.Reader) {
		resp, c, br := h.connect(t, "pub.example:443", basic(h.key))
		if resp.StatusCode != 200 {
			t.Fatalf("CONNECT: %d", resp.StatusCode)
		}
		return c, br
	}
	// the SNI names the CONNECT host, in any case: TLS runs end to end with the edge
	c, _ := open()
	tc := tls.Client(c, &tls.Config{ServerName: "Pub.Example", InsecureSkipVerify: true}) // the edge's certificate is httptest's
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: pub.example\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(tc), nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("TLS for Pub.Example: %v %v", resp, err)
	}
	c.Close()
	// a ClientHello for another name, or for none, gets no TLS session
	for _, name := range []string{"api.openai.com", ""} {
		c, _ := open()
		err := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
		c.Close()
		if err == nil {
			t.Errorf("SNI %q: a TLS session through a tunnel to pub.example", name)
		}
	}
	// a refusal is answered in the tunnel, so a client that reads HTTP sees why
	for _, k := range []struct {
		name, denial string
		first        []byte
	}{
		{"plain HTTP", "code=sni_mismatch what=not_tls", []byte("GET / HTTP/1.1\r\nHost: pub.example\r\n\r\n")},
		{"nothing sent", "code=sni_mismatch what=not_tls", nil},
		{"a trailing dot", "code=sni_mismatch", record(sni("pub.example."))},
		{"ECH, whose outer name says nothing of the inner one", "code=sni_mismatch what=ech", record(sni("pub.example"), ext(0xfe0d, []byte{0}))},
	} {
		c, br := open()
		c.Write(k.first)
		resp, err := http.ReadResponse(br, nil)
		c.Close()
		if err != nil || resp.StatusCode != 403 || resp.Header.Get("Agent-Gateway-Denial") != k.denial {
			t.Errorf("%s: %v %v, want 403 %s", k.name, resp, err, k.denial)
		}
	}
	// Unicode folds the Kelvin sign (U+212A) to k, so only an ASCII fold of an equally long name may match the host
	resp, c, br := h.connect(t, "kelvin.example:443", basic(h.key), record(sni("\u212aelvin.example"))...)
	r, err := http.ReadResponse(br, nil)
	c.Close()
	if resp.StatusCode != 200 || err != nil || r.StatusCode != 403 || r.Header.Get("Agent-Gateway-Denial") != "code=sni_mismatch" {
		t.Errorf("a Kelvin sign for k: %s, then %v %v, want 200, then 403 code=sni_mismatch", resp.Status, r, err)
	}
	t.Logf("names the edge was asked for: %q", seen())
	t.Logf("audit log:\n%s", h.log)
	if got := seen(); !slices.Equal(got, []string{"Pub.Example"}) {
		t.Errorf("the edge was asked for %q, want only Pub.Example", got)
	}
	if n := strings.Count(h.log.String(), `"code":"sni_mismatch"`); n != 7 {
		t.Errorf("%d sni_mismatch records, want 7", n)
	}
	if strings.Contains(h.log.String(), h.key) {
		t.Fatal("the audit log holds the session key")
	}
}

// TestSNIHelloRetry: a server may answer a ClientHello with a HelloRetryRequest, and the client then sends a second
// one (RFC 8446 4.1.4). OpenSSL's server picks its site again by the second one's name
// (results/egress/sni/hrr-openssl.txt), so the proxy checks that one too. crypto/tls's server refuses a second
// ClientHello whose name changed, so here the proxy's 403 must come before crypto/tls's alert (#36).
func TestSNIHelloRetry(t *testing.T) {
	edge, _ := newEdge(t, tls.CurveP256) // it asks every client with no P-256 key share to retry
	h := newHarness(t, func(p *Proxy) {
		p.Idle = 500 * time.Millisecond
		p.Dialer.dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, n, edge)
		}
	})
	// crypto/tls's client sends no P-256 key share, so it retries: a ChangeCipherSpec, then the same name again
	resp, c, _ := h.connect(t, "pub.example:443", basic(h.key))
	tc := tls.Client(c, &tls.Config{ServerName: "Pub.Example", InsecureSkipVerify: true})
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: pub.example\r\n\r\n")
	if r, err := http.ReadResponse(bufio.NewReader(tc), nil); err != nil || r.StatusCode != 200 || !tc.ConnectionState().HelloRetryRequest {
		t.Fatalf("TLS after a retry: %v %v %v, retried %v", resp.Status, r, err, tc.ConnectionState().HelloRetryRequest)
	}
	c.Close()
	// a retry that names another host is refused, right after the HelloRetryRequest
	resp, c, br := h.connect(t, "pub.example:443", basic(h.key))
	defer c.Close()
	exts := [][]byte{ext(43, vec(1, []byte{3, 4})), ext(10, vec(2, []byte{0, 23})), ext(51, vec(2))} // TLS 1.3, P-256, no key share
	c.Write(record(append([][]byte{sni("pub.example")}, exts...)...))
	hd := make([]byte, 5)
	io.ReadFull(br, hd)
	sh := make([]byte, int(hd[3])<<8|int(hd[4]))
	if _, err := io.ReadFull(br, sh); err != nil || resp.StatusCode != 200 || hd[0] != 22 || len(sh) < 38 || sh[0] != 2 ||
		[32]byte(sh[6:38]) != helloRetryRandom {
		t.Fatalf("no HelloRetryRequest: %s %x %x %v", resp.Status, hd, sh, err)
	}
	c.Write(append([]byte(changeCipherSpec), record(append([][]byte{sni("api.openai.com")}, exts...)...)...))
	if r, err := http.ReadResponse(br, nil); err != nil || r.StatusCode != 403 || r.Header.Get("Agent-Gateway-Denial") != "code=sni_mismatch" {
		t.Errorf("a retry for api.openai.com: %v %v, want 403 code=sni_mismatch", r, err)
	}
	t.Logf("audit log:\n%s", h.log)
	if n := strings.Count(h.log.String(), `"code":"sni_mismatch"`); n != 1 {
		t.Errorf("%d sni_mismatch records, want 1", n)
	}
}

// vec is TLS's vector: b's length in n bytes, big-endian, then b.
func vec(n int, b ...[]byte) []byte {
	body := bytes.Join(b, nil)
	out := make([]byte, n, n+len(body))
	for i, l := n-1, len(body); i >= 0; i, l = i-1, l>>8 {
		out[i] = byte(l)
	}
	return append(out, body...)
}

// ext is one ClientHello extension.
func ext(typ uint16, data ...[]byte) []byte {
	return append([]byte{byte(typ >> 8), byte(typ)}, vec(2, data...)...)
}

// sni is a server_name extension with one host_name.
func sni(name string) []byte { return ext(0, vec(2, []byte{0}, vec(2, []byte(name)))) }

// helloStart is a ClientHello's body up to its extensions: version, random, session id, cipher suites, compression.
var helloStart = bytes.Join([][]byte{{3, 3}, make([]byte, 32), vec(1), vec(2, []byte{0x13, 0x01}), vec(1, []byte{0})}, nil)

// handshake is a TLS record that holds one handshake message, then extra bytes.
func handshake(msgType byte, body []byte, extra ...byte) []byte {
	return append([]byte{22, 3, 1}, vec(2, []byte{msgType}, vec(3, body), extra)...)
}

// record is a TLS handshake record that holds one ClientHello with exts.
func record(exts ...[]byte) []byte {
	return handshake(1, append(slices.Clone(helloStart), vec(2, exts...)...))
}

// goHello is the first record crypto/tls's client sends for name.
func goHello(t testing.TB, name string) []byte {
	a, b := net.Pipe()
	defer b.Close()
	go tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() // fails once b closes
	h := make([]byte, 5)
	if _, err := io.ReadFull(b, h); err != nil {
		t.Fatal(err)
	}
	rec := append(h, make([]byte, int(h[3])<<8|int(h[4]))...)
	if _, err := io.ReadFull(b, rec[5:]); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestHelloSNI(t *testing.T) {
	gh := goHello(t, "Pub.Example")
	whole := vec(3, record(sni("pub.example"))[9:]) // a ClientHello's length and body
	for _, k := range []struct {
		name      string
		rec       []byte
		sni, what string
	}{
		{"crypto/tls's ClientHello", gh, "Pub.Example", ""},
		{"one host_name among other extensions", record(ext(10, vec(2, []byte{0, 29})), sni("pub.example"), ext(16, vec(2, vec(1, []byte("h2"))))), "pub.example", ""},
		{"a trailing dot, for the caller to refuse", record(sni("pub.example.")), "pub.example.", ""},
		{"crypto/tls with no server name", goHello(t, ""), "", "no_sni"},
		{"no extensions", handshake(1, helloStart), "", "no_sni"},
		{"an empty extension list", record(), "", "no_sni"},
		{"ECH", record(sni("pub.example"), ext(0xfe0d, []byte{0})), "", "ech"},
		{"two server_name extensions", record(sni("pub.example"), sni("api.openai.com")), "", "not_tls"},
		{"two host_names", record(ext(0, vec(2, []byte{0}, vec(2, []byte("pub.example")), []byte{0}, vec(2, []byte("api.openai.com"))))), "", "not_tls"},
		{"an empty host_name, then a name", record(ext(0, vec(2, []byte{0}, vec(2))), sni("pub.example")), "", "not_tls"},
		{"another name type", record(ext(0, vec(2, []byte{1}, vec(2, []byte("pub.example"))))), "", "not_tls"},
		{"bytes after the name list", record(ext(0, vec(2, []byte{0}, vec(2, []byte("pub.example"))), []byte{0})), "", "not_tls"},
		{"a ClientHello split across records", append([]byte{22, 3, 1}, vec(2, []byte{1}, whole[:len(whole)-3])...), "", "not_tls"},
		{"bytes after the ClientHello", handshake(1, whole[3:], 0), "", "not_tls"},
		{"bytes after the record", append(record(sni("pub.example")), 0), "", "not_tls"},
		{"a ServerHello", handshake(2, whole[3:]), "", "not_tls"},
		{"an alert", []byte{21, 3, 3, 0, 2, 2, 40}, "", "not_tls"},
		{"plain HTTP", []byte("GET / HTTP/1.1\r\n\r\n"), "", "not_tls"},
		{"nothing", nil, "", "not_tls"},
	} {
		if name, what := helloSNI(k.rec); name != k.sni || what != k.what {
			t.Errorf("%s: %q %q, want %q %q", k.name, name, what, k.sni, k.what)
		}
	}
	for i := range len(gh) {
		if name, what := helloSNI(gh[:i]); what != "not_tls" {
			t.Fatalf("cut to %d bytes: %q %q", i, name, what)
		}
	}
	// FuzzHelloSNI's oracle reads names too, or its check would hold for nothing
	if name, ok := tlsServerName(record(sni("pub.example"))); !ok || name != "pub.example" {
		t.Fatalf("crypto/tls's server read %q %v", name, ok)
	}
	// peekRecord takes no more than the first record, and stops at the header of one that cannot be a ClientHello
	for in, want := range map[string]int{string(gh) + "more": len(gh), "GET / HTTP/1.1\r\n\r\n": 5, "\x16\x03\x01\x40\x01": 5, "\x16\x03": 2} {
		if got := peekRecord(bufio.NewReaderSize(strings.NewReader(in), maxRecord)); len(got) != want {
			t.Errorf("peekRecord(%.12q): %d bytes, want %d", in, len(got), want)
		}
	}
	// helloRetry reads a ServerHello's random, and cannot tell from a record that ends before it
	hrr := handshake(2, append([]byte{3, 3}, helloRetryRandom[:]...))
	for _, k := range []struct {
		name      string
		rec       []byte
		retry, ok bool
	}{
		{"a HelloRetryRequest", hrr, true, true},
		{"a ServerHello", handshake(2, make([]byte, 34)), false, true},
		{"an alert's header", []byte{21, 3, 3, 0, 2}, false, true},
		{"a HelloRetryRequest cut before its random ends", hrr[:42], false, false},
		{"nothing", nil, false, false},
	} {
		if retry, ok := helloRetry(k.rec); retry != k.retry || ok != k.ok {
			t.Errorf("helloRetry(%s): %v %v, want %v %v", k.name, retry, ok, k.retry, k.ok)
		}
	}
}

// FuzzHelloSNI holds helloSNI to crypto/tls's own server: a ClientHello it accepts names the same server for crypto/tls,
// or crypto/tls refuses it. helloSNI may refuse more: it is the stricter one.
func FuzzHelloSNI(f *testing.F) {
	for _, rec := range [][]byte{goHello(f, "pub.example"), goHello(f, ""), record(sni("pub.example")),
		record(sni("pub.example"), sni("api.openai.com")), record(sni("pub.example"), ext(0xfe0d, []byte{0}))} {
		f.Add(rec)
	}
	f.Fuzz(func(t *testing.T, rec []byte) {
		name, what := helloSNI(rec)
		if what != "" {
			return
		}
		if name == "" {
			t.Fatal("no refusal and no name")
		}
		if got, ok := tlsServerName(rec); ok && got != name {
			t.Fatalf("helloSNI read %q, crypto/tls %q", name, got)
		}
	})
}

// tlsServerName is the server name crypto/tls's server reads in rec, and false if it refuses rec before it asks
// GetConfigForClient.
func tlsServerName(rec []byte) (name string, ok bool) {
	a, b := net.Pipe()
	go func() { a.Write(rec); a.Close() }()
	go io.Copy(io.Discard, a) // the server's alert
	tls.Server(b, &tls.Config{GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		name, ok = hi.ServerName, true
		return nil, errors.New("seen")
	}}).Handshake()
	b.Close()
	return name, ok
}

func TestProxyKey(t *testing.T) {
	for h, want := range map[string]string{
		"Bearer k1": "k1", "bearer  k2 ": "k2", basic("k3"): "k3",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("k4:")): "k4", "Basic !!!": "", "Digest x": "", "": "",
	} {
		if got := proxyKey(h); got != want {
			t.Errorf("%q: %q, want %q", h, got, want)
		}
	}
}

// FuzzProxyHead feeds a connection's first bytes to the proxy, on a shared listener or on s1's own socket. Whatever they
// are, a head that parses gets an answer, and one that doesn't gets none. The answer is one refusal, or a 200 and then
// one refusal or the tunnel's bytes. A refusal is exactly what answer writes for a code on the proxy's list, with its
// status, so it echoes no byte of the request. A 200 goes only to a CONNECT that carries a session's key, s1's on s1's
// socket, to an entry on the list that is no vendor. No record holds a key, nor does any record the proxy writes, which
// the audit log would swap for audit_redacted, and no log line holds one in a form the audit log finds. An input says
// {key} for s1's key, {hexkey} for its hex in DNS labels, {other} for s2's and {basic} for Basic credentials with s1's,
// so no corpus file holds a key.
func FuzzProxyHead(f *testing.F) {
	h := newHarness(f, nil)
	other := canary.Mint()
	h.p.Audit.Forbid(other)
	if added, err := h.p.Sessions.Add(session.Session{Name: "s2", Key: other}, 0); !added || err != nil {
		f.Fatalf("Add s2: %v %v", added, err)
	}
	logs := &lockedBuf{} // the proxy's log lines, a line for each failed dial, and the audit log's
	log.SetOutput(logs)
	f.Cleanup(func() { log.SetOutput(os.Stderr) })
	head := func(target, auth string) string {
		return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: " + auth + "\r\n\r\n"
	}
	for _, s := range []string{
		head("pub.example:443", "{basic}") + string(record(sni("pub.example"))) + "after the hello",
		head("PUB.example:443", "Bearer {key}") + string(record(sni("evil.example"))),
		head("two.example:443", "bearer {other}") + "\x16\x03\x01\x00",
		head("api.anthropic.com:443", "Bearer {key}"), head("none.example:443", "Bearer {key}"),
		head("mixed.example:443", "Bearer {key}"), head("127.0.0.1:22", "Bearer {key}"), head("pub.example:0443", "Basic !!!"),
		head("{hexkey}.example:443", "Bearer {key}"),
		"GET http://pub.example/ HTTP/1.1\r\nHost: pub.example\r\nProxy-Authorization: Bearer {key}\r\n\r\n",
		"CONNECT pub.example:443 HTTP/1.0\r\n\r\n", "\r\n\r\n",
	} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	keys := strings.NewReplacer("{key}", h.key, "{hexkey}", hexLabels(h.key), "{other}", other, "{basic}", basic(h.key))
	f.Fuzz(func(t *testing.T, in []byte, onOwn bool) {
		var o *own
		if onOwn {
			o = &own{ss: h.p.Sessions.Find(h.key)}
		}
		h.log.reset()
		logs.reset()
		c := &bufConn{r: strings.NewReader(keys.Replace(string(in)))}
		h.p.serveConn(c, o)
		// the head as the proxy reads it
		req, err := http.ReadRequest(bufio.NewReaderSize(io.LimitReader(strings.NewReader(keys.Replace(string(in))), maxHead), maxRecord))
		out := c.w.Bytes()
		if (err == nil) != (len(out) > 0) {
			t.Fatalf("%q: a head that parses (%v) and an answer of %d bytes", in, err == nil, len(out))
		}
		out, tunnel := bytes.CutPrefix(out, []byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		if tunnel {
			k := proxyKey(req.Header.Get("Proxy-Authorization"))
			e, err := ParseEntry(req.RequestURI)
			if req.Method != http.MethodConnect || err != nil || !slices.Contains(h.p.Allow, e) || slices.Contains(h.p.Vendors, e.Host) ||
				k != h.key && (onOwn || k != other) {
				t.Fatalf("%q: a 200, on s1's socket %v", in, onOwn)
			}
		}
		if len(out) > 0 && !(tunnel && out[0] == 22) { // in a tunnel, the echo of a ClientHello that passed
			checkRefusal(t, in, out)
		}
		if l := h.log.String(); strings.Contains(l, h.key) || strings.Contains(l, other) || strings.Contains(l, "audit_redacted") {
			t.Fatalf("%q: a record holds a session key, or held one the audit log redacted", in)
		}
		if h.p.Audit.Holds(logs.String()) {
			t.Fatalf("%q: a log line holds a session key", in)
		}
	})
}

// refusals are the codes the proxy refuses with, and the status of each.
var refusals = map[string]int{"proxy_auth": 407, "wrong_session": 403, "too_many_conns": 503, "plain_http": 405,
	"not_allowlisted": 403, "llm_vendor": 403, "session_conns": 429, "non_public": 403, "resolve_failed": 502,
	"dial_failed": 502, "audit_unavailable": 503, "sni_mismatch": 403}

// refusalWhats are the whats a code may name.
var refusalWhats = map[string][]string{"resolve_failed": {NoSuchName, Unresolved}, "dial_failed": {Timeout, Reset, Blocked},
	"sni_mismatch": {"not_tls", "no_sni", "ech"}}

// checkRefusal fails t unless b is exactly what answer writes for a code on the list and a what that code may name, as
// its Agent-Gateway-Denial header says. It quotes no byte of b, which could hold a key if the check fails.
func checkRefusal(t *testing.T, in, b []byte) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		t.Fatalf("%q: an answer of %d bytes that is no HTTP response", in, len(b))
	}
	code, what, _ := strings.Cut(strings.TrimPrefix(resp.Header.Get("Agent-Gateway-Denial"), "code="), " what=")
	status, ok := refusals[code]
	if !ok || resp.StatusCode != status || what != "" && !slices.Contains(refusalWhats[code], what) {
		t.Fatalf("%q: a %d refusal with a code or what off the list", in, resp.StatusCode)
	}
	want := &bufConn{}
	answer(want, status, code, what)
	if !bytes.Equal(b, want.w.Bytes()) {
		t.Fatalf("%q: a %d %s refusal of %d bytes, where answer writes %d", in, status, code, len(b), want.w.Len())
	}
}

// bufConn is a connection that reads r until its EOF and keeps what is written to it in w. Its deadlines do nothing:
// a read never waits. Only one goroutine reads it, and one writes it.
type bufConn struct {
	r io.Reader
	w bytes.Buffer
}

func (c *bufConn) Read(b []byte) (int, error)       { return c.r.Read(b) }
func (c *bufConn) Write(b []byte) (int, error)      { return c.w.Write(b) }
func (c *bufConn) Close() error                     { return nil }
func (c *bufConn) LocalAddr() net.Addr              { return &net.UnixAddr{Name: "proxy.sock", Net: "unix"} }
func (c *bufConn) RemoteAddr() net.Addr             { return &net.UnixAddr{Net: "unix"} }
func (c *bufConn) SetDeadline(time.Time) error      { return nil }
func (c *bufConn) SetReadDeadline(time.Time) error  { return nil }
func (c *bufConn) SetWriteDeadline(time.Time) error { return nil }
