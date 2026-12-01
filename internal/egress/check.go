// Package egress is the gateway's outbound path: name checks, in-process DNS resolution whose every answer must be a
// public address and not the box's own, pinned dialing to exactly those answers, and the CONNECT proxy for package
// registries, which reads a tunnel's TLS ClientHello (hello.go, not from agentbox) and refuses one whose SNI is not the
// CONNECT host.
//
// Adapted from agentbox (github.com/dbabi/agentbox, Apache-2.0, same owner): the address checks, the own-address check
// and host grammar from internal/rootd/resolve/check.go and internal/fw, pinned dialing from internal/dial, the proxy
// from internal/proxy. agentbox resolves in rootd and has its brokers ask over a socket; here the one process resolves
// and checks itself.
package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Private4 and Private6 are the special-purpose ranges no answer may fall in (IANA's special-purpose registries:
// this-network, private, CGNAT, loopback, link-local, documentation, benchmarking, multicast and reserved).
var (
	Private4 = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"}
	Private6 = []string{"::/127", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "3fff::/20",
		"5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"}
)

var (
	private4, private6 = prefixes(Private4), prefixes(Private6)
	global6            = netip.MustParsePrefix("2000::/3") // RFC 4291's global unicast: no other IPv6 answer is public
	nat64              = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour          = netip.MustParsePrefix("2002::/16") // RFC 3056: the IPv4 address is bits 16-47
)

func prefixes(s []string) []netip.Prefix {
	p := make([]netip.Prefix, len(s))
	for i, v := range s {
		p[i] = netip.MustParsePrefix(v)
	}
	return p
}

func inAny(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// CheckAddr returns "" for a public address, else the failed check's name. An IPv4 address is public outside the
// special-purpose ranges. An IPv6 address is public under the well-known NAT64 prefix, or one of nat64s (a network's
// own, RFC 6052), if the IPv4 address it carries is. Any other IPv6 address is public only in 2000::/3, outside the
// special-purpose ranges, and not wrapping a private IPv4 address under 6to4.
func CheckAddr(a netip.Addr, nat64s ...netip.Prefix) string {
	if a.Zone() != "" {
		return "zoned"
	}
	if a.Is4() {
		if inAny(a, private4) {
			return "private4"
		}
		return ""
	}
	for _, p := range append([]netip.Prefix{nat64}, nat64s...) {
		if v4, ok := embedded4(a, p); ok {
			if inAny(v4, private4) {
				return "nat64_private"
			}
			return ""
		}
	}
	if inAny(a, private6) {
		return "private6"
	}
	if !global6.Contains(a) {
		return "not_global6"
	}
	if b := a.As16(); sixToFour.Contains(a) && inAny(netip.AddrFrom4([4]byte(b[2:6])), private4) {
		return "6to4_private"
	}
	return ""
}

// ParseNAT64 accepts a network's own NAT64 prefix: IPv6, /32, /40, /48, /56, /64 or /96 (RFC 6052 2.2), with no bit
// set past its length.
func ParseNAT64(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, err
	case !p.Addr().Is6() || p.Addr().Is4In6():
		return netip.Prefix{}, fmt.Errorf("%q is no IPv6 prefix", s)
	case !nat64Len(p.Bits()):
		return netip.Prefix{}, fmt.Errorf("%q: a NAT64 prefix is /32, /40, /48, /56, /64 or /96 (RFC 6052)", s)
	case p != p.Masked():
		return netip.Prefix{}, fmt.Errorf("%q has bits set past /%d", s, p.Bits())
	}
	return p, nil
}

// nat64Len tells whether bits is a NAT64 prefix length that RFC 6052 2.2 allows.
func nat64Len(bits int) bool {
	switch bits {
	case 32, 40, 48, 56, 64, 96:
		return true
	}
	return false
}

// embedded4 is the IPv4 address a carries under NAT64 prefix p (RFC 6052 2.2, with bits 64-71 skipped).
func embedded4(a netip.Addr, p netip.Prefix) (netip.Addr, bool) {
	if !nat64Len(p.Bits()) || !a.Is6() || a.Is4In6() || !p.Contains(a) {
		return netip.Addr{}, false
	}
	b := a.As16()
	var v [4]byte
	for i, o := 0, p.Bits()/8; i < 4; o++ {
		if o != 8 {
			v[i], i = b[o], i+1
		}
	}
	return netip.AddrFrom4(v), true
}

// ownAddrs lists every address on the box's interfaces, each with its prefix length, for Dialer.Addrs.
func ownAddrs() ([]netip.Prefix, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ip = ip.Unmap() // Go gives IPv4 in its 16-byte form
				ones, bits := n.Mask.Size()
				switch {
				case bits == 0: // a mask that is no prefix: the address alone
					ones = ip.BitLen()
				case ip.Is4() && bits == 128:
					ones -= 96
				}
				out = append(out, netip.PrefixFrom(ip, ones))
			}
		}
	}
	return out, nil
}

// ownCheck is the own-address check: a is one of the box's addresses (own_address), or lies in the network of one of
// its global addresses (own_prefix), which CheckAddr passes when that network is public. An IPv6 network counts as at
// least its /64, so a DHCPv6 /128 still covers its LAN.
func ownCheck(a netip.Addr, own []netip.Prefix) string {
	for _, p := range own {
		if p.Addr() == a {
			return "own_address"
		}
	}
	for _, p := range own {
		if !p.Addr().IsGlobalUnicast() {
			continue // loopback and link-local networks: CheckAddr refuses their ranges
		}
		if p.Addr().Is6() && p.Bits() > 64 {
			p = netip.PrefixFrom(p.Addr(), 64)
		}
		if p.Masked().Contains(a) {
			return "own_prefix"
		}
	}
	return ""
}

// wrapped4 are the IPv4 addresses a carries: under 64:ff9b::/96 or one of nat64s (NAT64, RFC 6052), or under
// 2002::/16 (6to4). The translator or relay delivers to them, so hostCheck looks at them too.
func wrapped4(a netip.Addr, nat64s []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, p := range append([]netip.Prefix{nat64}, nat64s...) {
		if v4, ok := embedded4(a, p); ok {
			out = append(out, v4)
		}
	}
	if b := a.As16(); a.Is6() && !a.Is4In6() && sixToFour.Contains(a) {
		out = append(out, netip.AddrFrom4([4]byte(b[2:6])))
	}
	return out
}

// hostCheck is the check of the box itself, for an answer that CheckAddr passed: a is not the box's own (ownCheck, on
// own from ownAddrs) and in no prefix of deny (config's deny_prefixes), and neither is an IPv4 address it carries
// (wrapped4). It returns "" or the failed check's name, after "wraps <IPv4> " for an address a carries.
func hostCheck(a netip.Addr, own, deny, nat64s []netip.Prefix) string {
	check := func(v netip.Addr) string {
		if why := ownCheck(v, own); why != "" {
			return why
		}
		if inAny(v, deny) {
			return "deny_prefixes"
		}
		return ""
	}
	if why := check(a); why != "" {
		return why
	}
	for _, v4 := range wrapped4(a, nat64s) {
		if why := check(v4); why != "" {
			return "wraps " + v4.String() + " " + why
		}
	}
	return ""
}

// ParseDeny accepts one of deny_prefixes: an IPv4 or IPv6 prefix of any length, with no bit set past its length. An
// IPv4 network is written as IPv4: answers are checked unmapped, so an IPv4-mapped prefix would match none.
func ParseDeny(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, err
	case p.Addr().Is4In6():
		return netip.Prefix{}, fmt.Errorf("%q is IPv4-mapped: write an IPv4 prefix as IPv4", s)
	case p != p.Masked():
		return netip.Prefix{}, fmt.Errorf("%q has bits set past /%d", s, p.Bits())
	}
	return p, nil
}

// Entry is one allowlisted host:port, canonical: ASCII A-labels, lower case.
type Entry struct {
	Host string
	Port uint16
}

func (e Entry) String() string { return e.Host + ":" + strconv.Itoa(int(e.Port)) }

// ParseEntry accepts host:port with an LDH host name of at least two labels (A-labels; no IP literals, wildcards or
// trailing dot) and a port 1-65535. Upper case is folded: an allowlist names hosts, not spellings.
func ParseEntry(s string) (Entry, error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return Entry{}, fmt.Errorf("%q: want host:port", s)
	}
	host, ps := strings.ToLower(s[:i]), s[i+1:]
	p, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || p == 0 || ps[0] == '0' {
		return Entry{}, fmt.Errorf("%q: port must be 1-65535", s)
	}
	if err := checkHost(host); err != nil {
		return Entry{}, fmt.Errorf("%q: %v", s, err)
	}
	return Entry{host, uint16(p)}, nil
}

func checkHost(h string) error {
	if len(h) > 253 {
		return errors.New("host name too long")
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return errors.New("host needs at least two labels")
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("host is not an ASCII LDH name")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("host is not an ASCII LDH name (IDNA A-labels only)")
			}
		}
	}
	// the last label of a real name is never all digits: this refuses 1.2.3.4 and 0x7f.1 forms
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return errors.New("host is an IP address")
	}
	return nil
}
