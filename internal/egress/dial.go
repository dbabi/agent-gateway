package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Budget is the one dial budget a connection's addresses share.
const Budget = 10 * time.Second

// Why a name was refused before any dial.
const (
	NonPublic  = "non_public"   // an answer fails CheckAddr or hostCheck: the whole name is refused
	NoSuchName = "no_such_name" // NXDOMAIN, or no address
	Unresolved = "unavailable"  // the resolver failed or timed out, or the interfaces could not be read
)

// Refused is a name the dialer would not dial.
type Refused struct {
	Reason string
	Err    error // the resolver's error, for logs only
}

func (r *Refused) Error() string {
	if r.Err != nil {
		return "resolve " + r.Reason + ": " + r.Err.Error()
	}
	return "resolve " + r.Reason
}

// What a failed dial was.
const (
	Timeout = "timeout" // the budget ran out
	Reset   = "refused" // the upstream, or a reject on the way, reset the connection
	Blocked = "blocked" // any other failure: no route, unreachable, not permitted
)

// DialError is a dial that reached none of the checked addresses. Err is the last address's failure.
type DialError struct {
	What string
	Err  error
}

func (e *DialError) Error() string { return "dial " + e.What + ": " + e.Err.Error() }
func (e *DialError) Unwrap() error { return e.Err }

// Resolver is what Dialer resolves with: *net.Resolver, or a test's.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer is pinned dialing: it resolves a name in-process, refuses it if any answer is not public, is the box's own
// (one of its interface addresses, or in the network of a global one) or is in Deny, and dials only those answers, as
// IP literals, in order, within one Budget. It never dials an address the check did not pass, so a name that rebinds
// to 127.0.0.1 between a check and a connect cannot reach the box.
type Dialer struct {
	Resolver Resolver // nil: net.DefaultResolver
	// Fixed answers a name with these addresses and no lookup or check: config's unsafe_test_hosts, for stand-in
	// upstreams on loopback. Empty in production.
	Fixed map[string][]netip.Addr
	// NAT64 are the network's own NAT64 prefixes (config's proxy.nat64_prefixes): an answer under one is public only if
	// the IPv4 address it carries is, as under the well-known 64:ff9b::/96.
	NAT64 []netip.Prefix
	// Deny are more networks no answer may be in (config's deny_prefixes), and no IPv4 address that a NAT64 or 6to4
	// answer carries.
	Deny []netip.Prefix
	dial func(ctx context.Context, network, addr string) (net.Conn, error) // tests; nil is a net.Dialer
	own  func() ([]netip.Prefix, error)                                    // tests; nil is ownAddrs
}

// Addrs is the checked answers for host: Fixed's, by host as written, or else the resolver's for host rooted (with a
// final dot), when every one of them is public, not the box's own and in no prefix of Deny.
func (d *Dialer) Addrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, ok := d.Fixed[host]; ok {
		return a, nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, &Refused{Reason: NonPublic, Err: errors.New("an IP literal is no name")}
	}
	var r Resolver = net.DefaultResolver
	if d.Resolver != nil {
		r = d.Resolver
	}
	rctx, cancel := context.WithTimeout(ctx, Budget)
	defer cancel()
	// rooted: a resolver tries a name with a final dot alone, never under a resolv.conf search domain (#64)
	as, err := r.LookupNetIP(rctx, "ip", strings.TrimSuffix(host, ".")+".")
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return nil, &Refused{Reason: NoSuchName, Err: err}
	case err != nil:
		return nil, &Refused{Reason: Unresolved, Err: err}
	case len(as) == 0:
		return nil, &Refused{Reason: NoSuchName}
	}
	own := ownAddrs
	if d.own != nil {
		own = d.own
	}
	box, err := own() // at each lookup, never cached: SLAAC, DHCP and a VPN change them
	if err != nil {
		return nil, &Refused{Reason: Unresolved, Err: fmt.Errorf("interface addresses: %w", err)}
	}
	var out []netip.Addr
	for _, a := range as {
		a = a.Unmap()
		why := CheckAddr(a, d.NAT64...)
		if why == "" {
			why = hostCheck(a, box, d.Deny, d.NAT64)
		}
		if why != "" {
			return nil, &Refused{Reason: NonPublic, Err: fmt.Errorf("%s answered %s (%s)", host, a, why)}
		}
		if !containsAddr(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

func containsAddr(as []netip.Addr, a netip.Addr) bool {
	for _, b := range as {
		if a == b {
			return true
		}
	}
	return false
}

// Dial connects to host:port at its checked addresses, each with an even share of what is left of Budget. It returns
// a *Refused when the name fails its check, and a *DialError when no address answers.
func (d *Dialer) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	addrs, err := d.Addrs(ctx, host)
	if err != nil {
		return nil, err
	}
	dial := d.dial
	if dial == nil {
		dial = new(net.Dialer).DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, Budget)
	defer cancel()
	end, _ := ctx.Deadline()
	var last error
	for i, a := range addrs {
		actx, acancel := context.WithDeadline(ctx, time.Now().Add(time.Until(end)/time.Duration(len(addrs)-i)))
		c, err := dial(actx, "tcp", netip.AddrPortFrom(a, port).String()) // an IP literal: no lookup
		acancel()
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, &DialError{What: dialWhat(last), Err: last}
}

func dialWhat(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return Reset
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return Timeout
	}
	return Blocked
}

// DialContext is the DialContext of an http.Transport: it never lets the transport look addr's host up.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("dial %s %s: tcp only", network, addr)
	}
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("dial %s: bad port", addr)
	}
	return d.Dial(ctx, host, uint16(port))
}

// Transport is an http.Transport whose every connection is a pinned dial: never the environment's proxy, and TLS that
// checks the original host name, which also goes in SNI and the Host header. No compression is asked for: the
// gateway scans reply bytes as the vendor sent them.
func (d *Dialer) Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = d.DialContext
	t.DisableCompression = true
	t.ResponseHeaderTimeout = 10 * time.Minute // a long non-streamed reply thinks before its head
	t.MaxResponseHeaderBytes = 64 << 10
	return t
}
