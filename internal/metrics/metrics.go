// Package metrics counts what the gateway and the proxy do (#18), and writes the counts in Prometheus's text exposition
// format, version 0.0.4, by hand: the standard library has no client for it, and the module takes no dependency. A
// label's value is a word of a closed vocabulary, a status code or a session's name, never a key, a canary or a value
// a request chose.
package metrics

import (
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/session"
)

// Buckets are every histogram's upper bounds, in seconds: from 5 ms to 5 minutes, since a vendor may take minutes to
// start a long answer. A wait for a body slot ends at 5 s.
var Buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300}

// The families a Set counts, in the order the text lists them; the sessions' own come after.
const (
	requests = iota
	denials
	upstream
	replyBytes
	slotWait
	proxyDenials
	tunnels
	families
)

// Set is every metric of one gateway: its model API, its proxies and its sessions. It is safe for concurrent use, and
// a nil Set counts nothing, so a Server or a Proxy with no metrics needs no check.
type Set struct {
	sessions *session.Store
	audit    *audit.Log

	mu   sync.Mutex
	fams [families]family

	// whether each live session's name holds a value the audit log forbids, as of the log's Gen gen. A name is checked
	// again only once the forbidden values change, so a scrape takes the log's lock, which every request's records
	// wait on, only then. Under hmu, not mu, which every count takes.
	hmu  sync.Mutex
	held map[string]bool
	gen  uint64
}

// family is one metric: its name, its type, its help, its label names, and a series for each set of label values.
type family struct {
	name, typ, help string
	labels          []string
	series          map[string]*series // by the label pairs as written: vendor="openai",what="canary"
}

// series is a counter's or a gauge's value, or a histogram's sum and its count in each bucket, the last past every
// bound.
type series struct {
	v      float64
	counts []uint64
}

// New is a Set whose text lists each live session of sessions with its counts (session.Counts), unless its name holds
// a value al forbids, as it is or escaped as the text writes it.
func New(sessions *session.Store, al *audit.Log) *Set {
	s := &Set{sessions: sessions, audit: al, fams: [families]family{
		requests: {name: "agent_gateway_requests_total", typ: "counter", labels: []string{"vendor", "endpoint"},
			help: "Model API requests to one of its endpoints."},
		denials: {name: "agent_gateway_denials_total", typ: "counter", labels: []string{"vendor", "what"},
			help: "Model API refusals, by the what of their Agent-Gateway-Denial header, and streams cut, by the reason of their alert."},
		upstream: {name: "agent_gateway_upstream_seconds", typ: "histogram", labels: []string{"vendor", "status"},
			help: "Seconds from a model request's send to the head of the upstream's answer, by its status."},
		replyBytes: {name: "agent_gateway_reply_bytes_total", typ: "counter", labels: []string{"vendor"},
			help: "Bytes of upstream replies passed on to agents."},
		slotWait: {name: "agent_gateway_slot_wait_seconds", typ: "histogram", labels: []string{"slot"},
			help: "Seconds a model request waited for a body slot it found taken: one of its session's share (share), or one of all (body)."},
		proxyDenials: {name: "agent_gateway_proxy_denials_total", typ: "counter", labels: []string{"code"},
			help: "Proxy refusals, by the code of their Agent-Gateway-Denial header."},
		tunnels: {name: "agent_gateway_tunnels_open", typ: "gauge",
			help: "Proxy tunnels open now: CONNECTs answered 200, not yet closed."},
	}}
	s.fams[tunnels].at(nil) // a family with no labels has its one series from the start
	return s
}

// Request counts a model API request to one of its endpoints.
func (s *Set) Request(vendor, endpoint string) { s.add(requests, 1, vendor, endpoint) }

// Denial counts a model API refusal.
func (s *Set) Denial(vendor, what string) { s.add(denials, 1, vendor, what) }

// Upstream counts an upstream's answer, with the time from start, its request's send, to now, when its head came.
func (s *Set) Upstream(vendor string, status int, start time.Time) {
	s.observe(upstream, time.Since(start).Seconds(), vendor, strconv.Itoa(status))
}

// ReplyBytes counts n bytes of an upstream's reply passed on to an agent.
func (s *Set) ReplyBytes(vendor string, n int64) { s.add(replyBytes, float64(n), vendor) }

// SlotWait counts a wait for a body slot that began at start and ends now: slot is share or body.
func (s *Set) SlotWait(slot string, start time.Time) {
	s.observe(slotWait, time.Since(start).Seconds(), slot)
}

// ProxyDenial counts a proxy refusal.
func (s *Set) ProxyDenial(code string) { s.add(proxyDenials, 1, code) }

// Tunnel adds delta to the tunnels open: 1 as one opens, -1 as it closes.
func (s *Set) Tunnel(delta int) { s.add(tunnels, float64(delta)) }

// add adds v to family f's counter or gauge with these label values.
func (s *Set) add(f int, v float64, values ...string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fams[f].at(values).v += v
}

// observe counts v in family f's histogram with these label values.
func (s *Set) observe(f int, v float64, values ...string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.fams[f].at(values)
	i, _ := slices.BinarySearch(Buckets, v) // the first bound at or past v: a bucket counts what equals its bound
	x.counts[i]++
	x.v += v
}

// at is f's series with these label values, one for each label name, made at its first use.
func (f *family) at(values []string) *series {
	pairs := make([]string, len(f.labels))
	for i, n := range f.labels {
		pairs[i] = n + `="` + escape.Replace(values[i]) + `"`
	}
	k := strings.Join(pairs, ",")
	x := f.series[k]
	if x == nil {
		x = &series{}
		if f.typ == "histogram" {
			x.counts = make([]uint64, len(Buckets)+1)
		}
		if f.series == nil {
			f.series = map[string]*series{}
		}
		f.series[k] = x
	}
	return x
}

// escape escapes a label's value as the format asks: a backslash, a double quote and a line feed.
var escape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// Text is every metric in the text exposition format: each family's HELP and TYPE lines, then its series sorted by
// their labels. The sessions' families list each session live now, by name: its counts live and end with it. A name is
// checked against the audit log's forbidden values at its first scrape and after each change to them, not at every one.
func (s *Set) Text() []byte {
	var b strings.Builder
	s.mu.Lock()
	for i := range s.fams {
		s.fams[i].write(&b)
	}
	s.mu.Unlock()
	own := [...]family{
		{name: "agent_gateway_session_requests_total", typ: "counter", labels: []string{"session"},
			help: "Model API requests with the session's key."},
		{name: "agent_gateway_session_denials_total", typ: "counter", labels: []string{"session"},
			help: "Refusals of the session's model API requests."},
		{name: "agent_gateway_session_tunnels_total", typ: "counter", labels: []string{"session"},
			help: "The session's proxy tunnels: its CONNECTs answered 200."},
	}
	left := 0
	s.hmu.Lock()
	gen, held := s.audit.Gen(), map[string]bool{} // Gen first: a change during the checks shows at the next scrape
	for _, ss := range s.sessions.All() {
		h, ok := s.held[ss.Name]
		if !ok || gen != s.gen {
			// a name is the operator's or the admin caller's: one may still hold a value, as it is or as the text has it
			// (a line feed escaped is a backslash and an n, a letter a value may hold)
			e := escape.Replace(ss.Name)
			h = s.audit.Holds(ss.Name) || e != ss.Name && s.audit.Holds(e)
		}
		if held[ss.Name] = h; h {
			left++
			continue
		}
		c := ss.Counts()
		for i, n := range [...]int64{c.Requests.Load(), c.Denials.Load(), c.Tunnels.Load()} {
			own[i].at([]string{ss.Name}).v = float64(n)
		}
	}
	s.held, s.gen = held, gen
	s.hmu.Unlock()
	if left > 0 {
		log.Printf("metrics: sessions left out, since each one's name holds a secret value: %d", left)
	}
	for i := range own {
		own[i].write(&b)
	}
	return []byte(b.String())
}

// write writes f's HELP and TYPE lines, then its series sorted by their labels; a histogram's buckets are cumulative.
func (f *family) write(b *strings.Builder) {
	b.WriteString("# HELP " + f.name + " " + f.help + "\n# TYPE " + f.name + " " + f.typ + "\n")
	for _, k := range slices.Sorted(maps.Keys(f.series)) {
		x := f.series[k]
		if x.counts == nil {
			b.WriteString(f.name + braces(k) + " " + num(x.v) + "\n")
			continue
		}
		var n uint64
		for i, c := range x.counts {
			n += c
			le := "+Inf"
			if i < len(Buckets) {
				le = num(Buckets[i])
			}
			b.WriteString(f.name + "_bucket" + braces(strings.TrimPrefix(k+`,le="`+le+`"`, ",")) + " " + strconv.FormatUint(n, 10) + "\n")
		}
		b.WriteString(f.name + "_sum" + braces(k) + " " + num(x.v) + "\n")
		b.WriteString(f.name + "_count" + braces(k) + " " + strconv.FormatUint(n, 10) + "\n")
	}
}

// braces is label pairs in braces, or nothing for none.
func braces(pairs string) string {
	if pairs == "" {
		return ""
	}
	return "{" + pairs + "}"
}

func num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// ServeHTTP answers GET /metrics with Text, and anything else with 404.
func (s *Set) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write(s.Text())
}
