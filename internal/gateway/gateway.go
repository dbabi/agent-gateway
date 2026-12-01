// Package gateway is the model-API half of agent-gateway: agents send it Anthropic and OpenAI requests with a
// placeholder key, and it checks each one against a closed schema and the session's canaries, swaps in the real key,
// sends it upstream over pinned dialing, and checks the reply on its way back for the real key and the canaries.
//
// Adapted from agentbox's keys broker (internal/keys/keys.go, github.com/dbabi/agentbox, Apache-2.0, same owner):
// the request path and the reply relay are the same; the ledger, rootd and auditd hooks are gone, and a canary in a
// request is blocked here, where agentbox only alerts.
package gateway

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/metrics"
	"github.com/dbabi/agent-gateway/internal/schema"
	"github.com/dbabi/agent-gateway/internal/session"
)

// Upstream is one vendor: its base URL and the real key the gateway injects.
type Upstream struct {
	Base *url.URL // https://api.anthropic.com, or a stand-in
	Key  string
}

// Caps bound what one request may cost the gateway.
type Caps struct {
	MaxBody     int64         // a request body as sent, and decoded
	MaxReply    int64         // a reply's bytes, buffered or streamed
	MaxBodies   int           // request bodies read and checked at once, across every session; half (at least 1) per session
	BodyTimeout time.Duration // a request body must arrive within this of the request's own arrival
}

// slotWait bounds the wait for a body slot, and so does half of BodyTimeout, so a body that got one late still has
// at least half its time to arrive. Past it, the request gets 503 body_slots, which the client may retry.
const slotWait = 5 * time.Second

// DefaultCaps are agentbox's: Anthropic's own 32 MiB request limit, 64 MiB of reply, 6 bodies at once.
var DefaultCaps = Caps{MaxBody: 32 << 20, MaxReply: 64 << 20, MaxBodies: 6, BodyTimeout: 60 * time.Second}

// Server is the model-API handler.
type Server struct {
	Policy    *schema.Policy // the default: a session's own policy (#16), if it has one, replaces it
	Sessions  *session.Store
	Upstreams map[string]Upstream // "anthropic", "openai"
	Transport http.RoundTripper   // pinned dialing (egress.Dialer.Transport); tests use their own
	Audit     *audit.Log
	Caps      Caps
	Metrics   *metrics.Set // nil: none

	mu     sync.Mutex // Policy, Caps and bodies, which Reload changes while the Server serves
	once   sync.Once
	bodies chan struct{} // the body slots; each session's share of them is its own (Session.Share)
	pre    *audit.Quota  // on the refusals made before a session is known, on a shared listener
}

// preAuthPerSec bounds the audit records and log lines of refusals made before a session is known (404 endpoint, 401
// session) on a shared listener: any local process can make those as fast as it can connect. Past that many at once
// and then that many a second, such a refusal is only counted, and one record a second says how many there were. The
// proxy's refusals with no session have the same quota. A session's own socket has quotas of its own.
const preAuthPerSec = audit.PreSessionPerSec

// Handler serves every route on a shared listener, where the key of any live session is taken. Policy and Caps change
// after it or SessionHandler is called only through Reload; the sessions in Sessions may, since the Store is safe for
// concurrent use, and a session added later gets its share of the body slots at its first request. It panics if
// Policy, Sessions, Audit or Transport is nil, or an Upstream has no Base, each of which would panic in every request
// it reached.
func (s *Server) Handler() http.Handler {
	s.setup()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, nil) })
}

// SessionHandler serves every route on ss's own socket (#82), as Handler does, but takes only ss's key, and only while
// ss is live. Another session's key or canary, live or in its tomb, gets 403 wrong_session and an alert record. Any
// other key gets 401 session, and so does ss's own once ss has ended. deny bounds the records of its refusals, and
// their DENY lines, in place of the quota on refusals made before a session is known; alerts bounds, apart, its
// wrong_session alerts and the records of its canary refusals (a request or a reply that carried one of ss's
// canaries), so a flood of other refusals can't hide a key replay or an exfiltration attempt (#97). A nil quota bounds
// nothing. It panics as Handler does.
func (s *Server) SessionHandler(ss *session.Session, deny, alerts *audit.Quota) http.Handler {
	s.setup()
	o := &own{ss, deny, alerts}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, o) })
}

// own is a session's own socket: the session, and the quotas on the records made there.
type own struct {
	ss           *session.Session
	deny, alerts *audit.Quota
}

// setup refuses an incomplete Server, and makes the body slots once.
func (s *Server) setup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Policy == nil || s.Sessions == nil || s.Audit == nil || s.Transport == nil {
		panic("gateway: a Server needs its Policy, Sessions, Audit and Transport")
	}
	for v, up := range s.Upstreams {
		if up.Base == nil {
			panic("gateway: upstream " + v + " has no Base")
		}
	}
	s.once.Do(func() {
		s.bodies = make(chan struct{}, max(s.Caps.MaxBodies, 1))
		s.pre = audit.NewQuota(preAuthPerSec, preAuthPerSec, s.suppressed)
	})
}

// share is ss's share of the body slots, half of them (at least 1), made at its first request, and again at its first
// request after a Reload that changed their number.
func (s *Server) share(ss *session.Session) chan struct{} {
	s.mu.Lock()
	n := s.Caps.MaxBodies
	s.mu.Unlock()
	return ss.Share(max(n/2, 1))
}

// Reload makes c the caps of each request that starts after it, and p the default policy of each request whose body
// is in after it (#17), as a session's own (#16) is that of the session its key finds then: the policy plays no part
// once a request is forwarded, and read at the start, it would hold for a body that trickles in for up to
// body_timeout_s after a reload that tightened it. A request in flight keeps the caps it started with, its reply cap
// too, and gives a body slot it holds back to the slots it took it from, so for as long as its body takes, a
// max_bodies that the reload lowered can leave more bodies in flight than it allows.
func (s *Server) Reload(p *schema.Policy, c Caps) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.MaxBodies != s.Caps.MaxBodies {
		s.bodies = make(chan struct{}, max(c.MaxBodies, 1))
	}
	s.Policy, s.Caps = p, c
}

// req is one request's state, for its refusal and its audit records.
type req struct {
	id      string
	vendor  string
	path    string
	session *session.Session
	own     *own           // the session's own socket the request came on, or nil on a shared listener
	policy  *schema.Policy // the policy once the body is in: the session's own (#16), or the default
	caps    Caps           // the caps at the request's start, which it keeps to its end
	start   time.Time
	read    bool // the body was read whole: only then may the connection serve another request
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return "gw_" + hex.EncodeToString(b)
}

func vendorOf(p string) string {
	if strings.HasPrefix(p, "/openai/") {
		return "openai"
	}
	return "anthropic"
}

// serve answers one request. o is the session's own socket it came on, or nil on a shared listener.
func (s *Server) serve(w http.ResponseWriter, r *http.Request, o *own) {
	s.mu.Lock()
	q := &req{id: newID(), vendor: vendorOf(r.URL.Path), path: r.URL.Path, own: o, caps: s.Caps, start: time.Now()}
	bodies := s.bodies
	s.mu.Unlock()
	if r.Method == http.MethodHead && r.URL.Path == schema.Hello && r.URL.RawQuery == "" && r.ContentLength == 0 {
		w.Header().Set("Content-Length", "0")
		return // a probe with a body is no probe: it gets the 404 below, which closes the connection
	}
	ep, ok := schema.Endpoints[r.URL.Path]
	if !ok || r.Method != ep.Method || !(r.URL.RawQuery == "" || ep.BetaQuery && r.URL.RawQuery == "beta=true") {
		q.path = "" // not one of ours: never echo it into the audit log
		s.deny(w, q, http.StatusNotFound, "endpoint", "", "", "")
		return
	}
	q.path = ep.Path
	s.Metrics.Request(q.vendor, ep.Path)
	k := clientKey(r.Header)
	q.session = s.Sessions.Find(k)
	if o != nil && q.session != o.ss {
		q.session = nil // no session is known, as for a 401
		if owner, live, ok := s.Sessions.Owner(k); ok && owner != o.ss.Name {
			s.wrongSession(q, owner, live)
			s.deny(w, q, http.StatusForbidden, "wrong_session", "", "", "")
			return
		}
	}
	if q.session == nil {
		s.deny(w, q, http.StatusUnauthorized, "session", "", "", "")
		return
	}
	q.session.Counts().Requests.Add(1)
	release, ok := q.session.TryLLM()
	if !ok {
		s.deny(w, q, http.StatusTooManyRequests, "session_requests", "", "", "")
		return
	}
	defer release()
	// one of the session's share of the body slots, then a body slot: a session that stalls its bodies holds only
	// its share
	wait := slotWait
	if q.caps.BodyTimeout > 0 {
		wait = min(wait, q.caps.BodyTimeout/2)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	share := s.share(q.session)
	ok = s.take(r.Context(), share, timer.C, "share")
	if ok && !s.take(r.Context(), bodies, timer.C, "body") {
		<-share
		ok = false
	}
	if !ok {
		if r.Context().Err() != nil {
			panic(http.ErrAbortHandler) // the agent left: no reply at all, as for client_gone below
		}
		s.deny(w, q, http.StatusServiceUnavailable, "body_slots", "", "", "")
		return
	}
	var c schema.Checked
	var rj *schema.Rejection
	var slot string
	err := func() error {
		defer func() { <-bodies; <-share }() // on a panic too: a slot not given back is lost for good
		body, err := s.readBody(w, r, q)
		if err == nil {
			s.mu.Lock()
			q.policy = s.Policy
			s.mu.Unlock()
			// a session's own policy replaces the default (#16), as the session its key finds now has it: a reload
			// may have given it another
			if ss := s.Sessions.Find(k); ss != nil && ss.Policy != nil {
				q.policy = ss.Policy
			}
			c, rj = schema.Validate(ep, body, q.policy)
			slot = s.requestCanary(r, q.session, ep.Vendor, c.Body) // the costliest check, so within the slot too
		}
		return err
	}()
	q.read = err == nil
	var capped *capError
	switch {
	case errors.As(err, &capped):
		s.deny(w, q, capped.status, capped.what, "", "", "")
		return
	case errors.Is(err, errEncoding):
		s.deny(w, q, http.StatusBadRequest, "field", "/", "Content-Encoding: only identity and gzip are accepted", "")
		return
	case err != nil: // a body cut short, or a bad chunk; if the client left, the refusal's write fails, and its record stays
		s.deny(w, q, http.StatusBadRequest, "field", "/", "the request body could not be read", "")
		return
	}
	// the canaries first: a refusal of the betas or the schema would quote a canary used as a beta or a key name
	if slot != "" {
		s.deny(w, q, http.StatusForbidden, "canary", "", "", slot)
		return
	}
	if b := schema.CheckBetas(ep.Vendor, r.Header.Values(betaHeader(ep.Vendor)), q.policy); b != nil {
		s.reject(w, q, b)
		return
	}
	if rj != nil {
		s.reject(w, q, rj)
		return
	}
	up, ok := s.Upstreams[ep.Vendor]
	if !ok || up.Key == "" {
		s.deny(w, q, http.StatusBadGateway, "upstream_key", "", "", "")
		return
	}
	// the key must still find a live session: a revoke, a TTL or a reload may have ended it while the body came, and a
	// body held back would carry a dead key's request to the vendor
	if s.Sessions.Find(k) == nil {
		s.deny(w, q, http.StatusUnauthorized, "session", "", "", "")
		return
	}
	sum := sha256.Sum256(c.Body)
	if err := s.Audit.Write(map[string]any{"type": "llm", "id": q.id, "decision": "allow", "session": q.session.Name,
		"vendor": ep.Vendor, "endpoint": ep.Path, "model": c.Model, "stream": c.Stream, "server_tools": c.Server,
		"body": map[string]any{"sha256": hex.EncodeToString(sum[:]), "len": len(c.Body)}}); err != nil {
		log.Printf("%s: audit: %v", q.id, err)
		s.deny(w, q, http.StatusServiceUnavailable, "audit_unavailable", "", "", "")
		return
	}
	sent := time.Now()
	resp, err := s.send(r, ep, c, up)
	if err != nil && r.Context().Err() != nil { // the agent's leaving canceled the upstream request
		s.Audit.Write(map[string]any{"type": "llm_end", "id": q.id, "session": q.session.Name, "outcome": "client_gone",
			"bytes": 0, "ms": time.Since(q.start).Milliseconds()})
		// no reply at all: net/http cancels the context of an agent that only half-closed too, and would answer it,
		// still reading, with an empty 200
		panic(http.ErrAbortHandler)
	}
	if err != nil {
		what := "unreachable"
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			what = "timeout"
		}
		log.Printf("%s: %s %s: %s", q.id, ep.Vendor, ep.Path, s.errText(err))
		s.deny(w, q, http.StatusBadGateway, "upstream", "", "", what)
		return
	}
	defer resp.Body.Close()
	s.Metrics.Upstream(ep.Vendor, resp.StatusCode, sent)
	n, outcome := s.relay(r.Context(), w, q, c.Stream, up.Key, resp)
	s.Metrics.ReplyBytes(ep.Vendor, n)
	s.Audit.Write(map[string]any{"type": "llm_end", "id": q.id, "session": q.session.Name, "status": resp.StatusCode,
		"outcome": outcome, "bytes": n, "ms": time.Since(q.start).Milliseconds()})
}

// take takes a slot of sem, unless wait fires or ctx ends first. A slot not free at once is a wait, which the metrics
// count, as one for slot, as it ends.
func (s *Server) take(ctx context.Context, sem chan struct{}, wait <-chan time.Time, slot string) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
	}
	defer s.Metrics.SlotWait(slot, time.Now())
	select {
	case sem <- struct{}{}:
		return true
	case <-wait:
	case <-ctx.Done():
	}
	return false
}

// clientKey is the placeholder key an agent sent: x-api-key, or a Bearer token (OpenAI's SDKs, and
// ANTHROPIC_AUTH_TOKEN).
func clientKey(h http.Header) string {
	if k := h.Get("X-Api-Key"); k != "" {
		return k
	}
	k, _ := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	return k
}

// requestCanary is the slot of the first of the session's canaries found in what would leave for vendor: the
// forwarded headers and the checked body. Never the client's auth headers, which always hold the session key and
// never leave.
func (s *Server) requestCanary(r *http.Request, ss *session.Session, vendor string, body []byte) string {
	sc := ss.Scanner()
	for _, k := range forwarded(vendor) {
		for _, v := range r.Header.Values(k) {
			sc.Write([]byte(v + "\n"))
		}
	}
	sc.Write(body)
	if h := sc.Hit(); h != "" {
		return h
	}
	// the body as the vendor's JSON parser reads it (escapes such as \n decoded), and as a tool reads the tool-call
	// arguments in it (decoded again), as unescapedViews has them. A form decoded with escapes that leave the hex digits
	// as they were has the hex view of the form before, which was read already.
	for range 2 {
		if bytes.IndexByte(body, '\\') < 0 {
			break
		}
		var sameHex bool
		if body, sameHex = unescape(body); sameHex {
			sc.ResetHex()
		} else {
			sc.Reset()
		}
		sc.Write(body)
		if h := sc.Hit(); h != "" {
			return h
		}
	}
	return ""
}

// capError is a cap a request body passed.
type capError struct {
	status int
	what   string
}

func (e *capError) Error() string { return "cap " + e.what }

var errEncoding = errors.New("unsupported Content-Encoding")

// readBody reads r's body within q's caps: at most MaxBody bytes as sent and, for a gzip body, at most MaxBody
// decoded, so a zip bomb stops at the cap; all within BodyTimeout of q's start, when the request arrived. It then lifts
// the read deadline, so a long streamed answer is not cut off.
//
// From agentbox internal/broker.ReadBody (Apache-2.0, same owner), with a plain deadline for its pacing.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, q *req) ([]byte, error) {
	rc := http.NewResponseController(w)
	if q.caps.BodyTimeout > 0 {
		rc.SetReadDeadline(q.start.Add(q.caps.BodyTimeout))
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, q.caps.MaxBody))
	var mb *http.MaxBytesError
	switch {
	case errors.As(err, &mb):
		return nil, &capError{http.StatusRequestEntityTooLarge, "body_bytes"}
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, &capError{http.StatusRequestTimeout, "read_timeout"}
	case err != nil:
		return nil, err
	}
	rc.SetReadDeadline(time.Time{})
	switch enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); {
	case len(r.Header.Values("Content-Encoding")) > 1:
		return nil, errEncoding
	case enc == "" || enc == "identity":
		return raw, nil
	case enc != "gzip":
		return nil, errEncoding
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errEncoding
	}
	zr.Multistream(false)
	out, err := io.ReadAll(io.LimitReader(zr, q.caps.MaxBody+1))
	if err != nil {
		return nil, errEncoding
	}
	if int64(len(out)) > q.caps.MaxBody {
		return nil, &capError{http.StatusRequestEntityTooLarge, "decoded_bytes"}
	}
	return out, nil
}

// reject is a schema refusal: 400, the vendor's status, for a beta value and a field outside the schema, so Claude
// Code retries without them; 403 for every other what (a URL, a server tool, mcp_servers, a model).
func (s *Server) reject(w http.ResponseWriter, q *req, r *schema.Rejection) {
	status := http.StatusForbidden
	if r.What == "beta_header" || (r.What == "field" && r.Wording != "") {
		status = http.StatusBadRequest
	}
	wording := r.Wording
	if r.What == "max_tokens" {
		wording = "max_tokens: at most " + strconv.FormatInt(r.Limit, 10)
	}
	s.deny(w, q, status, r.What, r.Ptr, wording, r.Name)
}

// errorType is the vendor's error type for status: what an SDK reads to pick its exception.
func errorType(status int) string {
	switch status {
	case 400:
		return "invalid_request_error"
	case 401:
		return "authentication_error"
	case 403:
		return "permission_error"
	case 404:
		return "not_found_error"
	case 408:
		return "timeout_error"
	case 413:
		return "request_too_large"
	case 429:
		return "rate_limit_error"
	case 503:
		return "overloaded_error"
	}
	return "api_error"
}

// rePtr is a JSON pointer the audit log and a refusal may carry: segments in the vendors' grammar, or indexes.
var rePtr = regexp.MustCompile(`^(?:/(?:[A-Za-z_$][A-Za-z0-9_$.-]{0,63}|[0-9]{1,9}))*/?$`)

// deny writes a refusal in the vendor's error envelope, with an Agent-Gateway-Denial header, and audits it. what,
// ptr, wording and name come from closed vocabularies or grammar-checked request bytes: never a value. name is a
// closed-vocabulary name (a model, a type, a beta) or a canary's slot. Request bytes that hold a key or a canary
// (audit.Log.Holds) are dropped. A refusal made before the body is read whole closes the connection, and one made
// before a session is known is only counted past preAuthPerSec a second (s.pre). On a session's own socket, every
// refusal is only counted once that socket's quota for it is spent: alerts for a canary refusal, deny for the rest.
func (s *Server) deny(w http.ResponseWriter, q *req, status int, what, ptr, wording, name string) {
	if !rePtr.MatchString(ptr) {
		ptr = ""
	}
	for _, p := range []*string{&ptr, &wording, &name} { // key names the client chose, in any of them
		if s.Audit.Holds(*p) {
			*p = ""
		}
	}
	s.Metrics.Denial(q.vendor, what) // every one, under a quota or not
	rec := map[string]any{"type": "llm", "id": q.id, "decision": "deny", "status": status, "what": what, "vendor": q.vendor}
	if q.path != "" {
		rec["endpoint"] = q.path
	}
	if q.session != nil {
		rec["session"] = q.session.Name
		q.session.Counts().Denials.Add(1)
	}
	if q.own != nil {
		rec["socket"] = q.own.ss.Name
	}
	if ptr != "" {
		rec["ptr"] = ptr
	}
	if name != "" {
		rec["name"] = name
	}
	var ok bool
	switch {
	case q.own != nil: // a session's own socket: every refusal there is under one of its quotas (#97)
		quota := q.own.deny
		if what == "canary" || what == "canary_reply" { // an exfiltration attempt: no flood of 401s may hide it
			quota = q.own.alerts
		}
		ok = quota.Allow()
	case q.session != nil:
		ok = true
	default:
		ok = s.pre.Allow()
	}
	if ok {
		if err := s.Audit.Write(rec); err != nil {
			log.Printf("%s: audit: %v", q.id, err)
		}
		log.Printf("DENY %s status=%d what=%s ptr=%s", q.id, status, what, ptr)
	}
	msg := "agent-gateway " + what
	if wording != "" {
		msg += ": " + wording
	} else if ptr != "" {
		msg += " at " + ptr
	}
	var body []byte
	gw := map[string]any{"what": what, "id": q.id}
	if ptr != "" {
		gw["ptr"] = ptr
	}
	if q.vendor == "openai" {
		body, _ = json.Marshal(map[string]any{"error": map[string]any{"message": msg, "type": errorType(status), "param": nilIfEmpty(ptr),
			"code": what}, "agent_gateway": gw})
	} else {
		body, _ = json.Marshal(map[string]any{"type": "error", "error": map[string]any{"type": errorType(status), "message": msg},
			"agent_gateway": gw})
	}
	h := w.Header()
	h.Set("Agent-Gateway-Denial", "what="+what+" id="+q.id)
	h.Set("Content-Type", "application/json")
	h.Set("X-Should-Retry", strconv.FormatBool(status == http.StatusTooManyRequests || what == "body_slots"))
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if !q.read {
		// one connection can't pipeline refusals, and net/http, which drains an unread body before it reuses or
		// closes a connection, must not wait for one the client holds back
		h.Set("Connection", "close")
		http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	w.WriteHeader(status)
	w.Write(body)
}

// suppressed writes how many refusals made before a session was known had no record of their own: s.pre reports them
// once a second while it drops any.
func (s *Server) suppressed(n int) {
	if err := s.Audit.Write(map[string]any{"type": "llm", "decision": "deny", "suppressed": n}); err != nil {
		log.Printf("audit: %v", err)
	}
	log.Printf("DENY suppressed=%d refusals before a session, past %d a second", n, preAuthPerSec)
}

// Flush writes the count of suppressed refusals now, not when its second is up. Call it once no request is left and
// before the audit log closes: the process may exit before the timer fires.
func (s *Server) Flush() { s.pre.Flush() }

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// forwardHeaders are the client headers the gateway passes on to either vendor, besides the key it injects: the API
// version and the content negotiation. Each vendor also gets its own betas, and no other's (forwarded). Client auth
// never goes: the placeholder key, an Authorization header, a cookie. Nor does the client's Content-Type: a POST goes
// as application/json, the one type its body was checked as.
var (
	forwardHeaders = []string{"Accept", "Anthropic-Version", "User-Agent",
		"X-Openai-Internal-Codex-Responses-Lite"} // Codex's request format; only "true" passes
	reVersion = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// betaHeader is the header that carries vendor's betas: the one CheckBetas checks for it.
func betaHeader(vendor string) string {
	if vendor == "openai" {
		return "Openai-Beta"
	}
	return "Anthropic-Beta"
}

// forwarded is the client headers that go to vendor: forwardHeaders, and its own betas, the only ones checked.
func forwarded(vendor string) []string {
	return append([]string{betaHeader(vendor)}, forwardHeaders...)
}

// send is the upstream request: the checked body, the forwarded headers and the injected key.
func (s *Server) send(r *http.Request, ep schema.Endpoint, c schema.Checked, up Upstream) (*http.Response, error) {
	u := *up.Base
	u.Path = strings.TrimSuffix(u.Path, "/") + ep.Path
	u.RawQuery = r.URL.RawQuery // only beta=true reaches here
	var body io.Reader
	if ep.Method == http.MethodPost {
		body = bytes.NewReader(c.Body)
	}
	out, err := http.NewRequestWithContext(r.Context(), ep.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for _, k := range forwarded(ep.Vendor) {
		for _, v := range r.Header.Values(k) {
			if k == "Anthropic-Version" && !reVersion.MatchString(v) || k == "X-Openai-Internal-Codex-Responses-Lite" && v != "true" {
				continue
			}
			out.Header.Add(k, v)
		}
	}
	if ep.Vendor == "anthropic" {
		out.Header.Set("X-Api-Key", up.Key)
	} else {
		out.Header.Set("Authorization", "Bearer "+up.Key)
	}
	out.Header.Set("Accept-Encoding", "identity") // the reply is scanned as sent: no compressed bytes
	if ep.Method == http.MethodPost {
		out.Header.Set("Content-Type", "application/json")
	} else {
		out.ContentLength = 0
	}
	return s.Transport.RoundTrip(out)
}

// hopHeaders never pass from the vendor to the agent.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding",
	"Upgrade", "Content-Length", "Set-Cookie"}

// relay sends the vendor's reply on to the agent and returns the bytes it passed and how it ended. A 401 or 403 is
// upstream{auth} with no upstream byte; Agent-Gateway-* headers go. A reply that carries the real key in any form
// never reaches the agent: refused if it is found before the head goes out, else the stream is cut. A reply that
// carries one of the session's canaries is refused or cut the same way. A stream that is cut, or that breaks
// upstream, ends broken for the agent too. ctx is the agent's request's: once it is done, a read error means the
// agent left. stream is whether the request asked for a stream.
func (s *Server) relay(ctx context.Context, w http.ResponseWriter, q *req, stream bool, key string, resp *http.Response) (int64, string) {
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		log.Printf("%s: upstream %d: the key was refused", q.id, resp.StatusCode)
		s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "auth")
		return 0, "upstream_auth"
	}
	m := newMatcher(key)
	sc := q.session.Scanner()
	// the headers in the order the agent gets them, sorted by name: as the lines it reads, "name: value", and the names
	// and the values apart, each on a line of its own, so a secret in a name is found too, and so is one split between
	// a name and its value, or across two names or two values, as one split across two lines of a body is
	var lines, names, values []byte
	for _, k := range slices.Sorted(maps.Keys(resp.Header)) {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "Agent-Gateway-") {
			delete(resp.Header, k)
			continue
		}
		names = append(names, k+"\n"...)
		for _, v := range resp.Header[k] {
			lines = append(lines, k+": "+v+"\n"...)
			values = append(values, v+"\n"...)
		}
	}
	texts := [][]byte{lines, names, values}
	if slices.ContainsFunc(texts, func(t []byte) bool { return m.contains(string(t)) }) {
		s.alert(q, "reflect", "header")
		s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "reflect")
		return 0, "reflect"
	}
	for _, t := range texts {
		sc.Write(t)
	}
	if slot := sc.Hit(); slot != "" {
		s.alert(q, "canary_reply", "header")
		s.deny(w, q, http.StatusBadGateway, "canary_reply", "", "", slot)
		return 0, "canary_reply"
	}
	// every value goes to the agent, so every value is checked: a client may decode each coding listed, or read the
	// body as any type listed
	if enc := resp.Header.Values("Content-Encoding"); len(enc) > 1 || len(enc) == 1 && !strings.EqualFold(enc[0], "identity") {
		log.Printf("%s: upstream sent Content-Encoding %q", q.id, enc)
		s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "encoding") // it was asked for identity, and can't be scanned
		return 0, "encoding"
	}
	// a client reads two lines as one value, joined by a comma, so one line that lists two types is refused too (and
	// so is a comma in a quoted parameter, which no vendor sends)
	ct := strings.Join(resp.Header.Values("Content-Type"), ",")
	if strings.Contains(ct, ",") {
		log.Printf("%s: upstream sent %d Content-Type values", q.id, strings.Count(ct, ",")+1)
		s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "content_type") // the checks read the body as one type only
		return 0, "content_type"
	}
	// the checks read a reply as UTF-8, and an SDK decodes an error body by the charset its type names (httpx's
	// Response.text), so a type that names one must name utf-8, in a value that parses
	if strings.Contains(strings.ToLower(ct), "charset") {
		if _, ps, err := mime.ParseMediaType(ct); err != nil || !strings.EqualFold(ps["charset"], "utf-8") {
			log.Printf("%s: upstream sent a charset other than utf-8", q.id)
			s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "charset")
			return 0, "charset"
		}
	}
	h := w.Header()
	for k, vs := range resp.Header {
		if !slices.Contains(hopHeaders, http.CanonicalHeaderKey(k)) {
			h[k] = vs
		}
	}
	clear := func() {
		for k := range h {
			delete(h, k)
		}
	}
	var n, seen int64
	// abort ends the reply broken, as a break on the vendor's side would: the agent's read fails, so it can't take what
	// it got for the whole reply. Before the head goes out, the agent gets no reply at all.
	abort := func(outcome string) {
		s.Metrics.ReplyBytes(q.vendor, n)
		s.Audit.Write(map[string]any{"type": "llm_end", "id": q.id, "session": q.session.Name, "status": resp.StatusCode,
			"outcome": outcome, "bytes": n, "ms": time.Since(q.start).Milliseconds()})
		panic(http.ErrAbortHandler)
	}
	// the request, not the reply's type, says how the agent reads a 2xx reply: an SDK that asked for a stream reads it
	// as SSE whatever its type, and one that did not reads it as JSON
	if !stream || resp.StatusCode/100 != 2 {
		b, err := io.ReadAll(io.LimitReader(resp.Body, q.caps.MaxReply+1))
		switch {
		case err != nil && ctx.Err() != nil: // the agent's leaving ended the read: no refusal, and no log line
			abort("client_gone")
		case err != nil:
			clear()
			s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "unreachable")
			return 0, "upstream_read"
		case int64(len(b)) > q.caps.MaxReply:
			clear()
			s.deny(w, q, http.StatusBadGateway, "reply_bytes", "", "", "")
			return 0, "reply_bytes"
		}
		// b as sent, as the client's JSON parser reads it, and as a tool reads OpenAI's tool-call arguments in it
		views := append([][]byte{b}, unescapedViews(b)...)
		if slices.ContainsFunc(views, func(v []byte) bool { return m.contains(string(v)) }) {
			clear()
			s.alert(q, "reflect", "body")
			s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "reflect")
			return 0, "reflect"
		}
		sc.Write(b)
		slot := sc.Hit()
		for _, v := range views[1:] {
			sc.Reset()
			sc.Write(v)
			slot = cmp.Or(slot, sc.Hit())
		}
		if slot != "" {
			clear()
			s.alert(q, "canary_reply", "body")
			s.deny(w, q, http.StatusBadGateway, "canary_reply", "", "", slot)
			return 0, "canary_reply"
		}
		// the checks read b as UTF-8, and so must the agent: a JSON parser that reads bytes takes a NUL for UTF-16 or
		// UTF-32 (Python's json.loads, which httpx's Response.json calls), and JSON in UTF-8 holds none
		if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
			clear()
			s.deny(w, q, http.StatusBadGateway, "upstream", "", "", "charset")
			return 0, "charset"
		}
		h.Set("Content-Length", strconv.Itoa(len(b)))
		w.WriteHeader(resp.StatusCode)
		w.Write(b)
		return int64(len(b)), "ok"
	}
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	rc.Flush()
	// the joined text of the delta events, what the client reads once it joins them: as each event's JSON decodes it,
	// for text, and decoded again (jm2, js2), as a tool reads partial_json and arguments, which are JSON. The tool
	// decodes them joined, so an escape split between two deltas waits in unesc for the second (#12).
	var joined sseText
	var unesc unescaper
	jm, js := newMatcher(key), q.session.Scanner()
	jm2, js2 := newMatcher(key), q.session.Scanner()
	us := q.session.Scanner() // the events that go out, JSON-unescaped
	var pending []byte
	buf := make([]byte, 32<<10)
	for {
		k, err := resp.Body.Read(buf)
		end := errors.Is(err, io.EOF)
		if k > 0 || end {
			seen += int64(k)
			sc.Write(buf[:k])
			out, found := m.feed(buf[:k])
			text, why := joined.feed(buf[:k])
			if end { // a last line or event with no end is read too, before it goes out
				t, w := joined.feed([]byte("\n\n"))
				text, why = append(text, t...), cmp.Or(why, w)
			}
			_, jfound := jm.feed(text)
			js.Write(text)
			txt := unesc.feed(text, end)
			_, jfound2 := jm2.feed(txt)
			js2.Write(txt)
			// while the joined text ends in what could start the key, or in an escape still open, its events wait: the
			// event that would complete it is cut, and the ones before it never reached the agent either. Only whole
			// events go out, since the joined view reads an event only at its end: the rest of an event waits for it.
			pending = append(pending, out...)
			e := min(joined.end-n, int64(len(pending)))
			switch {
			case end:
				pending = append(pending, m.rest()...)
				e = int64(len(pending)) // nothing can complete the key any more
			case len(jm.tail) > 0 || len(jm2.tail) > 0 || len(unesc.open) > 0:
				e = 0
			}
			// what goes out, as the client's JSON parser reads each event, delta or not (message_start, error), and
			// as a tool reads OpenAI's tool-call arguments in one (response.completed)
			esc := false
			for _, v := range unescapedViews(pending[:e]) {
				esc = esc || m.contains(string(v))
				us.Write(v)
			}
			cut := ""
			switch {
			case found, jfound, jfound2, esc:
				cut = "reflect"
			case sc.Hit() != "", js.Hit() != "", js2.Hit() != "", us.Hit() != "":
				cut = "canary_reply"
			case why != "": // an event the joined view can't read
				cut = why
			case seen > q.caps.MaxReply:
				cut = "reply_bytes"
			}
			if cut != "" {
				s.alert(q, cut, "stream")
				// a refusal too, though its 200 went out: no header names it, so it counts by its alert's reason
				s.Metrics.Denial(q.vendor, cut)
				q.session.Counts().Denials.Add(1)
				abort(cut) // the agent sees a cut stream, never the bytes that held the match
			}
			if e > 0 {
				wn, werr := w.Write(pending[:e])
				n += int64(wn)
				pending = append(pending[:0], pending[e:]...)
				if werr != nil {
					return n, "client_gone"
				}
				rc.Flush()
			}
		}
		if err != nil {
			if !end {
				outcome := "client_gone" // the agent's leaving ended the upstream request
				if ctx.Err() == nil {
					outcome = "upstream_cut"
					log.Printf("%s: stream: %s", q.id, s.errText(err))
				}
				abort(outcome) // what was held back stays held
			}
			break
		}
	}
	return n, "ok"
}

// errText is an upstream error's text for the process log, unless it holds a secret in a form the audit log finds:
// Go's HTTP client quotes the upstream's bytes in its errors (a malformed status line, a header line with no colon, a
// bad chunked trailer), and an upstream may send the injected key back there. It quotes them with %q, so the text is
// read with %q's escapes dropped too, as the canary scan drops the bytes they stand for.
func (s *Server) errText(err error) string {
	if t := err.Error(); !s.Audit.Holds(t) && !s.Audit.Holds(reEscape.ReplaceAllString(t, "")) {
		return t
	}
	return "an error that quotes a secret value, left out"
}

// reEscape is an escape %q writes for a byte or rune it does not print as is.
var reEscape = regexp.MustCompile(`\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8}|[abfnrtv])`)

// alert logs and audits a reply the gateway refused or cut: the real key reflected, a canary, too many bytes, or an
// event the joined view can't read.
func (s *Server) alert(q *req, reason, where string) {
	fate := "none of it reached the agent"
	if where == "stream" {
		fate = "the stream was cut; bytes before the cut may have reached the agent"
	}
	log.Printf("ALERT %s: %s in the %s reply (%s); %s", q.id, reason, q.vendor, where, fate)
	s.Audit.Write(map[string]any{"type": "alert", "id": q.id, "session": q.session.Name, "reason": reason, "where": where})
}

// wrongSession logs and audits a key or canary of session owner (live, or in its tomb) sent on another session's own
// socket, as from a template saved with it (#82). The 403 that follows never names owner. The alert is under the
// socket's quota for alerts, apart from its refusals' (#97).
func (s *Server) wrongSession(q *req, owner string, live bool) {
	if !q.own.alerts.Allow() {
		return
	}
	log.Printf("ALERT %s: wrong_session: a key or canary of session %s (live %v) on session %s's gw.sock", q.id, owner, live, q.own.ss.Name)
	s.Audit.Write(map[string]any{"type": "alert", "id": q.id, "reason": "wrong_session", "where": "gw.sock", "socket": q.own.ss.Name,
		"owner": owner, "live": live})
}
