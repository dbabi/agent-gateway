// Package session is who is calling: each agent session holds a placeholder key that is no credential for any vendor,
// and the gateway knows it by that key. The key is also the session's first canary: it is exactly what an agent that
// tries to leak "its API key" would send out, so a request body or reply that carries it is blocked. A session may
// hold more canaries, decoys planted where an agent looks for credentials (a fake GITHUB_TOKEN, ~/.netrc).
//
// Sessions come from the config file, until a reload of it puts its new sessions in their place, or from the admin
// socket, which adds and revokes them at run time, each with an optional TTL. Either may give a session a policy of its
// own (#16). A session that ends (a revoke, its TTL, or a reload that drops it) leaves a tomb that holds its values for
// TombTTL: while it lasts, no new session may use them.
package session

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/schema"
)

// Session is one agent session.
type Session struct {
	Name     string
	Key      string         // the placeholder key the agent sends as its API key
	Canaries []string       // more decoys; the key is always a canary too
	Policy   *schema.Policy // the session's own (#16), which replaces the gateway's default; nil: the default
	llm      *slots         // in-flight model requests
	conns    *slots         // proxy tunnels
	fixed    bool           // from the config file: never revoked, never expires
	expires  time.Time      // zero: no TTL
	share    chan struct{}
	counts   *Counts
}

// Counts are a session's own counts, for the metrics (#18): its model API requests, their refusals, and its proxy
// tunnels. They live and end with the session, so the metrics list only live sessions.
type Counts struct{ Requests, Denials, Tunnels atomic.Int64 }

// Counts are s's counts, made when the Store took s, or the old session's when a reload made s in its place (Reload).
func (s *Session) Counts() *Counts { return s.counts }

// Scanner is a fresh scanner for every canary of s: Hit names "key" or "canaries[i]", never a value.
func (s *Session) Scanner() *canary.Set {
	names, vals := []string{"key"}, []string{s.Key}
	for i, c := range s.Canaries {
		names, vals = append(names, "canaries["+strconv.Itoa(i)+"]"), append(vals, c)
	}
	return canary.NewSet(names, vals)
}

// Secrets are s's values, for audit.Log.Forbid.
func (s *Session) Secrets() []string { return append([]string{s.Key}, s.Canaries...) }

// TryLLM takes one of s's in-flight model request slots; release gives it back. ok is false when all are taken.
func (s *Session) TryLLM() (release func(), ok bool) { return s.llm.try() }

// TryConn takes one of s's proxy tunnel slots.
func (s *Session) TryConn() (release func(), ok bool) { return s.conns.try() }

// slots counts what a session has in flight against a most that every session of its store shares, and that a reload
// of the config changes (#17): a lower one holds back new requests until enough of those in flight end.
type slots struct {
	n    atomic.Int64
	most *atomic.Int64
}

func (s *slots) try() (func(), bool) {
	if s.n.Add(1) > s.most.Load() {
		s.n.Add(-1)
		return nil, false
	}
	return func() { s.n.Add(-1) }, true
}

// shareMu guards every Session's share. A Session holds no lock itself: NewStore and the config copy Sessions.
var shareMu sync.Mutex

// Share is s's share of the gateway's body slots, made with room for n at its first use, so a session added after the
// gateway started gets one too. Another n, after a reload changed max_bodies, makes a new share; a request that holds a
// slot of the old one gives it back there.
func (s *Session) Share(n int) chan struct{} {
	shareMu.Lock()
	defer shareMu.Unlock()
	if cap(s.share) != n {
		s.share = make(chan struct{}, n)
	}
	return s.share
}

const (
	// TombTTL is how long an ended session's values stay taken, and forbidden in the audit log.
	TombTTL = time.Hour
	// MaxTombs bounds the tombs: past it, Sweep drops the oldest first. Each value the audit log forbids costs every
	// record about 3.5 µs, so 128 tombs and 64 live sessions cost about 0.7 ms a record, where 256 tombs would cost
	// about 1.1 ms (results/audit/forbid-count/bench.txt).
	MaxTombs = 128
)

// nameRe is an added session's name; config names are not checked. Both share one name space.
var nameRe = regexp.MustCompile(`^[a-z0-9-]{1,48}$`)

// Store finds sessions by key. It is safe for concurrent use.
type Store struct {
	mu         sync.RWMutex
	llm, conns atomic.Int64          // each session's caps, which Reload changes
	by         map[string]*Session   // sessions by name, until they end: a revoke, or the Sweep after their TTL
	vals       map[[32]byte]*Session // the sha256 of every value of every live or tombstoned session
	tombs      []tomb                // oldest first
	now        func() time.Time
}

// tomb is an ended session, whose values stay taken until until.
type tomb struct {
	s     *Session
	until time.Time
}

// NewStore checks every session: a unique name, a key that is a valid canary (24 to 512 URL-safe characters), valid
// and unique canaries. llm and conns are each session's caps on in-flight model requests and proxy tunnels.
func NewStore(ss []Session, llm, conns int) (*Store, error) {
	if llm < 1 || conns < 1 {
		return nil, errors.New("session caps must be at least 1")
	}
	st := &Store{by: map[string]*Session{}, vals: map[[32]byte]*Session{}, now: time.Now}
	st.llm.Store(int64(llm))
	st.conns.Store(int64(conns))
	for i := range ss {
		s := ss[i]
		if s.Name == "" || st.by[s.Name] != nil {
			return nil, fmt.Errorf("session %d: a unique name is required", i)
		}
		if err := st.check(&s); err != nil {
			return nil, err
		}
		s.fixed = true
		st.insert(&s, 0)
	}
	return st, nil
}

// check refuses a value of s that is no valid canary, or that s, a live session or a tomb already holds.
func (st *Store) check(s *Session) error {
	seen := map[string]bool{}
	for j, v := range s.Secrets() {
		if !canary.Valid(v) {
			return fmt.Errorf("session %s: value %d is not %d to %d URL-safe characters (mint one with agent-gateway mint)",
				s.Name, j, canary.MinLen, canary.MaxLen)
		}
		if seen[v] || st.vals[sha256.Sum256([]byte(v))] != nil {
			return fmt.Errorf("session %s: value %d is used twice", s.Name, j)
		}
		seen[v] = true
	}
	return nil
}

// insert makes s's slots and counts, sets its expiry (ttl 0: none) and makes it findable.
func (st *Store) insert(s *Session, ttl time.Duration) {
	s.llm, s.conns, s.counts = &slots{most: &st.llm}, &slots{most: &st.conns}, &Counts{}
	if ttl > 0 {
		s.expires = st.now().Add(ttl)
	}
	st.by[s.Name] = s
	for _, v := range s.Secrets() {
		st.vals[sha256.Sum256([]byte(v))] = s
	}
}

// live reports whether s is in the store and its TTL, if any, has not run out.
func (st *Store) live(s *Session) bool {
	return st.by[s.Name] == s && (s.expires.IsZero() || st.now().Before(s.expires))
}

// end takes s out of the live sessions and leaves a tomb, which keeps its values taken.
func (st *Store) end(s *Session) {
	delete(st.by, s.Name)
	st.tombs = append(st.tombs, tomb{s, st.now().Add(TombTTL)})
}

// Find is the live session whose key is k, or nil: a revoked key, or one past its TTL, is refused at once, before any
// Sweep. The map is keyed by the value's hash, and the match is confirmed in constant time.
func (st *Store) Find(k string) *Session {
	st.mu.RLock()
	defer st.mu.RUnlock()
	s := st.vals[sha256.Sum256([]byte(k))]
	if s == nil || subtle.ConstantTimeCompare([]byte(s.Key), []byte(k)) != 1 || !st.live(s) {
		return nil
	}
	return s
}

// Owner names the session, live or in its tomb, that holds k as its key or one of its canaries: ok is false when none
// does, as for a real key, and for a value whose tomb is dropped. live says whether that session is still live. A
// session socket (#82) refuses another session's value with it, as wrong_session.
func (st *Store) Owner(k string) (name string, live, ok bool) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	s := st.vals[sha256.Sum256([]byte(k))]
	if s == nil || !slices.ContainsFunc(s.Secrets(), func(v string) bool { return subtle.ConstantTimeCompare([]byte(v), []byte(k)) == 1 }) {
		return "", false, false
	}
	return s.Name, st.live(s), true
}

// All is every session in the store, for Forbid.
func (st *Store) All() []*Session {
	st.mu.RLock()
	defer st.mu.RUnlock()
	out := make([]*Session, 0, len(st.by))
	for _, s := range st.by {
		out = append(out, s)
	}
	return out
}

// Add adds s with a TTL (0: none), with the checks NewStore makes, and refuses a value that a tomb holds or that real
// (the upstreams' real keys) holds. The name must match ^[a-z0-9-]{1,48}$. The same name with the same key, canaries
// and policy as a live added session is a no-op: added is false, err nil, and the first expiry stays. A name that is
// taken otherwise, even by a session whose TTL ran out and that no Sweep has ended yet, is an error.
func (st *Store) Add(s Session, ttl time.Duration, real ...string) (added bool, err error) {
	if !nameRe.MatchString(s.Name) {
		return false, errors.New("a session name is 1 to 48 of a-z, 0-9 and -") // quotes no name: it may be anything
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if old := st.by[s.Name]; old != nil {
		if !old.fixed && st.live(old) && subtle.ConstantTimeCompare([]byte(old.Key), []byte(s.Key)) == 1 &&
			slices.Equal(old.Canaries, s.Canaries) && old.Policy == s.Policy {
			return false, nil
		}
		return false, fmt.Errorf("session %s: the name is taken", s.Name)
	}
	if err := st.check(&s); err != nil {
		return false, err
	}
	for j, v := range s.Secrets() {
		if slices.Contains(real, v) {
			return false, fmt.Errorf("session %s: value %d is a real upstream key", s.Name, j)
		}
	}
	st.insert(&s, ttl)
	return true, nil
}

// Revoke ends the live added session name: its key is refused from now on. An unknown or ended name is no error
// (revoked false), and a config session is one.
func (st *Store) Revoke(name string) (revoked bool, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.by[name]
	switch {
	case s == nil:
		return false, nil
	case s.fixed:
		return false, fmt.Errorf("session %s is in the config file", name)
	case !st.live(s): // its TTL ran out: the next Sweep ends it
		return false, nil
	}
	st.end(s)
	return true, nil
}

// Reload makes from's sessions, a config file's (NewStore), the store's config sessions in place of the ones it holds,
// and from's caps every session's (#17). The sessions the admin socket added stay, and so do the tombs. A config
// session that from holds unchanged, by its name, key, canaries and policy (#16), stays as it is, with what it has in
// flight: a policy is told by its fields here, since each reading of the file makes its own. One whose canaries or
// policy alone changed is a new session with its key and from's policy, which counts what the old one has in flight
// against its caps, as if it stayed, and goes on with its Counts. Any other ends, as a revoke ends a session, and each
// leaves a tomb for the values from no longer holds. A name an added session holds, or a value an added session or a
// tomb holds, refuses the whole reload, and nothing changes. held are the values of from that the store's config
// sessions held too: the caller forbade every value of from in the audit log before the call, so a session's values
// are forbidden before it can be found, and undoes that once for each of held, so each value stays forbidden once for
// each session, live or in its tomb, that holds it.
func (st *Store) Reload(from *Store) (held []string, err error) {
	from.mu.RLock()
	defer from.mu.RUnlock()
	st.mu.Lock()
	defer st.mu.Unlock()
	next := map[[32]byte]bool{}
	for _, name := range slices.Sorted(maps.Keys(from.by)) { // sorted, so a refusal names the same session each time
		if s := st.by[name]; s != nil && !s.fixed {
			return nil, fmt.Errorf("session %s: the name is taken", name)
		}
		for j, v := range from.by[name].Secrets() {
			h := sha256.Sum256([]byte(v))
			if o := st.vals[h]; o != nil && !(o.fixed && st.by[o.Name] == o) { // an added session's, or a tomb's
				return nil, fmt.Errorf("session %s: value %d is used twice", name, j)
			}
			next[h] = true
		}
	}
	same := map[string]*Session{} // config sessions whose key from holds under their name, with other canaries or policy
	for name, s := range st.by {
		if !s.fixed {
			continue
		}
		if n := from.by[name]; n != nil && n.Key == s.Key {
			if slices.Equal(n.Canaries, s.Canaries) && reflect.DeepEqual(n.Policy, s.Policy) {
				held = append(held, s.Secrets()...)
				continue
			}
			same[name] = s
		}
		delete(st.by, name)
		ended := false
		for _, v := range s.Secrets() {
			if next[sha256.Sum256([]byte(v))] { // insert below points it at the session of from that holds it
				held = append(held, v)
			} else {
				ended = true
			}
		}
		if ended {
			st.tombs = append(st.tombs, tomb{s, st.now().Add(TombTTL)})
		}
	}
	for name, n := range from.by {
		if st.by[name] == nil {
			ns := &Session{Name: n.Name, Key: n.Key, Canaries: n.Canaries, Policy: n.Policy, fixed: true}
			st.insert(ns, 0)
			if old := same[name]; old != nil { // its key is served on: what it has in flight counts against its caps
				shareMu.Lock()
				ns.llm, ns.conns, ns.share = old.llm, old.conns, old.share
				shareMu.Unlock()
				ns.counts = old.counts // its metrics go on (#18): its requests in flight count there too
			}
		}
	}
	st.llm.Store(from.llm.Load())
	st.conns.Store(from.conns.Load())
	return held, nil
}

// Listed is one session that List names: never its key, a canary or a tomb.
type Listed struct {
	Name    string
	Expires time.Time // zero: no TTL
}

// List is the live sessions the admin socket added, sorted by name.
func (st *Store) List() []Listed {
	st.mu.RLock()
	defer st.mu.RUnlock()
	out := []Listed{}
	for _, s := range st.by {
		if !s.fixed && st.live(s) {
			out = append(out, Listed{s.Name, s.expires})
		}
	}
	slices.SortFunc(out, func(a, b Listed) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Sweep ends every session whose TTL has run out (ended), then drops the tombs whose time is up, and the oldest past
// MaxTombs, so their values may be used again (dropped, for audit.Log.Unforbid). It runs once a second: revokes
// between two sweeps can pass MaxTombs for that long.
func (st *Store) Sweep() (ended, dropped []string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	for _, s := range st.by {
		if !s.expires.IsZero() && !now.Before(s.expires) {
			ended = append(ended, s.Name)
			st.end(s)
		}
	}
	for len(st.tombs) > 0 && (len(st.tombs) > MaxTombs || !now.Before(st.tombs[0].until)) {
		t := st.tombs[0]
		st.tombs[0] = tomb{} // the ended session, its values with it, is garbage now
		st.tombs = st.tombs[1:]
		for _, v := range t.s.Secrets() {
			if h := sha256.Sum256([]byte(v)); st.vals[h] == t.s {
				delete(st.vals, h)
				dropped = append(dropped, v)
			}
		}
	}
	return ended, dropped
}
