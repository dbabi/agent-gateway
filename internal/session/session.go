// Package session is who is calling: each agent session holds a placeholder key that is no credential for any vendor,
// and the gateway knows it by that key. The key is also the session's first canary: it is exactly what an agent that
// tries to leak "its API key" would send out, so a request body or reply that carries it is blocked. A session may
// hold more canaries, decoys planted where an agent looks for credentials (a fake GITHUB_TOKEN, ~/.netrc).
package session

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"

	"github.com/dbabi/agent-gateway/internal/canary"
)

// Session is one agent session.
type Session struct {
	Name     string
	Key      string   // the placeholder key the agent sends as its API key
	Canaries []string // more decoys; the key is always a canary too
	llm      chan struct{}
	conns    chan struct{}
}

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
func (s *Session) TryLLM() (release func(), ok bool) { return try(s.llm) }

// TryConn takes one of s's proxy tunnel slots.
func (s *Session) TryConn() (release func(), ok bool) { return try(s.conns) }

func try(c chan struct{}) (func(), bool) {
	select {
	case c <- struct{}{}:
		return func() { <-c }, true
	default:
		return nil, false
	}
}

// Store finds sessions by key.
type Store struct {
	by map[[32]byte]*Session
}

// NewStore checks every session: a unique name, a key that is a valid canary (24 to 512 URL-safe characters), valid
// and unique canaries. llm and conns are each session's caps on in-flight model requests and proxy tunnels.
func NewStore(ss []Session, llm, conns int) (*Store, error) {
	if llm < 1 || conns < 1 {
		return nil, errors.New("session caps must be at least 1")
	}
	st := &Store{by: map[[32]byte]*Session{}}
	names := map[string]bool{}
	seen := map[string]bool{}
	for i := range ss {
		s := ss[i]
		if s.Name == "" || names[s.Name] {
			return nil, fmt.Errorf("session %d: a unique name is required", i)
		}
		names[s.Name] = true
		for j, v := range s.Secrets() {
			if !canary.Valid(v) {
				return nil, fmt.Errorf("session %s: value %d is not %d to %d URL-safe characters (mint one with agent-gateway mint)",
					s.Name, j, canary.MinLen, canary.MaxLen)
			}
			if seen[v] {
				return nil, fmt.Errorf("session %s: value %d is used twice", s.Name, j)
			}
			seen[v] = true
		}
		s.llm, s.conns = make(chan struct{}, llm), make(chan struct{}, conns)
		st.by[sha256.Sum256([]byte(s.Key))] = &s
	}
	return st, nil
}

// Find is the session whose key is k, or nil. The map is keyed by the key's hash, and the match is confirmed in
// constant time.
func (st *Store) Find(k string) *Session {
	s := st.by[sha256.Sum256([]byte(k))]
	if s == nil || subtle.ConstantTimeCompare([]byte(s.Key), []byte(k)) != 1 {
		return nil
	}
	return s
}

// All is every session, for Forbid.
func (st *Store) All() []*Session {
	out := make([]*Session, 0, len(st.by))
	for _, s := range st.by {
		out = append(out, s)
	}
	return out
}
