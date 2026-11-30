package session

import (
	"strings"
	"testing"

	"github.com/dbabi/agent-gateway/internal/canary"
)

func TestStore(t *testing.T) {
	a, b, decoy := canary.Mint(), canary.Mint(), "ghp_"+strings.Repeat("D3", 18)
	st, err := NewStore([]Session{{Name: "a", Key: a, Canaries: []string{decoy}}, {Name: "b", Key: b}}, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if s := st.Find(a); s == nil || s.Name != "a" {
		t.Fatalf("Find(a) = %+v", s)
	}
	if st.Find(a[:len(a)-1]) != nil || st.Find("") != nil || st.Find(decoy) != nil {
		t.Fatal("found a session by a wrong key or a decoy")
	}
	s := st.Find(a)
	sc := s.Scanner()
	sc.Write([]byte("leak " + decoy))
	if h := sc.Hit(); h != "canaries[0]" {
		t.Fatalf("hit %q", h)
	}
	sc = s.Scanner()
	sc.Write([]byte(a))
	if h := sc.Hit(); h != "key" {
		t.Fatalf("hit %q", h)
	}
	r1, ok1 := s.TryLLM()
	r2, ok2 := s.TryLLM()
	_, ok3 := s.TryLLM()
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("llm slots %v %v %v, want 2 then none", ok1, ok2, ok3)
	}
	r1()
	if _, ok := s.TryLLM(); !ok {
		t.Fatal("a released slot was not free")
	}
	r2()
	if _, ok := st.Find(b).TryConn(); !ok {
		t.Fatal("b's conn slot")
	}
	if _, ok := st.Find(b).TryConn(); ok {
		t.Fatal("b got a second conn slot of 1")
	}
	if len(st.All()) != 2 {
		t.Fatal("All")
	}
}

func TestStoreRefuses(t *testing.T) {
	k := canary.Mint()
	for name, ss := range map[string][]Session{
		"no name":         {{Key: k}},
		"same name":       {{Name: "a", Key: k}, {Name: "a", Key: canary.Mint()}},
		"short key":       {{Name: "a", Key: "short"}},
		"bad canary":      {{Name: "a", Key: k, Canaries: []string{"has spaces in it and is long"}}},
		"same key twice":  {{Name: "a", Key: k}, {Name: "b", Key: k}},
		"key as a canary": {{Name: "a", Key: k, Canaries: []string{k}}},
	} {
		if _, err := NewStore(ss, 1, 1); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewStore(nil, 0, 1); err == nil {
		t.Error("a zero cap was accepted")
	}
}
