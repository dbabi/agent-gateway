package session

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
	"github.com/dbabi/agent-gateway/internal/schema"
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

// An added session (#15) is findable at once, with the store's caps and its policy. The same add again is a no-op that
// changes nothing, its TTL included. A taken name, a value another session holds, a real key, a bad name and a short key
// are refused, and no refusal quotes a value. The name is taken for another key, other canaries, another policy or none
// (#16): an add that changed the policy, acked as a no-op, would leave the session's old one in force. A policy is told
// by which one it is, as the config names it, not by its fields.
func TestStoreAdd(t *testing.T) {
	cfg, decoy, real := canary.Mint(), "ghp_"+strings.Repeat("D3", 18), canary.Mint()
	st, err := NewStore([]Session{{Name: "cfg", Key: cfg, Canaries: []string{decoy}}}, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	k, c := canary.Mint(), canary.Mint()
	pol := &schema.Policy{ServerTools: []string{"web_search"}}
	if added, err := st.Add(Session{Name: "wp-1", Key: k, Canaries: []string{c}, Policy: pol}, time.Hour, real); !added || err != nil {
		t.Fatalf("Add: %v %v", added, err)
	}
	s := st.Find(k)
	if s == nil || s.Name != "wp-1" || s.Policy != pol || s.llm.most.Load() != 2 || s.conns.most.Load() != 3 || st.Find(c) != nil {
		t.Fatal("Find(wp-1's key): no session, or another, or its policy is not its add's or its caps the store's") // never %v: it holds the key
	}
	exp := s.expires
	if added, err := st.Add(Session{Name: "wp-1", Key: k, Canaries: []string{c}, Policy: pol}, 2*time.Hour, real); added || err != nil {
		t.Fatalf("the same add again: %v %v, want a no-op", added, err)
	}
	if st.Find(k) != s || !s.expires.Equal(exp) || len(st.List()) != 1 {
		t.Fatal("the same add again changed the session")
	}
	const badName = "a session name is 1 to 48 of a-z, 0-9 and -"
	for name, tc := range map[string]struct {
		s    Session
		want string
	}{
		"another key":          {Session{Name: "wp-1", Key: canary.Mint(), Canaries: []string{c}, Policy: pol}, "session wp-1: the name is taken"},
		"other canaries":       {Session{Name: "wp-1", Key: k, Policy: pol}, "session wp-1: the name is taken"},
		"another policy":       {Session{Name: "wp-1", Key: k, Canaries: []string{c}, Policy: &schema.Policy{ServerTools: []string{"web_search"}}}, "session wp-1: the name is taken"},
		"no policy":            {Session{Name: "wp-1", Key: k, Canaries: []string{c}}, "session wp-1: the name is taken"},
		"a config name":        {Session{Name: "cfg", Key: cfg, Canaries: []string{decoy}}, "session cfg: the name is taken"},
		"a live key":           {Session{Name: "wp-2", Key: k}, "session wp-2: value 0 is used twice"},
		"a live canary":        {Session{Name: "wp-2", Key: canary.Mint(), Canaries: []string{c}}, "session wp-2: value 1 is used twice"},
		"a config canary":      {Session{Name: "wp-2", Key: decoy}, "session wp-2: value 0 is used twice"},
		"a value twice":        {Session{Name: "wp-2", Key: real + "x", Canaries: []string{real + "x"}}, "session wp-2: value 1 is used twice"},
		"a real key":           {Session{Name: "wp-2", Key: real}, "session wp-2: value 0 is a real upstream key"},
		"a real key as canary": {Session{Name: "wp-2", Key: canary.Mint(), Canaries: []string{real}}, "session wp-2: value 1 is a real upstream key"},
		"uppercase":            {Session{Name: "Wp-2", Key: canary.Mint()}, badName},
		"an underscore":        {Session{Name: "wp_2", Key: canary.Mint()}, badName},
		"49 characters":        {Session{Name: strings.Repeat("w", 49), Key: canary.Mint()}, badName},
		"no name":              {Session{Key: canary.Mint()}, badName},
		"a short key":          {Session{Name: "wp-2", Key: "short"}, "session wp-2: value 0 is not 24 to 512 URL-safe characters (mint one with agent-gateway mint)"},
		"a key with a space":   {Session{Name: "wp-2", Key: "has spaces in it and is long"}, "session wp-2: value 0 is not 24 to 512 URL-safe characters (mint one with agent-gateway mint)"},
	} {
		added, err := st.Add(tc.s, 0, real)
		if added || err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v %v, want %q", name, added, err, tc.want)
		}
		for _, v := range append(tc.s.Secrets(), real) {
			if err != nil && len(v) >= canary.MinLen && strings.Contains(err.Error(), v) {
				t.Errorf("%s: the error quotes a value", name)
			}
		}
	}
	if len(st.List()) != 1 || st.Find(cfg) == nil {
		t.Errorf("after the refusals: %v, config session found %v", st.List(), st.Find(cfg) != nil)
	}
}

// A revoked key is refused at once, and its tomb keeps its values taken: no new add may use them. Its name is free.
// A config session can't be revoked, and a revoke of an unknown or ended name is no error.
func TestStoreRevoke(t *testing.T) {
	cfg := canary.Mint()
	st, err := NewStore([]Session{{Name: "cfg", Key: cfg}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	k, c := canary.Mint(), canary.Mint()
	for _, s := range []Session{{Name: "wp-1", Key: k, Canaries: []string{c}}, {Name: "wp-2", Key: canary.Mint()}} {
		if added, err := st.Add(s, 0); !added || err != nil {
			t.Fatalf("Add %s: %v %v", s.Name, added, err)
		}
	}
	if revoked, err := st.Revoke("wp-1"); !revoked || err != nil {
		t.Fatalf("Revoke: %v %v", revoked, err)
	}
	if st.Find(k) != nil {
		t.Fatal("a revoked key was found")
	}
	for _, n := range []string{"wp-1", "nope"} {
		if revoked, err := st.Revoke(n); revoked || err != nil {
			t.Errorf("Revoke(%s): %v %v, want an ack", n, revoked, err)
		}
	}
	if revoked, err := st.Revoke("cfg"); revoked || err == nil || err.Error() != "session cfg is in the config file" || st.Find(cfg) == nil {
		t.Errorf("Revoke(cfg): %v %v", revoked, err)
	}
	if l := st.List(); len(l) != 1 || l[0].Name != "wp-2" {
		t.Errorf("List after the revoke: %v", l)
	}
	for _, s := range []Session{{Name: "wp-3", Key: k}, {Name: "wp-3", Key: canary.Mint(), Canaries: []string{c}}} {
		if added, err := st.Add(s, 0); added || err == nil || !strings.HasSuffix(err.Error(), "is used twice") {
			t.Errorf("an add that reuses a revoked value: %v %v, want used twice", added, err)
		}
	}
	k2 := canary.Mint()
	if added, err := st.Add(Session{Name: "wp-1", Key: k2}, 0); !added || err != nil || st.Find(k2) == nil {
		t.Errorf("the revoked name with a new key: %v %v", added, err)
	}
}

// Owner (#82) names the session that holds a key or canary, live or in its tomb, and says which: a session socket
// refuses another session's value as wrong_session with it. It finds no value it was not given: a prefix, a real key,
// or a value once its tomb is dropped.
func TestOwner(t *testing.T) {
	cfg, decoy, real := canary.Mint(), "ghp_"+strings.Repeat("D3", 18), canary.Mint()
	st, err := NewStore([]Session{{Name: "cfg", Key: cfg, Canaries: []string{decoy}}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	k, c := canary.Mint(), canary.Mint()
	if added, err := st.Add(Session{Name: "wp-1", Key: k, Canaries: []string{c}}, 0, real); !added || err != nil {
		t.Fatalf("Add: %v %v", added, err)
	}
	type owner struct {
		name     string
		live, ok bool
	}
	vals := map[string]string{"cfg's key": cfg, "cfg's decoy": decoy, "wp-1's key": k, "wp-1's canary": c,
		"a prefix of wp-1's key": k[:len(k)-1], "a real key": real, "a minted key": canary.Mint(), "no key": ""}
	check := func(when string, want map[string]owner) {
		t.Helper()
		for what, w := range want {
			if name, live, ok := st.Owner(vals[what]); (owner{name, live, ok}) != w {
				t.Errorf("%s, %s: Owner = %q %v %v, want %q %v %v", when, what, name, live, ok, w.name, w.live, w.ok)
			}
		}
	}
	none := owner{}
	check("live", map[string]owner{"cfg's key": {"cfg", true, true}, "cfg's decoy": {"cfg", true, true},
		"wp-1's key": {"wp-1", true, true}, "wp-1's canary": {"wp-1", true, true}, "a prefix of wp-1's key": none,
		"a real key": none, "a minted key": none, "no key": none})
	if revoked, err := st.Revoke("wp-1"); !revoked || err != nil {
		t.Fatalf("Revoke: %v %v", revoked, err)
	}
	check("revoked", map[string]owner{"wp-1's key": {"wp-1", false, true}, "wp-1's canary": {"wp-1", false, true},
		"cfg's key": {"cfg", true, true}})
	now = now.Add(TombTTL)
	st.Sweep()
	check("its tomb dropped", map[string]owner{"wp-1's key": none, "wp-1's canary": none, "cfg's decoy": {"cfg", true, true}})
}

// A key is refused from the instant its TTL runs out, before any Sweep. Sweep then ends it, once, and its tomb keeps
// its values taken for TombTTL, after which Sweep returns them, and they may be added again. Past MaxTombs, one Sweep
// drops the oldest tomb first.
func TestStoreTTL(t *testing.T) {
	st, err := NewStore(nil, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	k, c := canary.Mint(), canary.Mint()
	if added, err := st.Add(Session{Name: "t-1", Key: k, Canaries: []string{c}}, time.Minute); !added || err != nil {
		t.Fatalf("Add: %v %v", added, err)
	}
	exp := now.Add(time.Minute)
	if l := st.List(); len(l) != 1 || !l[0].Expires.Equal(exp) {
		t.Fatalf("List: %v", l)
	}
	now = exp.Add(-time.Nanosecond)
	if st.Find(k) == nil {
		t.Fatal("1 ns before its expiry, the key was refused")
	}
	now = exp
	if st.Find(k) != nil || len(st.List()) != 0 {
		t.Fatal("at its expiry, before a Sweep, the key was found or listed")
	}
	if ended, dropped := st.Sweep(); !slices.Equal(ended, []string{"t-1"}) || dropped != nil {
		t.Fatalf("Sweep at the expiry: ended %v, dropped %d values", ended, len(dropped))
	}
	if ended, _ := st.Sweep(); ended != nil {
		t.Fatalf("a second Sweep ended %v again", ended)
	}
	now = exp.Add(TombTTL - time.Nanosecond)
	if _, dropped := st.Sweep(); dropped != nil {
		t.Fatalf("1 ns before the tomb's time, Sweep dropped %d values", len(dropped))
	}
	if added, err := st.Add(Session{Name: "t-2", Key: k}, 0); added || err == nil {
		t.Fatalf("the key while its tomb lasts: %v %v", added, err)
	}
	now = exp.Add(TombTTL)
	if _, dropped := st.Sweep(); !slices.Equal(dropped, []string{k, c}) {
		t.Fatalf("Sweep at the tomb's time dropped %d values, want its key and canary", len(dropped))
	}
	if added, err := st.Add(Session{Name: "t-2", Key: k}, 0); !added || err != nil {
		t.Fatalf("the key once its tomb is dropped: %v %v", added, err)
	}
	keys := make([]string, MaxTombs+1)
	for i := range keys {
		keys[i] = canary.Mint()
		name := "m-" + strconv.Itoa(i)
		if added, err := st.Add(Session{Name: name, Key: keys[i]}, 0); !added || err != nil {
			t.Fatalf("Add %s: %v %v", name, added, err)
		}
		if revoked, err := st.Revoke(name); !revoked || err != nil {
			t.Fatalf("Revoke %s: %v %v", name, revoked, err)
		}
	}
	if _, dropped := st.Sweep(); !slices.Equal(dropped, keys[:1]) || len(st.tombs) != MaxTombs {
		t.Fatalf("MaxTombs+1 tombs, then a Sweep: dropped %d values (the oldest tomb's: %v), %d tombs left", len(dropped),
			slices.Equal(dropped, keys[:1]), len(st.tombs))
	}
}

// Reload (#17) puts a config file's sessions in place of the store's own, and its caps on every session. A config
// session the file holds unchanged stays as it is, what it has in flight included. One whose canaries changed is a new
// session with its key, which counts what the old one has in flight against its caps, shares its body slots and goes
// on with its metrics' counts (#18), and the canary it dropped stays in a tomb; one the file drops ends, as a revoke
// ends one, with a tomb, and so does one the file gives a new key, whose new session counts nothing the old key has in
// flight, nor its requests. An added session stays. held names each value the old config sessions held that the file
// holds too. A name an added session holds, and a value an added session or a tomb holds, refuse the whole reload,
// with no value quoted.
func TestStoreReload(t *testing.T) {
	keep, chg, drop, decoy, added, old := canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint(), canary.Mint()
	st, err := NewStore([]Session{{Name: "keep", Key: keep}, {Name: "chg", Key: chg, Canaries: []string{decoy}},
		{Name: "drop", Key: drop}, {Name: "rekey", Key: old}}, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	if ok, err := st.Add(Session{Name: "wp-1", Key: added}, 0); !ok || err != nil {
		t.Fatalf("Add: %v %v", ok, err)
	}
	kept, wp, changed := st.Find(keep), st.Find(added), st.Find(chg)
	r1, _ := kept.TryLLM()
	r2, _ := kept.TryLLM()
	r3, _ := changed.TryLLM() // in flight across the reload that changes its canaries
	changed.TryConn()
	changed.Counts().Requests.Add(1) // the metrics' count of it (#18)
	share := changed.Share(2)
	st.Find(old).TryLLM() // the old key's request, in flight across the reload that gives its session a new key
	st.Find(old).Counts().Requests.Add(1)
	for what, f := range map[string][]Session{
		"an added session's name":  {{Name: "wp-1", Key: canary.Mint()}},
		"an added session's value": {{Name: "x", Key: added}},
	} {
		bad, err := NewStore(f, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		if held, err := st.Reload(bad); err == nil || held != nil || strings.Contains(err.Error(), added) {
			t.Errorf("%s: held %d, %v; want a refusal that quotes no value", what, len(held), err)
		}
	}
	if st.Find(drop) == nil || len(st.tombs) != 0 || st.llm.Load() != 2 {
		t.Fatal("a refused reload changed the store")
	}
	fresh, rekey := canary.Mint(), canary.Mint()
	from, err := NewStore([]Session{{Name: "keep", Key: keep}, {Name: "chg", Key: chg}, {Name: "new", Key: fresh},
		{Name: "rekey", Key: rekey}}, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	held, err := st.Reload(from)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Sort(held); !slices.Equal(held, slices.Sorted(slices.Values([]string{keep, chg}))) {
		t.Errorf("held %d values, want the kept key and the changed session's key", len(held))
	}
	if st.Find(keep) != kept || st.Find(added) != wp || st.Find(chg) == nil || st.Find(fresh) == nil || st.Find(drop) != nil ||
		st.Find(old) != nil {
		t.Fatal("after the reload: a kept or added session was replaced, a new one is missing, or the dropped one is found")
	}
	for v, want := range map[string]string{decoy: "chg", drop: "drop", old: "rekey"} {
		if name, live, ok := st.Owner(v); name != want || live || !ok {
			t.Errorf("a value the reload dropped: Owner = %q %v %v, want %s's tomb", name, live, ok, want)
		}
	}
	// the session whose canaries changed is new, with its key, and what the old one has in flight still counts: a
	// request under the new cap of 1, a tunnel of the 3, and its share of the body slots
	if c := st.Find(chg); c == changed {
		t.Error("the session whose canaries changed is the same session")
	} else {
		if _, ok := c.TryLLM(); ok {
			t.Error("the session whose canaries changed took a request slot while the old one holds the one its cap allows")
		}
		r3()
		if _, ok := c.TryLLM(); !ok {
			t.Error("the session whose canaries changed: no request slot once the old one's ended")
		}
		n := 0
		for ; n < 4; n++ {
			if _, ok := c.TryConn(); !ok {
				break
			}
		}
		if n != 2 || c.Share(2) != share {
			t.Errorf("the session whose canaries changed: %d tunnel slots, want 2 of the 3 besides the old one's; the same "+
				"share of the body slots: %v", n, c.Share(2) == share)
		}
		// its metrics go on: the counts the old one's requests in flight still add to
		if c.Counts() != changed.Counts() || c.Counts().Requests.Load() != 1 {
			t.Error("the session whose canaries changed: its counts start again, want the old one's")
		}
	}
	if _, ok := st.Find(rekey).TryLLM(); !ok {
		t.Error("the session given a new key: no request slot, while only its old key has one in flight")
	}
	if n := st.Find(rekey).Counts().Requests.Load(); n != 0 {
		t.Errorf("the session given a new key: %d requests counted, want 0: the old key's are not its own", n)
	}
	// the caps are the file's now, for every session: keep holds 2 of a cap now 1, so it takes none until both end
	if _, ok := kept.TryLLM(); ok {
		t.Error("a session over its new cap took a request slot")
	}
	r1()
	if _, ok := kept.TryLLM(); ok {
		t.Error("a session at its new cap took a request slot")
	}
	r2()
	for name, s := range map[string]*Session{"keep": kept, "wp-1": wp, "new": st.Find(fresh)} {
		if _, ok := s.TryLLM(); !ok {
			t.Errorf("%s: no request slot under the new cap", name)
		}
		n := 0
		for ; n < 4; n++ {
			if _, ok := s.TryConn(); !ok {
				break
			}
		}
		if n != 3 {
			t.Errorf("%s: %d tunnel slots, want the new cap, 3", name, n)
		}
	}
	for what, f := range map[string][]Session{"a tomb's key": {{Name: "x", Key: drop}},
		"a tomb's canary": {{Name: "x", Key: canary.Mint(), Canaries: []string{decoy}}}} {
		bad, err := NewStore(f, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Reload(bad); err == nil || !strings.HasSuffix(err.Error(), "is used twice") {
			t.Errorf("%s: %v, want used twice", what, err)
		}
	}
	now = now.Add(TombTTL)
	if _, dropped := st.Sweep(); !slices.Equal(slices.Sorted(slices.Values(dropped)), slices.Sorted(slices.Values([]string{decoy, drop, old}))) {
		t.Errorf("the Sweep after TombTTL dropped %d values, want the three the reload dropped", len(dropped))
	}
}

// A reload that gives a config session another policy (#16, #17) puts the new one in force: the session is new, with
// its key and the file's policy, and what the old one has in flight counts against its caps, as for other canaries.
// One the file gives no policy now gets nil, the default. A policy with the same fields, as each reading of the file
// makes its own, keeps the session as it is.
func TestStoreReloadPolicy(t *testing.T) {
	same, chg, none := canary.Mint(), canary.Mint(), canary.Mint()
	web := func() *schema.Policy { return &schema.Policy{ServerTools: []string{"web_search"}} }
	st, err := NewStore([]Session{{Name: "same", Key: same, Policy: web()}, {Name: "chg", Key: chg, Policy: web()},
		{Name: "none", Key: none, Policy: web()}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	kept, changed := st.Find(same), st.Find(chg)
	release, _ := changed.TryLLM()
	closed := &schema.Policy{}
	from, err := NewStore([]Session{{Name: "same", Key: same, Policy: web()}, {Name: "chg", Key: chg, Policy: closed},
		{Name: "none", Key: none}}, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := st.Reload(from); err != nil || len(held) != 3 {
		t.Fatalf("Reload: held %d values, %v; want the three keys", len(held), err)
	}
	if st.Find(same) != kept {
		t.Error("the session whose policy has the same fields was replaced")
	}
	if n := st.Find(none); n == nil || n.Policy != nil {
		t.Error("the session the file gives no policy now: missing, or it keeps a policy of its own")
	}
	c := st.Find(chg)
	if c == nil || c == changed || c.Policy != closed {
		t.Fatal("the session given another policy: missing, the same session, or without the file's policy")
	}
	if _, ok := c.TryLLM(); ok {
		t.Error("the session given another policy took a request slot while the old one holds the one its cap allows")
	}
	release()
	if _, ok := c.TryLLM(); !ok {
		t.Error("the session given another policy: no request slot once the old one's ended")
	}
}
