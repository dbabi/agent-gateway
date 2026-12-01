// The admin socket. Adapted from agentbox internal/broker/broker.go (ServeControl and Control; github.com/dbabi/agentbox,
// Apache-2.0, same owner): one JSON request per line and one JSON reply per line, from callers allowed by their
// SO_PEERCRED uid. Here the calls are hello, session.add, session.revoke and session.list.

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/dbabi/agent-gateway/internal/audit"
	"github.com/dbabi/agent-gateway/internal/config"
	"github.com/dbabi/agent-gateway/internal/egress"
	"github.com/dbabi/agent-gateway/internal/schema"
	"github.com/dbabi/agent-gateway/internal/session"
)

// peer is a connection's SO_PEERCRED uid. Tests swap it before serve, which reads it once.
var peer = peerUID

const (
	maxLine = 64 << 10 // a request line's most, its newline included: past it, the connection ends
	maxTTL  = 2592000  // ttl_s's most, 30 days, checked before it becomes a time.Duration
)

// features are what hello offers: a caller adds no session to a gateway that lacks one it needs. Each names a change
// that warmpool's egress design requires (its docs/design/egress.md, 4.6): this admin socket (#15), a body share per
// session (#29) and the box's own addresses refused (#83). newAdmin adds session_sockets (#82) when session_dir is set,
// and then deny_bounds (#97) when the audit log rotates too: the session sockets' records are bounded, and so is the
// log.
var features = []string{"admin", "body_shares", "own_addrs"}

// admin serves the admin socket.
type admin struct {
	st    *session.Store
	al    *audit.Log
	real  []string                  // the upstreams' real keys, which no session value may be
	pols  map[string]*schema.Policy // the config's policies, which an add may name (#16)
	uids  []uint32
	peer  func(net.Conn) (uint32, error)
	hello map[string]any
	socks *sockets // the session sockets, or nil with no session_dir

	mu      sync.Mutex // one call or sweep at a time, and none after stop
	stopped bool
}

func newAdmin(c *config.Config, al *audit.Log) *admin {
	feats := features
	if c.SessionDir != "" {
		feats = append(slices.Clip(features), "session_sockets")
		if c.AuditMaxBytes > 0 {
			feats = append(feats, "deny_bounds")
		}
	}
	a := &admin{st: c.Sessions, al: al, pols: c.Policies, uids: c.AdminUIDs, peer: peer,
		hello: map[string]any{"ok": true, "proto": 1, "version": version, "features": feats, "test_hosts": len(c.TestHosts)}}
	for _, u := range c.Upstreams {
		if u.Key != "" {
			a.real = append(a.real, u.Key)
		}
	}
	return a
}

// serve answers each connection on ln. It returns only when ln closes.
func (a *admin) serve(ln net.Listener) error {
	for {
		c, err := egress.Accept(ln)
		if err != nil {
			return err
		}
		go a.conn(c)
	}
}

// conn answers each request line on c with one reply line, if c's peer uid is in admin_uids; any other peer gets no
// reply at all. There is no idle deadline: a caller such as warmpool's Registrar keeps one connection open.
func (a *admin) conn(c net.Conn) {
	defer c.Close()
	uid, err := a.peer(c)
	if err != nil { // uid means nothing then: log the error alone
		log.Printf("admin: refused a peer: %v", err)
		return
	}
	if !slices.Contains(a.uids, uid) {
		log.Printf("admin: refused peer uid %d (want one of %v)", uid, a.uids)
		return
	}
	br := bufio.NewReaderSize(c, maxLine)
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return // EOF, or a line past maxLine (bufio.ErrBufferFull)
		}
		b, _ := json.Marshal(a.do(line, uid))
		if _, err := c.Write(append(b, '\n')); err != nil {
			return
		}
	}
}

var ack = map[string]any{"ok": true}

func fail(msg string) map[string]any { return map[string]any{"ok": false, "error": msg} }

// do answers one request. An error names a session by its checked name and a value by its index, never by the value.
func (a *admin) do(line []byte, uid uint32) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return fail("the gateway is stopping")
	}
	var r struct {
		Op       string   `json:"op"`
		Name     string   `json:"name"`
		Key      string   `json:"key"`
		Canaries []string `json:"canaries"`
		TTL      int64    `json:"ttl_s"`
		Policy   string   `json:"policy"`
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return fail("bad request") // never the decoder's text: an unknown field's name could be a key
	}
	if _, err := d.Token(); err != io.EOF { // more than space after the object
		return fail("bad request")
	}
	switch r.Op {
	case "hello":
		return a.hello
	case "session.add":
		if r.TTL < 0 || r.TTL > maxTTL {
			return fail("ttl_s: want 0 (no expiry) to 2592000")
		}
		pol := a.pols[r.Policy]
		if r.Policy != "" && pol == nil {
			return fail("policy: want the name of one of the config's policies") // never the name: it could be a key
		}
		s := session.Session{Name: r.Name, Key: r.Key, Canaries: r.Canaries, Policy: pol}
		// forbidden before the session can be found, so no record of its requests holds them; the counts keep a value
		// that another holder forbids forbidden when this add is undone
		a.al.Forbid(s.Secrets()...)
		added, err := a.st.Add(s, time.Duration(r.TTL)*time.Second, a.real...)
		if !added {
			a.al.Unforbid(s.Secrets()...)
		}
		if err != nil {
			return fail(err.Error())
		}
		if added { // a re-add, as a caller's resync after its reconnect, writes nothing
			rec := map[string]any{"type": "session_add", "session": r.Name, "ttl_s": r.TTL, "uid": uid}
			if pol != nil { // a name of the config's, so no value
				rec["policy"] = r.Policy
			}
			a.record(rec)
		}
		// a re-add too, which makes sockets an earlier add failed to make; the session stays added if this fails
		if a.socks != nil {
			if err := a.socks.ensure(a.st.Find(r.Key)); err != nil {
				return fail("session " + r.Name + ": its sockets: " + err.Error()) // paths and names only, never a value
			}
		}
		return ack
	case "session.revoke":
		revoked, err := a.st.Revoke(r.Name)
		if err != nil {
			return fail(err.Error())
		}
		if revoked {
			a.record(map[string]any{"type": "session_revoke", "session": r.Name, "uid": uid})
		}
		if a.socks != nil { // the ack comes after both sockets are gone, with every connection they took
			a.socks.prune(a.st)
		}
		return ack
	case "session.list":
		out := []map[string]any{}
		for _, l := range a.st.List() {
			m := map[string]any{"name": l.Name}
			if !l.Expires.IsZero() {
				m["expires"] = l.Expires.UTC().Format("2006-01-02T15:04:05.000Z07:00")
			}
			out = append(out, m)
		}
		return map[string]any{"ok": true, "sessions": out}
	}
	return fail("unknown op")
}

// record writes an admin record. A failed write is logged, and the call is still acked, as for the start record.
func (a *admin) record(rec map[string]any) {
	if err := a.al.Write(rec); err != nil {
		log.Printf("admin: audit: %v", err)
	}
}

// sweep ends the sessions whose TTL ran out, with a session_expire record each, and stops forbidding the values of
// the tombs it drops.
func (a *admin) sweep() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	ended, dropped := a.st.Sweep()
	for _, n := range ended {
		a.record(map[string]any{"type": "session_expire", "session": n})
	}
	a.al.Unforbid(dropped...)
	if a.socks != nil { // the sockets of the sessions past their TTL
		a.socks.prune(a.st)
	}
}

// stop ends calls and sweeps: none writes a record after it returns.
func (a *admin) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
}
