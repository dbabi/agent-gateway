// Package audit is the gateway's one audit log: JSON lines, one record per decision, appended to a file. A record
// never holds a secret value: callers put only closed-vocabulary words, names, sizes and hashes in it, and the log
// itself refuses to write a line that holds any value it was told is secret (Forbid), as a second line of defence,
// until every Forbid of that value is undone (Unforbid).
package audit

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
)

// Log appends records. Its zero value is not usable; use Open or New.
type Log struct {
	mu     sync.Mutex
	w      io.Writer
	c      io.Closer
	secret map[string]*forbidden
	now    func() time.Time
}

// forbidden is one forbidden value: the Forbids of it not yet undone, and its scanner if it is a valid canary (nil
// otherwise), used under mu.
type forbidden struct {
	n  int
	sc *canary.Scanner
}

// Open appends to the file at path, creating it 0600.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{w: f, c: f, secret: map[string]*forbidden{}, now: time.Now}, nil
}

// New appends to w.
func New(w io.Writer) *Log { return &Log{w: w, secret: map[string]*forbidden{}, now: time.Now} }

// Forbid adds values no line may hold: the real keys, the session keys and canaries. Values shorter than 8 bytes are
// ignored, since they would match ordinary text. A value that is a valid canary is also found in the forms the canary
// scanner finds: split by other bytes, in base64 and in hex. Each Forbid of a value counts: see Unforbid.
func (l *Log) Forbid(values ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, v := range values {
		if len(v) < 8 {
			continue
		}
		f := l.secret[v]
		if f == nil {
			f = &forbidden{sc: canary.New(v)}
			l.secret[v] = f
		}
		f.n++
	}
}

// Unforbid undoes one Forbid of each value. A value stays forbidden until every Forbid of it is undone, so one
// holder's Unforbid never frees a value that another holder still forbids. A value not forbidden is ignored.
func (l *Log) Unforbid(values ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, v := range values {
		if f := l.secret[v]; f != nil {
			if f.n--; f.n == 0 {
				delete(l.secret, v)
			}
		}
	}
}

// ErrSecret is Write's error for a record that held a forbidden value; the log got a redacted line instead.
var ErrSecret = errors.New("audit: a record held a secret value; it was redacted")

// Write appends rec with a "ts" member (RFC 3339, milliseconds, UTC). It returns an error when the line could not be
// written, so a caller that must audit before acting can refuse instead.
func (l *Log) Write(rec map[string]any) error {
	out := make(map[string]any, len(rec)+1)
	for k, v := range rec {
		out[k] = v
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out["ts"] = l.now().UTC().Format("2006-01-02T15:04:05.000Z07:00")
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	var leak error
	if l.holds(string(b)) {
		leak = ErrSecret
		b, _ = json.Marshal(map[string]any{"ts": out["ts"], "type": "audit_redacted", "of": out["type"]})
		log.Printf("audit: a %v record held a secret value; wrote a redacted line", out["type"])
	}
	if _, err := l.w.Write(append(b, '\n')); err != nil {
		return err
	}
	return leak
}

// Holds reports whether s holds a forbidden value, as Write checks a line. A caller about to log text the client
// chose drops what Holds, so its record is written whole and its log line stays clean.
func (l *Log) Holds(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.holds(s)
}

// holds checks s for each secret raw and JSON-escaped, and, for a secret that is a valid canary, in the canary
// scanner's views too: split by bytes outside its alphabet (a '/' between JSON pointer segments), base64 and hex.
func (l *Log) holds(s string) bool {
	if len(s) < 8 { // no forbidden value fits: deny asks about empty fields on every refusal, and the list grows with sessions
		return false
	}
	for v := range l.secret {
		if strings.Contains(s, v) || strings.Contains(s, jsonEscaped(v)) {
			return true
		}
	}
	b := []byte(s)
	for _, f := range l.secret {
		if sc := f.sc; sc != nil {
			sc.Reset()
			if sc.Write(b); sc.Hit() {
				return true
			}
		}
	}
	return false
}

func jsonEscaped(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// Close closes the file Open opened.
func (l *Log) Close() error {
	if l.c != nil {
		return l.c.Close()
	}
	return nil
}
