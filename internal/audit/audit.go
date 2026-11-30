// Package audit is the gateway's one audit log: JSON lines, one record per decision, appended to a file. A record
// never holds a secret value: callers put only closed-vocabulary words, names, sizes and hashes in it, and the log
// itself refuses to write a line that holds any value it was told is secret (Forbid), as a second line of defence.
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
	secret []string
	scans  []*canary.Scanner // one for each secret that is a valid canary, used under mu
	now    func() time.Time
}

// Open appends to the file at path, creating it 0600.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{w: f, c: f, now: time.Now}, nil
}

// New appends to w.
func New(w io.Writer) *Log { return &Log{w: w, now: time.Now} }

// Forbid adds values no line may ever hold: the real keys, the session keys and canaries. Values shorter than 8 bytes
// are ignored, since they would match ordinary text. A value that is a valid canary is also found in the forms the
// canary scanner finds: split by other bytes, in base64 and in hex.
func (l *Log) Forbid(values ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, v := range values {
		if len(v) >= 8 {
			l.secret = append(l.secret, v)
		}
		if sc := canary.New(v); sc != nil {
			l.scans = append(l.scans, sc)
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
	for _, v := range l.secret {
		if strings.Contains(s, v) || strings.Contains(s, jsonEscaped(v)) {
			return true
		}
	}
	b := []byte(s)
	for _, sc := range l.scans {
		sc.Reset()
		if sc.Write(b); sc.Hit() {
			return true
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
