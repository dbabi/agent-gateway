// Package audit is the gateway's one audit log: JSON lines, one record per decision, appended to a file that rotates
// at a size cap if one is set (Open), and that an outside rotator may move, then have the log open again (Reopen).
// Each record holds the hash of the one before it, so an edit, a removal or a cut shows (Verify). A record never holds
// a secret value: callers put only closed-vocabulary words, names, sizes and hashes in it, and the log itself refuses
// to write a line that holds any value it was told is secret (Forbid), as a second line of defence, until every Forbid
// of that value is undone (Unforbid).
package audit

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dbabi/agent-gateway/internal/canary"
)

// Log appends records. Its zero value is not usable; use Open or New.
type Log struct {
	mu     sync.Mutex
	w      io.Writer
	c      io.Closer
	secret map[string]*forbidden
	gen    atomic.Uint64 // the changes to secret's keys, read with no lock: see Gen
	now    func() time.Time
	// rotation (Open), under mu: the file's path, its bytes so far, the most it may hold (0: it never rotates) and
	// how many old files stay
	path      string
	size, max int64
	keep      int
	reopen    bool  // a Reopen whose open failed: every Write tries it first, and fails until it works
	torn      int64 // the bytes of a line not written whole at the file's end: every Write cuts them first, or fails
	// the chain (#20), under mu: the last line's seq and hash, across rotations, reopens and, through tail, restarts
	seq  uint64
	prev string
}

// forbidden is one forbidden value: the Forbids of it not yet undone, and its scanner if it is a valid canary (nil
// otherwise), used under mu.
type forbidden struct {
	n  int
	sc *canary.Scanner
}

// Open appends to the file at path, creating it 0600. With maxBytes > 0 the log rotates: a line that would take the
// file past maxBytes goes to a new file, the full one becomes path.1, path.1 becomes path.2, and so on, and only keep
// (at least 1) old files stay. So the files hold at most (keep+1)*maxBytes, unless one line alone is longer. The chain
// goes on from the file's last whole line, and the first Write cuts off the bytes after it, of a line a crash or a full
// disk cut short. Open logs the place it goes on from, and Close the place it ends at: outside the files, a cut or
// an edit made while the log was closed shows as a difference between the two.
func Open(path string, maxBytes int64, keep int) (*Log, error) {
	f, n, err := openFile(path)
	if err != nil {
		return nil, err
	}
	seq, prev, torn, err := tail(path, n)
	if err != nil {
		f.Close()
		return nil, err
	}
	log.Printf("audit: opened %s at seq %d, sha256 %s", path, seq, prev)
	return &Log{w: f, c: f, secret: map[string]*forbidden{}, now: time.Now, path: path, size: n, max: maxBytes, keep: keep,
		torn: torn, seq: seq, prev: prev}, nil
}

// openFile opens path to append, creating it 0600, and returns its size.
func openFile(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// New appends to w, and starts a chain.
func New(w io.Writer) *Log {
	return &Log{w: w, secret: map[string]*forbidden{}, now: time.Now, prev: zeroHash}
}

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
			l.gen.Add(1)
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
				l.gen.Add(1)
			}
		}
	}
}

// Gen counts the changes to the forbidden values, a Forbid of a new one or the last Unforbid of one, and takes no lock.
// While it stays the same, so does what Holds reports for a text, so a caller may keep that answer until then.
func (l *Log) Gen() uint64 { return l.gen.Load() }

// ErrSecret is Write's error for a record that held a forbidden value; the log got a redacted line instead.
var ErrSecret = errors.New("audit: a record held a secret value; it was redacted")

// Write appends rec with a "ts" member (RFC 3339, milliseconds, UTC), and, for the chain (#20), "seq", one more than
// the last line's, and "prev", the hex SHA-256 of that line without its newline. It returns an error when the line
// could not be written, so a caller that must audit before acting can refuse instead. A rotation or a reopen that
// fails is such an error: the line goes to no file, and the next Write tries again. A line not written whole leaves
// the chain where it was, and the part of it that a full disk, a quota or the file size limit let in is cut off the
// file, so the next line starts a line of its own.
func (l *Log) Write(rec map[string]any) error {
	out := make(map[string]any, len(rec)+3)
	for k, v := range rec {
		out[k] = v
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out["ts"] = l.now().UTC().Format("2006-01-02T15:04:05.000Z07:00")
	out["seq"], out["prev"] = l.seq+1, l.prev
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	var leak error
	if l.holds(string(b)) {
		leak = ErrSecret
		b, _ = json.Marshal(map[string]any{"ts": out["ts"], "type": "audit_redacted", "of": out["type"], "seq": out["seq"],
			"prev": l.prev})
		log.Printf("audit: a %v record held a secret value; wrote a redacted line", out["type"])
	}
	b = append(b, '\n')
	if l.torn > 0 {
		if err := l.cut(); err != nil {
			return err // as for a reopen that fails: the line goes nowhere, and the next Write tries again
		}
	}
	if l.reopen {
		if err := l.reopened(); err != nil {
			return err // as for a rotation that fails: the line goes nowhere, and the next Write tries again
		}
	}
	// rotate before the line, so that it goes whole into a file with room for it, or alone into an empty one
	if l.max > 0 && l.size > 0 && l.size+int64(len(b)) > l.max {
		if err := l.rotate(); err != nil {
			return err // the line went nowhere: the caller refuses, as for any write that fails
		}
	}
	n, err := l.w.Write(b)
	l.size += int64(n)
	if err != nil {
		if n > 0 { // the file took part of the line, as a full disk takes the page it fills: those bytes come off
			l.torn = int64(n)
			l.cut() // if it fails, the next Write tries again
		}
		return err
	}
	l.seq, l.prev = l.seq+1, lineHash(b[:len(b)-1])
	return leak
}

// cut takes the torn bytes off the end of the file, a line not written whole, so that the next line starts a line of
// its own: run on from them, it would be no record, and the chain would break there for good. A log from New has no
// file to cut, so its writer keeps them.
func (l *Log) cut() error {
	f, ok := l.w.(*os.File)
	if !ok {
		l.torn = 0
		return nil
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	l.size = st.Size()
	if l.size >= l.torn { // shorter, someone else cut the file, the torn bytes with it
		if err := f.Truncate(l.size - l.torn); err != nil {
			return err
		}
		log.Printf("audit: cut %d bytes off the end of %s, a line not written whole", l.torn, l.path)
		l.size -= l.torn
	}
	l.torn = 0
	return nil
}

// rotate moves the full file aside and opens a new one: path.<keep-1> becomes path.<keep>, which replaces the oldest,
// and so on down to path, which becomes path.1. A path that is already gone, moved by a rotate whose open failed or
// removed by hand, moves nothing, so a retry drops no old file. Each shift logs one line, which names the oldest file
// and its size when the shift dropped it: a flood of records turns the files over, and this line is its only trace.
// shortcut: a rename that fails part way leaves a gap, and the retry drops one more old file; renames within one
// directory fail only on a broken filesystem.
func (l *Log) rotate() error {
	if _, err := os.Lstat(l.path); err == nil {
		old, _ := os.Lstat(l.name(l.keep)) // the oldest file, which the first rename replaces; nil if there is none
		for i := l.keep - 1; i >= 0; i-- {
			err := os.Rename(l.name(i), l.name(i+1))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if err != nil && i == l.keep-1 {
				old = nil // a gap: nothing moved onto the oldest file, so it stays
			}
		}
		if old != nil {
			log.Printf("audit: rotated %s; dropped the oldest file, %s, %d bytes", l.path, l.name(l.keep), old.Size())
		} else {
			log.Printf("audit: rotated %s", l.path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return l.openPath()
}

// openPath opens the log's path, closes the file it wrote until now, and goes on in the new one, whose bytes it counts.
// A Reopen waits no more once it is done. Torn bytes are cut off the file it leaves first: cut later, they would come
// off the new one.
func (l *Log) openPath() error {
	if l.torn > 0 {
		if err := l.cut(); err != nil {
			return err
		}
	}
	f, n, err := openFile(l.path)
	if err != nil {
		return err
	}
	l.c.Close()
	l.w, l.c, l.size, l.reopen = f, f, n, false
	return nil
}

// Reopen opens the log's path again, for an outside rotator such as logrotate that moved the file and then asks for it
// with SIGHUP (#19). Writes take the same lock, so each line goes whole into the old file or the new one, and none is
// lost. The log's own rotation goes on in the new file, counting its bytes. If the open fails, Reopen returns its error
// and each Write fails, writing nowhere, until one opens the path: the rotator may compress or remove the moved file. A
// log from New, or one closed, has nothing to reopen.
func (l *Log) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return nil
	}
	l.reopen = true
	return l.reopened()
}

// reopened opens the path for a Reopen, and logs that it did.
func (l *Log) reopened() error {
	if err := l.openPath(); err != nil {
		return err
	}
	log.Printf("audit: reopened %s", l.path)
	return nil
}

// name is old file i's path, or the log's own for 0.
func (l *Log) name(i int) string {
	if i == 0 {
		return l.path
	}
	return l.path + "." + strconv.Itoa(i)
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

// Close closes the file that Open, or the last rotation or reopen, opened. A later Write to that log fails, and opens
// no file, and a later Reopen opens none. It logs the place the chain ends at, which the next Open must go on from.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path != "" {
		log.Printf("audit: closed %s at seq %d, sha256 %s", l.path, l.seq, l.prev)
	}
	l.max, l.path, l.reopen = 0, "", false
	if l.c != nil {
		return l.c.Close()
	}
	return nil
}
