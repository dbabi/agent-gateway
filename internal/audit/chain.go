// The hash chain over the records (#20). Adapted from agentbox internal/audit/chain.go (github.com/dbabi/agentbox,
// Apache-2.0, same owner): its seq and prev, the line hash and the zero hash, and the scan that finds the first record
// that does not chain. Its segments, seals and torn records are left out: here the files are the log's own rotation's,
// or an outside rotator's, and the piece of a line that a write left is cut off the file (Log.cut).

package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// zeroHash is the prev of a record that starts a chain: the first one written to an empty file.
var zeroHash = strings.Repeat("0", 2*sha256.Size)

// lineHash is the hex SHA-256 of a line, without its newline: what the next record holds as its prev.
func lineHash(line []byte) string { s := sha256.Sum256(line); return hex.EncodeToString(s[:]) }

// maxTail bounds what Open reads of a file's end to find its last line, a few hundred bytes for a record.
const maxTail = 1 << 20

// tail is the chain after the last whole line of the file at path, of size bytes: that line's seq and hash, so the next
// record goes on from it, and torn, the bytes after it, of a line a crash or a full disk cut short, which the next
// Write cuts off. A file with no line starts a new chain (0 and the zero hash). A last line that holds no seq, written
// before the chain, gives 0 and its hash, so the chain starts at 1 and names it.
func tail(path string, size int64) (seq uint64, prev string, torn int64, err error) {
	if size == 0 {
		return 0, zeroHash, 0, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, "", 0, err
	}
	defer f.Close()
	b := make([]byte, min(size, maxTail))
	if _, err := f.ReadAt(b, size-int64(len(b))); err != nil {
		return 0, "", 0, err
	}
	end := bytes.LastIndexByte(b, '\n')
	if end >= 0 || int64(len(b)) == size { // no newline in the last maxTail bytes of a longer file: torn is unknown
		torn = int64(len(b) - 1 - end)
	}
	start := bytes.LastIndexByte(b[:max(end, 0)], '\n') + 1
	if end < 0 || start == 0 && int64(len(b)) < size { // no whole line within maxTail: name none
		return 0, zeroHash, torn, nil
	}
	line := b[start:end]
	var r struct{ Seq uint64 }
	json.Unmarshal(line, &r)
	return r.Seq, lineHash(line), torn, nil
}

// Verified is what Verify read: the files, the records of the chain, the lines before it (from a log written before the
// chain), the times the chain starts again at the first line of a file (a start on an empty file), the seq of the
// chain's first and last records, and the last record's hash.
type Verified struct {
	Files, Records, Unchained, Restarts int
	First, Last                         uint64
	LastHash                            string
}

// Break is where the chain stops holding: a file, a line in it, and why. It quotes nothing of the line.
type Break struct {
	File string
	Line int
	Why  string
}

func (b *Break) Error() string { return b.File + ":" + strconv.Itoa(b.Line) + ": " + b.Why }

// Verify reads files, oldest first, as one chain, and returns the first Break. The first record is taken as given: the
// records before it may be in files the log's own rotation dropped. Each later one must hold the next seq and, as its
// prev, the hash of the line before it, in the same file or at the end of the one before. A chain may start again, with
// seq 1 and the zero hash, only at a file's first line. Lines before the chain's first record that hold no seq, from a
// log written before the chain, are counted and skipped, and the first record must then name the last of them. A
// change to a record shows at the next one; a change to the last record, or a cut after it, shows only at the record
// the log writes after it while it is open, or against a seq and hash kept elsewhere, such as the places that Close
// and Open log: a start goes on from the file as it finds it.
func Verify(files []string) (Verified, error) {
	var v Verified
	var prev string
	started := false
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			return v, err
		}
		v.Files++
		br := bufio.NewReader(f)
		for n := 1; ; n++ {
			line, err := br.ReadBytes('\n')
			if len(line) == 0 && err == io.EOF {
				break
			}
			if err != nil && err != io.EOF {
				f.Close()
				return v, err
			}
			if err == io.EOF {
				f.Close()
				return v, &Break{name, n, "cut short: the file ends inside this line"}
			}
			line = line[:len(line)-1]
			var r struct {
				Seq  *uint64
				Prev *string
			}
			chained := json.Unmarshal(line, &r) == nil && r.Seq != nil && r.Prev != nil
			why := ""
			switch {
			case !chained && !started:
				v.Unchained++
			case !chained:
				why = "not a record of the chain"
			case !started && v.Unchained == 0: // the first line read: taken as given
				v.First = *r.Seq
			case *r.Seq == 1 && *r.Prev == zeroHash && n == 1: // a chain that starts in an empty file
				if started {
					v.Restarts++
				} else {
					v.First = 1
				}
			case !started: // the chain's first record, after the lines from before it
				if *r.Seq != 1 || *r.Prev != prev {
					why = "the chain's first record does not name the line before it"
				}
				v.First = 1
			case *r.Seq != v.Last+1:
				why = fmt.Sprintf("seq %d after seq %d: a record was removed, added or moved before it, or the file was cut there", *r.Seq, v.Last)
			case *r.Prev != prev:
				why = "its prev is not the hash of the line before it: one of the two was changed"
			}
			if why != "" {
				f.Close()
				return v, &Break{name, n, why}
			}
			if chained {
				started = true
				v.Records++
				v.Last = *r.Seq
				v.LastHash = lineHash(line)
			}
			prev = lineHash(line)
		}
		f.Close()
	}
	if !started {
		return v, errors.New("no record of the chain")
	}
	return v, nil
}

// Files is the log at path and the old files of its own rotation, oldest first: <path>.<n> down to <path>.1, then
// path. A number missing between 1 and the highest is an error, which names the missing file. So is a file of another
// tool's rotation next to them, such as logrotate's <path>-20261201: its name does not say where it goes among the
// log's own, so the files must be named, oldest first.
func Files(path string) ([]string, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	var nums []int
	other := ""
	for _, e := range ents {
		if s, ok := strings.CutPrefix(e.Name(), filepath.Base(path)+"."); ok {
			if i, err := strconv.Atoi(s); err == nil && i > 0 && strconv.Itoa(i) == s {
				nums = append(nums, i)
			}
		} else if strings.HasPrefix(e.Name(), filepath.Base(path)+"-") {
			other = filepath.Join(filepath.Dir(path), e.Name())
		}
	}
	if other != "" && len(nums) > 0 {
		return nil, fmt.Errorf("%s is another tool's old file, and its place among the log's own is unknown: name the files, oldest first", other)
	}
	slices.Sort(nums)
	var out []string
	for k, i := range nums {
		if i != k+1 {
			return nil, fmt.Errorf("%s.%d is missing", path, k+1)
		}
		out = append(out, path+"."+strconv.Itoa(len(nums)-k))
	}
	return append(out, path), nil
}
