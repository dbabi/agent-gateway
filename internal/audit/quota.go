package audit

import (
	"sync"
	"time"
)

// PreSessionPerSec bounds the records of refusals made before a session is known, on the shared listeners of the model
// API (#28) and of the proxy (#98): any local process can make those as fast as it can connect. Each has a Quota of
// that many at once, and that many a second after.
const PreSessionPerSec = 10

// Quota bounds one source of records, such as the refusals on one session's sockets (#97): burst of them at once, and
// perSec more each second after that (a token bucket). A record past it is not written, only counted, and once a
// second while that goes on, report gets the count, to write in one record of its own. It takes the shape of the
// model API's quota on refusals made before a session is known (#28). A nil Quota allows every record.
type Quota struct {
	burst, perSec float64
	report        func(n int)
	now           func() time.Time

	mu      sync.Mutex
	tokens  float64
	last    time.Time // when tokens was last brought up to date; zero before the first Allow
	dropped int       // records not written, not yet reported
}

// NewQuota is a full bucket of burst tokens, refilled at perSec a second.
func NewQuota(burst int, perSec float64, report func(n int)) *Quota {
	return &Quota{burst: float64(burst), perSec: perSec, report: report, now: time.Now, tokens: float64(burst)}
}

// Allow reports whether one more record may be written. One that may not is counted, and a second after the first
// such, Flush reports the count.
func (q *Quota) Allow() bool {
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	if !q.last.IsZero() {
		q.tokens = min(q.burst, q.tokens+now.Sub(q.last).Seconds()*q.perSec)
	}
	q.last = now
	if q.tokens >= 1 {
		q.tokens--
		return true
	}
	if q.dropped == 0 {
		time.AfterFunc(time.Second, q.Flush)
	}
	q.dropped++
	return false
}

// Flush reports the records not written since the last report, if there were any. Call it once no record is left to
// come and before the log closes, too: the process may exit before the timer fires.
func (q *Quota) Flush() {
	if q == nil {
		return
	}
	q.mu.Lock()
	n := q.dropped
	q.dropped = 0
	q.mu.Unlock()
	if n > 0 {
		q.report(n)
	}
}
