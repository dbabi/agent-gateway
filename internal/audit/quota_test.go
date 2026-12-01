package audit

import (
	"sync"
	"testing"
	"time"
)

// A Quota (#97) allows its burst at once, then perSec a second as time passes, and never more than its burst after a
// pause. Each record past it is counted, and the count is reported once: by Flush, or by the timer a second after the
// first record it did not allow. A nil Quota allows every record.
func TestQuota(t *testing.T) {
	var mu sync.Mutex
	var reports []int
	q := NewQuota(3, 1, func(n int) { mu.Lock(); reports = append(reports, n); mu.Unlock() })
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return clock }
	allowed := func(n int) (k int) {
		for range n {
			if q.Allow() {
				k++
			}
		}
		return k
	}
	if k := allowed(5); k != 3 {
		t.Fatalf("a burst of 3, then 5 records at once: %d allowed", k)
	}
	clock = clock.Add(1500 * time.Millisecond)
	if k := allowed(3); k != 1 {
		t.Fatalf("1.5 s later at 1 a second: %d allowed, want 1", k)
	}
	q.Flush()
	q.Flush()
	if mu.Lock(); len(reports) != 1 || reports[0] != 4 {
		t.Fatalf("Flush twice after 4 records not allowed: reports %v, want [4]", reports)
	}
	mu.Unlock()
	clock = clock.Add(time.Hour)
	if k := allowed(5); k != 3 {
		t.Fatalf("an hour later: %d allowed, want the burst of 3 only", k)
	}
	deadline := time.Now().Add(3 * time.Second) // the timer runs on the real clock
	for {
		mu.Lock()
		n := len(reports)
		mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("2 records not allowed: no report from the timer within 3 s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if mu.Lock(); reports[1] != 2 {
		t.Errorf("the timer's report: %d, want 2", reports[1])
	}
	mu.Unlock()
	var none *Quota
	if !none.Allow() {
		t.Error("a nil Quota refused a record")
	}
	none.Flush()
}
