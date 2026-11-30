package gateway

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/dbabi/agent-gateway/internal/schema"
)

// BenchmarkRoundTrip is one small model request through the gateway to the stand-in and back, against the same
// request sent to the stand-in straight: the difference is what the gateway adds.
func BenchmarkRoundTrip(b *testing.B) {
	e := newEnv(&testing.T{}, nil)
	body := msg("hi")
	b.Run("via-gateway", func(b *testing.B) {
		for b.Loop() {
			r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", strings.NewReader(body))
			r.Header.Set("X-Api-Key", e.key)
			resp, err := http.DefaultClient.Do(r)
			if err != nil || resp.StatusCode != 200 {
				b.Fatal(err, resp.StatusCode)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
	up := e.server.Upstreams["anthropic"].Base.String()
	b.Run("direct", func(b *testing.B) {
		for b.Loop() {
			r, _ := http.NewRequest("POST", up+"/v1/messages", strings.NewReader(body))
			r.Header.Set("X-Api-Key", realAnthropic)
			resp, err := http.DefaultClient.Do(r)
			if err != nil || resp.StatusCode != 200 {
				b.Fatal(err, resp.StatusCode)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}

// BenchmarkRequestChecks is the request-side work on bodies of growing size: the schema check and the canary scans,
// raw and JSON-unescaped once and twice (the body holds escaped backslashes, so it gets all three). Bytes per second
// is the body's.
func BenchmarkRequestChecks(b *testing.B) {
	e := newEnv(&testing.T{}, nil)
	ss := e.server.Sessions.Find(e.key)
	r, _ := http.NewRequest("POST", "/", nil)
	for _, n := range []int{8 << 10, 1 << 20, 16 << 20} {
		body := []byte(msg(strings.Repeat("lorem ipsum dolor sit amet\\n", n/28)))
		b.Run(fmt.Sprintf("%dKiB", n>>10), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if _, rj := schema.Validate(schema.Endpoints["/anthropic/v1/messages"], body, &schema.Policy{}); rj != nil {
					b.Fatal(rj)
				}
				if e.server.requestCanary(r, ss, body) != "" {
					b.Fatal("hit")
				}
			}
		})
	}
}
