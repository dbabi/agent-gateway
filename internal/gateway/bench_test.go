package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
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
// is the body's. Their prose lets the canary views skip most of their work; source-16384KiB is 16 MiB of this repo's
// Go source, whose `//`, `:=`, `||`, 0x and escapes in strings make them do it.
func BenchmarkRequestChecks(b *testing.B) { benchRequest(b, true, true) }

// BenchmarkRequestCanary and BenchmarkRequestSchema are BenchmarkRequestChecks' two parts alone: the canary scans, and
// the schema check.
func BenchmarkRequestCanary(b *testing.B) { benchRequest(b, false, true) }

func BenchmarkRequestSchema(b *testing.B) { benchRequest(b, true, false) }

func benchRequest(b *testing.B, validate, scan bool) {
	e := newEnv(&testing.T{}, nil)
	ss := e.server.Sessions.Find(e.key)
	r, _ := http.NewRequest("POST", "/", nil)
	run := func(name string, body []byte) {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if validate {
					if _, rj := schema.Validate(schema.Endpoints["/anthropic/v1/messages"], body, &schema.Policy{}); rj != nil {
						b.Fatal(rj)
					}
				}
				if scan && e.server.requestCanary(r, ss, "anthropic", body) != "" {
					b.Fatal("hit")
				}
			}
		})
	}
	for _, n := range []int{8 << 10, 1 << 20, 16 << 20} {
		run(fmt.Sprintf("%dKiB", n>>10), []byte(msg(strings.Repeat("lorem ipsum dolor sit amet\\n", n/28))))
	}
	run("source-16384KiB", sourceMsg(b, 16<<20))
}

// sourceMsg is a Messages request whose text is up to n bytes of this repo's Go source, encoded as a JS client encodes
// it, with no HTML escapes.
func sourceMsg(b *testing.B, n int) []byte {
	files, _ := filepath.Glob("../egress/*.go")
	files = append(files, "../canary/canary.go", "../schema/schema.go", "gateway.go", "views.go")
	var src []byte
	for len(src) < n {
		for _, f := range files {
			p, err := os.ReadFile(f)
			if err != nil {
				b.Fatal(err)
			}
			src = append(src, p...)
		}
	}
	var s strings.Builder
	enc := json.NewEncoder(&s)
	enc.SetEscapeHTML(false)
	enc.Encode(string(src[:bytes.LastIndexByte(src[:n], '\n')+1])) // whole lines, so no rune is cut
	return []byte(`{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":` + strings.TrimSpace(s.String()) + `}]}`)
}

// BenchmarkReplyChecks is the reply-side work on about 1 MiB of text, through the gateway from a stand-in with no
// network: a buffered reply (scanned raw and JSON-unescaped once and twice) and a stream of text deltas (scanned raw,
// as the joined view, and as each event goes out). Bytes per second is the reply's.
func BenchmarkReplyChecks(b *testing.B) {
	line := "lorem ipsum dolor sit amet, consectetur adipiscing elit\n"
	var sb strings.Builder
	for sb.Len() < 1<<20 {
		sb.WriteString(textEvent(line))
	}
	esc, _ := json.Marshal(strings.Repeat(line, 1<<20/len(line)))
	reply := make(chan *http.Response, 1)
	e := newEnv(&testing.T{}, func(s *Server) {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return <-reply, nil })
	})
	for _, c := range []struct{ name, ct, body, req string }{
		{"buffered", "application/json", `{"content":[{"type":"text","text":` + string(esc) + `}]}`, msg("hi")},
		{"stream", "text/event-stream", sb.String(), stream(msg("hi"))},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(c.body)))
			for b.Loop() {
				reply <- &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {c.ct}}, Body: io.NopCloser(strings.NewReader(c.body))}
				r, _ := http.NewRequest("POST", e.gw.URL+"/anthropic/v1/messages", strings.NewReader(c.req))
				r.Header.Set("X-Api-Key", e.key)
				resp, err := http.DefaultClient.Do(r)
				if err != nil {
					b.Fatal(err)
				}
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || n != int64(len(c.body)) {
					b.Fatal(resp.StatusCode, n, err)
				}
			}
		})
	}
}
