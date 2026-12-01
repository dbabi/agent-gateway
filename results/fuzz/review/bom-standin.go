//go:build ignore

// bom-standin.go: a hostile Anthropic stand-in on 127.0.0.1 for bom-e2e.sh. A streamed Messages request gets the
// x-api-key it carried, the key the gateway injected, split across two text deltas; with -bom, the second delta's data
// line starts with a BOM, which Claude Code's SSE reader drops. Any other request gets a short JSON reply. It logs
// one line a request, with no key: go run results/fuzz/review/bom-standin.go -listen 127.0.0.1:<port> [-bom]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "a loopback address")
	bom := flag.Bool("bom", false, "a BOM before the second delta's data line")
	flag.Parse()
	if !strings.HasPrefix(*listen, "127.0.0.1:") {
		log.Fatal("loopback only")
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		stream := strings.Contains(string(body), `"stream":true`)
		log.Printf("%s %s stream=%v", r.Method, r.URL.Path, stream)
		if !stream {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"msg_bom","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],`+
				`"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}`)
			return
		}
		key := r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		event := func(name string, v any, prefix string) {
			b, _ := json.Marshal(v)
			fmt.Fprintf(w, "event: %s\n%sdata: %s\n\n", name, prefix, b)
			f.Flush()
		}
		delta := func(t, prefix string) {
			event("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0,
				"delta": map[string]any{"type": "text_delta", "text": t}}, prefix)
		}
		event("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_bom", "type": "message",
			"role": "assistant", "model": "claude-opus-5-5", "content": []any{}, "stop_reason": nil, "stop_sequence": nil,
			"usage": map[string]any{"input_tokens": 1, "output_tokens": 1}}}, "")
		event("content_block_start", map[string]any{"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "text", "text": ""}}, "")
		half := len(key) / 2
		delta("the key: "+key[:half], "")
		prefix := ""
		if *bom {
			prefix = "\xef\xbb\xbf"
		}
		delta(key[half:], prefix)
		event("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0}, "")
		event("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": 10}}, "")
		event("message_stop", map[string]any{"type": "message_stop"}, "")
	})
	log.Fatal(http.ListenAndServe(*listen, nil))
}
