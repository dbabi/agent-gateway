package gateway

import (
	"io"
	"strings"
	"testing"
)

func TestUnescapeJSON(t *testing.T) {
	for in, want := range map[string]string{
		`plain`:               "plain",
		`a\nb\tc\rd\"e\\f\/g`: "a\nb\tc\rd\"e\\f/g",
		`A\u002d\u00e9`:       "A-\u00e9",
		`\ud83d\ude00 smile`:  "\U0001F600 smile",
		`\ud83d alone`:        "� alone",
		`\uZZZZ`:              `\uZZZZ`,
		`\u12`:                `\u12`,
		`trailing \`:          `trailing \`,
		`\b\f`:                "\b\f",
		`sk\u002dant-api03-x`: "sk-ant-api03-x",
	} {
		if got := string(unescapeJSON([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// decoded once, and again while escapes are left: a JSON document inside a JSON string, as OpenAI's tool-call
	// arguments are, is whole only in the second view
	for in, want := range map[string][]string{
		`plain`:                     nil,
		`a\nb`:                      {"a\nb"},
		`"{\"a\":\"\\u0073k\\n\"}"`: {`"{"a":"\u0073k\n"}"`, "\"{\"a\":\"sk\n\"}\""},
	} {
		got := unescapedViews([]byte(in))
		if len(got) != len(want) {
			t.Fatalf("%q: %d views, want %d", in, len(got), len(want))
		}
		for i := range got {
			if string(got[i]) != want[i] {
				t.Errorf("%q: view %d is %q, want %q", in, i, got[i], want[i])
			}
		}
	}
}

// The joined delta text of each vendor's stream, whatever the chunking.
func TestSSEText(t *testing.T) {
	stream := strings.Join([]string{
		"event: message_start", `data: {"type":"message_start","message":{"content":[]}}`, "",
		"event: content_block_delta", `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"one "}}`, "",
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"a\":"}}`, "",
		`data: {"type":"content_block_delta","index":2,"delta":{"type":"thinking_delta","thinking":"two "}}`, "",
		`data: {"type":"response.output_text.delta","delta":"three "}`, "",
		`data: {"choices":[{"delta":{"content":"four "}}]}`, "",
		`data: {"choices":[{"delta":{"tool_calls":[{"function":{"arguments":"five"}}]}}]}`, "",
		`data: {"choices":[{"delta":{"refusal":" six"}}]}`, "",
		`data: {"choices":[{"delta":{"tool_calls":[{"function":{"name":" seven","arguments":" eight"}}]}}]}`, "",
		`data: {"choices":[{"delta":{"function_call":{"name":" nine","arguments":" ten"}}}]}`, "",
		`data: [DONE]`, ": comment", "id: 7", "data: not json", "",
	}, "\r\n")
	want := `one {"a":two three four five six seven eight nine ten`
	// the same events with every line ended by a bare CR or LF, with an event's data on three lines (one with no
	// value), and with an event whose data lines are each JSON, as a client that parses each line alone reads them
	cr := strings.ReplaceAll(stream, "\r\n", "\r")
	lf := strings.ReplaceAll(stream, "\r\n", "\n")
	multi := strings.Replace(lf, `data: {"type":"content_block_delta","index":0,`, "data: {\"type\":\"content_block_delta\",\ndata\ndata: \"index\":0,", 1)
	lines := "data: {\"delta\":\"x\"}\ndata: {\"delta\":\"y\"}\n\n"
	for name, c := range map[string]struct{ stream, want string }{"CRLF": {stream, want}, "CR": {cr, want}, "LF": {lf, want},
		"three data lines": {multi, want}, "two JSON data lines": {lines, "xy"}} {
		for _, n := range []int{1, 3, 17, len(c.stream)} {
			var s sseText
			var got []byte
			for i := 0; i < len(c.stream); i += n {
				txt, ok := s.feed([]byte(c.stream[i:min(i+n, len(c.stream))]))
				if !ok {
					t.Fatalf("%s, chunks of %d: feed failed", name, n)
				}
				got = append(got, txt...)
			}
			if string(got) != c.want {
				t.Fatalf("%s, chunks of %d: %q, want %q", name, n, got, c.want)
			}
		}
	}
	// an event ends at its empty line, the LF of a CRLF with it, even when the LF comes in the next read
	var s sseText
	s.feed([]byte("data: {}\r\n\r"))
	if s.end != 11 {
		t.Fatalf("an event ended by CRLF CR: end %d, want 11", s.end)
	}
	if s.feed([]byte("\nx")); s.end != 12 {
		t.Fatalf("then its LF: end %d, want 12", s.end)
	}
	// a line past maxLine fails, though it ends in the same read, and so does an event's data past it
	if _, ok := new(sseText).feed([]byte("data: " + strings.Repeat("x", maxLine) + "\n\n")); ok {
		t.Fatal("a line past maxLine passed")
	}
	data := "data: " + strings.Repeat("x", 1<<20) + "\n"
	if _, ok := new(sseText).feed([]byte(strings.Repeat(data, 5))); ok {
		t.Fatal("an event's data past maxLine passed")
	}
}

// A stream whose joined text ends in the start of the key waits; when it ends with nothing completing the key, the
// held events pass whole.
func TestStreamHeldThenReleased(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.post(t, "/anthropic/v1/messages", stream(msg("MODE:key-prefix-stream")), nil)
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(b), "ends with sk-ant") || !strings.Contains(string(b), "message_stop") {
		t.Fatalf("%d %v %q", resp.StatusCode, err, b)
	}
}
