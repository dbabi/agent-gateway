package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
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

// FuzzUnescapeJSON holds unescapeJSON to encoding/json, as the client reads: b as a JSON string's body decodes to what
// encoding/json makes of it, and b as a JSON document holds each of its strings, keys too, whole in the view. On any
// bytes the view is no longer than b, so the views stay within the body's caps, and b with no backslash is its own.
func FuzzUnescapeJSON(f *testing.F) {
	for _, s := range []string{`plain`, `a\nb\tc\rd\"e\\f\/g`, `A\u002d\u00e9`, `\ud83d\ude00 smile`, `\ud83d alone`, `\uZZZZ`, `\u12`,
		`trailing \`, `\b\f`, `sk\u002dant-api03-x`, `\ud83d\u0041`, `\udc00\ud800`, `\ud83d\\ude00`, "\xff\\u0041",
		`{"a\u0062":["x\"y",{"k":"\\u0073k\n"}],"n":1}`, `"{\"a\":\"\\u0073k\\n\"}"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got := unescapeJSON(b)
		if len(got) > len(b) {
			t.Fatalf("%q: the view %q is longer", b, got)
		}
		if bytes.IndexByte(b, '\\') < 0 && !bytes.Equal(got, b) {
			t.Fatalf("%q has no escape, but its view is %q", b, got)
		}
		if !utf8.Valid(b) { // encoding/json reads invalid UTF-8 as U+FFFD; the view keeps the bytes, which the scans drop
			return
		}
		var s string
		if json.Unmarshal(append(append([]byte{'"'}, b...), '"'), &s) == nil && string(got) != s {
			t.Fatalf("%q: the view is %q, encoding/json reads %q", b, got, s)
		}
		var doc any
		if json.Unmarshal(b, &doc) == nil {
			eachString(doc, func(s string) {
				if !bytes.Contains(got, []byte(s)) {
					t.Fatalf("%q: the view %q does not hold its string %q", b, got, s)
				}
			})
		}
	})
}

// eachString calls fn with every string in v, a value encoding/json decoded into an any, object keys too.
func eachString(v any, fn func(string)) {
	switch x := v.(type) {
	case string:
		fn(x)
	case []any:
		for _, e := range x {
			eachString(e, fn)
		}
	case map[string]any:
		for k, e := range x {
			fn(k)
			eachString(e, fn)
		}
	}
}

// FuzzSSEText holds sseText to what the stream relay needs of it. Unless the view fails, the text an SDK reads by its
// own line rules (sdkText), with a BOM at a line's start dropped and kept, is a start of the view's text, so the
// upstream's framing can't hide a key from the joined view. The text and why it stops are the same however the stream
// is cut into reads. After the reads, end is just past an event's end, a line's end, and the bytes up to it give the
// whole text: the bytes past it, which the relay holds back, have given none. A prefix of a stream is a stream too, so
// this holds after every read.
func FuzzSSEText(f *testing.F) {
	for _, s := range []string{
		"event: content_block_delta\r\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"one \"}}\r\n\r\n",
		"data: {\"delta\":\"x\"}\rdata: {\"delta\":\"y\"}\r\r: comment\rid: 7\rdata: [DONE]\r\r",
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"a\",\"arguments\":\"b\"}}]}}]}\n\ndata\n\n",
		"data: {\"a\":\ndata: {\"delta\":\"x\"}\ndata: }\n\n",
		"data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"text\",\"text\":\"a\"}}\r\n\r",
		"data: {\"type\":\"response.output_item.added\",\"item\":{\"arguments\":\"a\"}}\n\ndata: {\"delta\":\"b\"",
		// a BOM before a data line, read by an SDK that drops it and not by one that keeps it, and a line that is only a
		// BOM, which ends the event for an SDK that drops it
		"data: {\"delta\":\"x\"}\n\n\xef\xbb\xbfdata: {\"delta\":\"y\"}\n\ndata: {\"delta\":\"z\"}\n\n",
		"data: {\"delta\":\"x\"}\n\ndata: {\"delta\":\ndata: \"y\"}\n\xef\xbb\xbf\ndata: z\n\n",
	} {
		f.Add([]byte(s), []byte{0, 2, 16})
	}
	f.Fuzz(func(t *testing.T, b, cuts []byte) {
		// the relay reads a last line or event with no end too
		if vtext, vwhy, _ := sseFeed(append(b[:len(b):len(b)], "\n\n"...), nil); vwhy == "" {
			for _, drop := range []bool{false, true} {
				if st := sdkText(b, drop); !bytes.HasPrefix(vtext, st) {
					t.Fatalf("%q: the view reads %q, an SDK that drops a BOM (%v) %q", b, vtext, drop, st)
				}
			}
		}
		text, why, s := sseFeed(b, nil)
		ctext, cwhy, cs := sseFeed(b, cuts)
		if cwhy != why || !bytes.Equal(ctext, text) || why == "" && cs.end != s.end {
			t.Fatalf("%q cut at %v: %q, %q, end %d; in one read %q, %q, end %d", b, cuts, ctext, cwhy, cs.end, text, why, s.end)
		}
		if why != "" {
			return
		}
		if s.n != int64(len(b)) || s.end > s.n || s.end > 0 && b[s.end-1] != '\n' && b[s.end-1] != '\r' {
			t.Fatalf("%q: n %d, end %d", b, s.n, s.end)
		}
		if ptext, pwhy, ps := sseFeed(b[:s.end], nil); pwhy != "" || !bytes.Equal(ptext, text) || ps.end != s.end {
			t.Fatalf("%q up to end %d: %q, %q, end %d; the whole stream %q", b, s.end, ptext, pwhy, ps.end, text)
		}
	})
}

// sseFeed feeds b to a new sseText in reads of cuts[i]+1 bytes in turn, or in one read if cuts is empty, until one
// fails, and returns the text, why it failed, and the view.
func sseFeed(b, cuts []byte) ([]byte, string, *sseText) {
	var s sseText
	var text []byte
	for i := 0; len(b) > 0; i++ {
		n := len(b)
		if len(cuts) > 0 {
			n = min(n, int(cuts[i%len(cuts)])+1)
		}
		t, why := s.feed(b[:n])
		if text = append(text, t...); why != "" {
			return text, why, &s
		}
		b = b[n:]
	}
	return text, "", &s
}

// sdkText is the delta text an SDK reads from stream b by its own line rules, apart from sseText's code: a line ends at
// CR, LF or CRLF, and the last one is read with no end too; a data line's value, one space after the colon dropped,
// joins the event's others with LF; an empty line ends the event. dropBOM drops one BOM at a line's start, as Claude
// Code 2.1.333's reader (Ku in its claude.exe) and the TypeScript SDKs' TextDecoder do; the Python SDKs keep it. Data
// that is not one JSON document fails the SDK's parse, and its stream: the text ends there.
func sdkText(b []byte, dropBOM bool) []byte {
	var text, data []byte
	lines := 0
	for len(b) > 0 {
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			i = len(b)
		}
		line := b[:i]
		if i+1 < len(b) && b[i] == '\r' && b[i+1] == '\n' {
			i++
		}
		b = b[min(i+1, len(b)):]
		if dropBOM {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		if len(line) > 0 {
			if name, value, _ := bytes.Cut(line, []byte(":")); string(name) == "data" {
				data = append(append(data, bytes.TrimPrefix(value, []byte(" "))...), '\n')
				lines++
			}
			continue
		}
		if lines > 0 {
			d := data[:len(data)-1]
			if !json.Valid(d) {
				return text
			}
			text = append(text, deltaText(d)...)
		}
		data, lines = data[:0], 0
	}
	return text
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
		`data: {"choices":[{"delta":{"tool_calls":[{"function":{"name":" seven","arguments":""}}]}}]}`, "",
		`data: {"choices":[{"delta":{"tool_calls":[{"function":{"name":"x","arguments":" eight"}}]}}]}`, "", // a name beside arguments is left out
		`data: {"choices":[{"delta":{"function_call":{"name":" nine"}}}]}`, "",
		`data: {"choices":[{"delta":{"function_call":{"name":"x","arguments":" ten"}}}]}`, "",
		`data: [DONE]`, ": comment", "id: 7", "data: not json", "",
	}, "\r\n")
	want := `one {"a":two three four five six seven eight nine ten`
	// the same events with every line ended by a bare CR or LF. An event's data on several lines is read joined, as
	// the SDKs read it, and line by line, as a client that parses each line alone reads it. Where the two read the
	// same text, it is read once; where they don't, feed fails (event_lines). Data that is not one JSON document fails
	// an SDK's parse, so only the line-by-line reading counts.
	cr := strings.ReplaceAll(stream, "\r\n", "\r")
	lf := strings.ReplaceAll(stream, "\r\n", "\n")
	multi := strings.Replace(lf, `data: {"type":"content_block_delta","index":0,`, "data: {\"type\":\"content_block_delta\",\ndata\ndata: \"index\":0,", 1)
	for name, c := range map[string]struct{ stream, want, why string }{"CRLF": {stream, want, ""}, "CR": {cr, want, ""}, "LF": {lf, want, ""},
		"two JSON data lines":                               {"data: {\"delta\":\"x\"}\ndata: {\"delta\":\"y\"}\n\n", "xy", ""},
		"a JSON data line, then one with no value":          {"data: {\"delta\":\"x\"}\ndata\n\n", "x", ""},
		"a delta on three data lines, none JSON alone":      {multi, "", "event_lines"},
		"a delta line inside a document that has no delta":  {"data: {\"a\":\ndata: {\"delta\":\"x\"}\ndata: }\n\n", "", "event_lines"},
		"a delta line inside a document with another delta": {"data: {\"delta\":\"x\",\"a\":\ndata: {\"delta\":\"y\"}\ndata: }\n\n", "", "event_lines"},
		// Claude Code and the TypeScript SDKs drop a BOM at a line's start, and the Python SDKs keep it: the line is a
		// data line, or the end of an event, for one and no field for the other
		"a data line behind a BOM":    {"data: {\"delta\":\"x\"}\n\n\xef\xbb\xbfdata: {\"delta\":\"y\"}\n\n", "", "event_lines"},
		"a line that is only a BOM":   {"data: {\"delta\":\ndata: \"x\"}\n\xef\xbb\xbf\ndata: y\n\n", "", "event_lines"},
		"a BOM at the stream's start": {"\xef\xbb\xbfdata: {\"delta\":\"x\"}\n\n", "", "event_lines"},
	} {
		for _, n := range []int{1, 3, 17, len(c.stream)} {
			var s sseText
			var got []byte
			why := ""
			for i := 0; i < len(c.stream) && why == ""; i += n {
				var txt []byte
				txt, why = s.feed([]byte(c.stream[i:min(i+n, len(c.stream))]))
				got = append(got, txt...)
			}
			if why != c.why || why == "" && string(got) != c.want {
				t.Fatalf("%s, chunks of %d: %q, %q; want %q, %q", name, n, got, why, c.want, c.why)
			}
		}
	}
	// each field is read alone and by its exact name, the last of two members with one name counting, as a JavaScript
	// or Python client reads an event: a field of another type, or one named in another case, hides no other
	for data, want := range map[string]string{
		`{"delta":{"type":"text_delta","text":"a"},"choices":1}`:                           "a",
		`{"delta":{"type":"text_delta","text":"a","thinking":5}}`:                          "a",
		`{"delta":{"type":"text_delta","text":"a"},"Delta":{"text":"x"}}`:                  "a",
		`{"delta":{"text":"a","Text":"x"}}`:                                                "a",
		`{"delta":"x","delta":"a"}`:                                                        "a",
		`{"choices":[{"delta":{"content":"a","tool_calls":1}},2,{"delta":"x"}]}`:           "a",
		`{"choices":[{"delta":{"tool_calls":[{"function":{"name":1,"arguments":"a"}}]}}]}`: "a",
		`[{"delta":"x"}]`: "",
		// a start event's text, which the block's deltas are appended to; a done event repeats the whole block
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"a"}}`:                            "a",
		`{"type":"message_start","message":{"content":[{"type":"text","text":"a"},{"type":"thinking","thinking":"b"}]}}`: "ab",
		`{"type":"response.output_item.added","item":{"type":"function_call","arguments":"a"}}`:                          "a",
		`{"type":"response.output_item.done","item":{"type":"function_call","arguments":"x"}}`:                           "",
		`{"type":"response.completed","response":{"output":[{"content":[{"type":"output_text","text":"x"}]}]}}`:          "",
		`{"type":"content_block_delta","index":0,"content_block":{"type":"text","text":"x"}}`:                            "",
	} {
		if got := string(deltaText([]byte(data))); got != want {
			t.Errorf("%s: %q, want %q", data, got, want)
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
	if _, why := new(sseText).feed([]byte("data: " + strings.Repeat("x", maxLine) + "\n\n")); why != "event_bytes" {
		t.Fatalf("a line past maxLine: %q, want event_bytes", why)
	}
	data := "data: " + strings.Repeat("x", 1<<20) + "\n"
	if _, why := new(sseText).feed([]byte(strings.Repeat(data, 5))); why != "event_bytes" {
		t.Fatalf("an event's data past maxLine: %q, want event_bytes", why)
	}
	// The joined text, decoded again as a tool decodes the partial_json it joins, decodes an escape split across two
	// deltas as it decodes the whole text (#12): the \u escape of the key's first '-', a \n in a decoy, and every other
	// escape and byte, cut between two deltas after each byte, in reads of 1, 3, 17 and all of the stream. An escape
	// still open at the end is decoded as it stands. A surrogate pair is left out: split, it decodes as two U+FFFD.
	decoy := "ghp_" + strings.Repeat("Dc0y", 9)
	whole := fmt.Sprintf(`{"command":"echo sk\u%04x%s %s\n%s \\\"\\\\ \uZZ \\u12 \u%04x"}\u00`, '-', realAnthropic[3:], decoy[:20], decoy[20:], 'é')
	decoded := unescapeJSON([]byte(whole))
	for cut := 1; cut < len(whole); cut++ {
		two := partialEvent(whole[:cut]) + partialEvent(whole[cut:])
		for _, n := range []int{1, 3, 17, len(two)} {
			var s sseText
			var u unescaper
			var got []byte
			for i := 0; i < len(two); i += n {
				txt, _ := s.feed([]byte(two[i:min(i+n, len(two))]))
				got = append(got, u.feed(txt, false)...)
			}
			if got = append(got, u.feed(nil, true)...); !bytes.Equal(got, decoded) {
				t.Fatalf("cut between two deltas after byte %d, in reads of %d: not decoded as the whole is; the key whole %v, the decoy %v",
					cut, n, bytes.Contains(got, []byte(realAnthropic)), bytes.Contains(got, []byte(decoy[:20]+"\n"+decoy[20:])))
			}
		}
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
