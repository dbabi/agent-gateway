// The JSON decode before #10, kept as the oracle that FuzzDecodeOracle checks decodeLimited against: a token walk for
// the caps, then encoding/json's decode. It is internal/schema/json.go at a263dd2, verbatim but for this comment and
// the names. That file was adapted from agentbox internal/ops (DecodeLimited, walkJSON; github.com/dbabi/agentbox,
// Apache-2.0, same owner).
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzDecodeOracle checks decodeLimited against the token walk and decode it replaced (#10): for each body, both give
// the same tree, or both refuse it, and a refusal for a cap is one for the same cap. n picks the caps: below 0 the real
// ones, else up to 15 levels and 255 values (0 is no cap), so the fuzzer reaches them. A body that is not UTF-8 is
// skipped: Validate refuses it before it decodes.
func FuzzDecodeOracle(f *testing.F) {
	seedValidate(f)
	nest := strings.Repeat("[", 16) + strings.Repeat("]", 16)
	for _, s := range []string{
		`{"a":1,"a":2}`, `{"a":1,"a":2}`, `[1 2]`, `[1,]`, `[,1]`, `[`, `[1`, `{`, `{"a"`, `{"a" 1}`, `{"a":1 "b":2}`,
		`{"a":1,}`, `{,}`, `{1:2}`, `1e400`, `-1e400`, `1e-400`, `-0`, `01`, `1.`, `.5`, `1e`, `1e+`, `-`, `+1`, `0.0e0`,
		`123456789012345678901234567890`, `1E+2`, `"😀"`, `"\ud83d"`, `"\ud83dx"`, `"\ude00\ud83d"`,
		`"\ud83dA"`, `"\ud83d\uZZZZ"`, `"\uZZZZ"`, `"\u12"`, `"\'"`, `"a\u0000b"`, "\"a\tb\"", `"\\\""`, `"\\"`, `"\"`,
		`"\/\b\f\n\r\t"`, `"éé"`, `true`, `tru`, `truex`, `nul`, `null `, `[true,false,null]`, `{} x`, `{}}`, "{}\n",
		" \t\r\n{ \"a\" : [ 1 , 2 ] } ", nest, nest[1:], `{"model":"m","messages":[{"role":"user","content":"x\\n"}]}`} {
		f.Add(s, -1)
		f.Add(s, 4|6<<4)
	}
	// a '}' where an array's next element would start is no element, so it is past no cap: the walk's More is false at
	// it, as at a ']'
	f.Add(`{"a":"x","b":[}`, 14|3<<4)
	f.Add(`[1}`, 2<<4)
	f.Fuzz(func(t *testing.T, body string, n int) {
		if !utf8.ValidString(body) {
			return
		}
		depth, values := MaxDepth, MaxValues
		if n >= 0 {
			depth, values = n&15, n>>4&255
		}
		got, err := decodeLimited([]byte(body), depth, values)
		want, werr := oracleDecode([]byte(body), depth, values)
		switch {
		case (err == nil) != (werr == nil):
			t.Fatalf("caps %d, %d: error %v, the oracle's %v", depth, values, err, werr)
		case errors.Is(err, errTooDeep) != errors.Is(werr, errTooDeep), errors.Is(err, errTooMany) != errors.Is(werr, errTooMany):
			t.Fatalf("caps %d, %d: refused for %v, the oracle for %v", depth, values, err, werr)
		case !reflect.DeepEqual(got, want):
			t.Fatalf("caps %d, %d: decoded %#v, the oracle %#v", depth, values, got, want)
		}
	})
}

func oracleDecode(b []byte, depth, values int) (any, error) {
	if err := oracleWalk(b, depth, values); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	// More is false at a stray } or ], so check the rest is JSON whitespace, as json.Unmarshal does.
	if len(bytes.TrimLeft(b[d.InputOffset():], " \t\r\n")) != 0 {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func oracleWalk(b []byte, depth, values int) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	n := 0
	var walk func(d int) error
	walk = func(d int) error {
		if n++; values > 0 && n > values {
			return errTooMany
		}
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if t == json.Delim('{') || t == json.Delim('[') {
			if depth > 0 && d >= depth {
				return errTooDeep
			}
			d++
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				if seen[k.(string)] {
					return fmt.Errorf("duplicate key %q", k)
				}
				seen[k.(string)] = true
				if err := walk(d); err != nil {
					return err
				}
			}
		case json.Delim('['):
			for dec.More() {
				if err := walk(d); err != nil {
					return err
				}
			}
		default:
			return nil
		}
		_, err = dec.Token()
		return err
	}
	return walk(0)
}
