package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// MaxDepth and MaxValues cap a request body's JSON before the gateway builds its tree: the tree costs tens of bytes a
// value whatever the body's size, and the checks recurse once a level. The recorded Claude Code and Codex requests
// nest 10 to 16 levels deep, in their tool schemas; a long session adds values, not levels.
const (
	MaxDepth  = 64
	MaxValues = 1 << 18
)

var (
	errTooDeep = errors.New("too deep")
	errTooMany = errors.New("too many values")
)

// decodeLimited is one JSON value with numbers as json.Number, no repeated key at any depth and nothing after it,
// within depth and values: the vendor must parse the bytes the gateway checked as the gateway did. A token walk runs
// first, so no tree is built for a body past its caps.
//
// From agentbox internal/ops (DecodeLimited, walkJSON; Apache-2.0, same owner).
func decodeLimited(b []byte, depth, values int) (any, error) {
	if err := walkJSON(b, depth, values); err != nil {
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

func walkJSON(b []byte, depth, values int) error {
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

// decodeRej is the refusal of a body decodeLimited refused, at the body's root.
func decodeRej(err error) *Rejection {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errTooDeep):
		return &Rejection{What: "field", Ptr: "/", Wording: fmt.Sprintf("the request body nests JSON deeper than %d levels", MaxDepth)}
	case errors.Is(err, errTooMany):
		return &Rejection{What: "field", Ptr: "/", Wording: fmt.Sprintf("the request body holds more than %d JSON values", MaxValues)}
	}
	return &Rejection{What: "field", Ptr: "/", Wording: "the request body is not one JSON object with unique keys"}
}

// encodeJSON is v with no HTML escaping and no trailing newline.
func encodeJSON(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}
