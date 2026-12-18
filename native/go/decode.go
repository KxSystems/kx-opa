// Exact JSON decoding for every inbound document (input, unknowns, set_data
// documents, cfg_json and each cfg.data subtree).
//
// Two properties plain json.Unmarshal into `any` does not give us, both of which
// can change an authorization decision:
//
//   - Numbers stay exact. json.Unmarshal turns every number into a float64, so two
//     distinct integers above 2^53 collide. decodeJSON keeps them as json.Number,
//     which OPA converts to an exact ast.Number (its own util.UnmarshalJSON does the
//     same with UseNumber).
//   - Invalid UTF-8 is refused, not repaired. encoding/json silently replaces an
//     invalid byte sequence inside a string with U+FFFD, so two different byte
//     strings (say a Latin-1 0xE9 and a 0xFF) decode to the same subject. We refuse
//     the whole document instead.
//
// The caller chooses the taxonomy prefix: `input:` for a caller's input,
// unknowns or set_data document, `config:` for cfg_json and cfg.data.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var errInvalidUTF8 = errors.New("invalid UTF-8 in JSON text (refused rather than replaced with U+FFFD)")

// decodeJSON decodes exactly one JSON value from b into v, keeping numbers exact
// (json.Number) and refusing invalid UTF-8 or trailing data.
func decodeJSON(b []byte, v any) error {
	if !utf8.Valid(b) {
		return errInvalidUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// json.Unmarshal rejects trailing data; a Decoder does not, so check it here.
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("invalid JSON: trailing data after the top-level value")
		}
		return err
	}
	return nil
}
