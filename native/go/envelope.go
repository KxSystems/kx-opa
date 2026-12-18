// Result envelopes returned across the cgo boundary as JSON. Every Go entry
// point returns one of these (never a bare bool/AST) so that the q side can
// always distinguish a genuine deny (allow=false, ok=true) from an engine/eval
// error (ok=false).
//
// ABI 1.0.0 error taxonomy: every ok=false carries an `error` that STARTS with
// one of these prefixes, so a log line or a seam refusal reason is greppable:
//
//	config:   the cfg_json / lifecycle is wrong (bad JSON, empty bundle_paths,
//	          a bundle that would not load, overlapping bundle roots, a flat
//	          module inside a bundle's roots, engine not initialized)
//	prepare:  a module or query would not compile, or a query is unregistered
//	          with allow_lazy off
//	eval:     OPA raised during Eval/Partial, or a result would not marshal
//	input:    the caller's input/unknowns/data-path JSON is malformed
//	store:    the in-memory data store refused the write (incl. a path outside
//	          the declared roots)
//	call:     added by the q wrapper when the native call itself signalled
package main

import "encoding/json"

type decideEnvelope struct {
	OK    bool   `json:"ok"`
	Allow bool   `json:"allow"`
	Value any    `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

// queryEnvelope carries any Rego value (a set, a table, a limits document).
// There is no `allow`: a caller that needs the fail-closed contract calls decide.
//
// `defined` is always present. `value` is present iff the query is defined,
// INCLUDING a rule defined as JSON null (`"value":null`), so null and undefined
// stay distinguishable: Value is pre-marshalled, and omitempty on a RawMessage
// drops only the empty (undefined) case, never the four bytes `null`.
type queryEnvelope struct {
	OK      bool            `json:"ok"`
	Defined bool            `json:"defined"`
	Value   json.RawMessage `json:"value,omitempty"`
	Error   string          `json:"error,omitempty"`
}

// initEnvelope is never missing prepared/data_roots (an empty list is `[]`, not
// absent), and a FAILED init/reload reports the data_version still in force
// (0 only if nothing was ever initialised).
type initEnvelope struct {
	OK          bool     `json:"ok"`
	Error       string   `json:"error,omitempty"`
	Prepared    []string `json:"prepared"`
	DataRoots   []string `json:"data_roots"`
	DataVersion int64    `json:"data_version"`
}

// setDataEnvelope always reports the version in force, so a refused write and a
// successful one are told apart by `ok`, not by whether the version moved.
type setDataEnvelope struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Version int64  `json:"version"`
}

type partialEnvelope struct {
	OK      bool            `json:"ok"`
	Partial json.RawMessage `json:"partial,omitempty"` // the inner {"queries":...} object
	Error   string          `json:"error,omitempty"`
}

type healthEnvelope struct {
	OK          bool     `json:"ok"`
	Initialized bool     `json:"initialized"`
	Queries     int      `json:"queries"`
	Prepared    []string `json:"prepared"`
	DataRoots   []string `json:"data_roots"`
	DataVersion int64    `json:"data_version"`
	ABI         string   `json:"abi"`
}

// toJSON never fails the caller: a marshal error degrades to a fail-closed
// envelope so q always receives parseable JSON.
func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"ok":false,"error":"eval: marshal failure"}`
	}
	return string(b)
}
