// Partial-eval (pushdown) path. Produces the same residual shape as OPA's own
// `opa eval -f json` partial evaluation: the envelope's `partial` field is the
// inner {"queries":[...]} object, so a caller with a residual-to-filter
// translator can feed {"partial": <that>} straight into it.
//
// Partial is a refresh-time operation, not a hot path, so it is evaluated
// on-demand (no prepared-partial cache). It runs against the SAME shared
// compiler and store as decide/query, so a residual reflects the data a
// set_data has just installed.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// parseUnknowns decodes the unknowns list and parses every entry as a Rego
// reference up front, so a malformed unknown is the caller's `input:` error
// rather than surfacing from inside Partial as `eval:`. A JSON null (no list)
// returns nil, which leaves OPA's default (all of `input`) in place.
func parseUnknowns(unknownsJSON string) ([]*ast.Term, string) {
	var raw []string
	if err := decodeJSON([]byte(unknownsJSON), &raw); err != nil {
		return nil, "input: unknowns: " + err.Error()
	}
	if raw == nil {
		return nil, ""
	}
	terms := make([]*ast.Term, len(raw))
	for i, u := range raw {
		t, err := ast.ParseTerm(u)
		if err != nil {
			return nil, fmt.Sprintf("input: unknowns[%d] %q: %v", i, u, err)
		}
		if _, ok := t.Value.(ast.Ref); !ok {
			return nil, fmt.Sprintf("input: unknowns[%d] %q is not a reference (e.g. input.entry)", i, u)
		}
		terms[i] = t
	}
	return terms, ""
}

func (e *engine) doPartial(query, unknownsJSON, inputJSON string) partialEnvelope {
	unknowns, errMsg := parseUnknowns(unknownsJSON)
	if errMsg != "" {
		return partialEnvelope{OK: false, Error: errMsg}
	}
	var input any
	if err := decodeJSON([]byte(inputJSON), &input); err != nil {
		return partialEnvelope{OK: false, Error: "input: " + err.Error()}
	}

	e.mu.RLock()
	compiler := e.compiler
	store := e.store
	initialized := e.initialized
	e.mu.RUnlock()
	if !initialized {
		return partialEnvelope{OK: false, Error: "config: engine not initialized"}
	}

	opts := []func(*rego.Rego){
		rego.Query(query),
		rego.Compiler(compiler),
		rego.Store(store),
		rego.Input(input),
	}
	if unknowns != nil {
		opts = append(opts, rego.ParsedUnknowns(unknowns))
	}
	r := rego.New(opts...)
	pq, err := r.Partial(context.Background())
	if err != nil {
		return partialEnvelope{OK: false, Error: "eval: partial: " + err.Error()}
	}

	// {"partial":{"queries":[...]}} — Support is omitempty so a fully-inlined
	// residual carries only queries (the shape translate.q consumes).
	wrapped := struct {
		Partial *rego.PartialQueries `json:"partial"`
	}{pq}
	b, err := json.Marshal(wrapped)
	if err != nil {
		return partialEnvelope{OK: false, Error: "eval: marshal: " + err.Error()}
	}
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(b, &outer); err != nil {
		return partialEnvelope{OK: false, Error: "eval: remarshal: " + err.Error()}
	}
	return partialEnvelope{OK: true, Partial: outer["partial"]}
}
