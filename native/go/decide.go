// Full-eval paths.
//
//	decide — the allow-shaped envelope: distinguishes a legitimate deny
//	         (ok=true, allow=false) from any error (ok=false), so the q wrapper
//	         fails closed only on real errors.
//	query  — the same evaluation without the allow projection: any Rego value.
//
// Both are kept (rather than folding decide into query) because the `ok` flag's
// contract — error is not a deny — is the one callers must not get wrong.
package main

import (
	"context"
	"encoding/json"

	"github.com/open-policy-agent/opa/v1/rego"
)

// evalOne resolves + evaluates a query. Returns (value, defined, errmsg).
func (e *engine) evalOne(query, inputJSON string) (any, bool, string) {
	pq, errMsg := e.resolve(query)
	if errMsg != "" {
		return nil, false, errMsg
	}

	var input any
	if err := decodeJSON([]byte(inputJSON), &input); err != nil {
		return nil, false, "input: " + err.Error()
	}

	rs, err := pq.Eval(context.Background(), rego.EvalInput(input))
	if err != nil {
		return nil, false, "eval: " + err.Error()
	}
	// Undefined result == rule did not hold == a legitimate deny, not an error.
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, false, ""
	}
	return rs[0].Expressions[0].Value, true, ""
}

func (e *engine) doDecide(query, inputJSON string) decideEnvelope {
	val, defined, errMsg := e.evalOne(query, inputJSON)
	if errMsg != "" {
		return decideEnvelope{OK: false, Error: errMsg}
	}
	if !defined {
		return decideEnvelope{OK: true, Allow: false}
	}
	allow := false
	switch v := val.(type) {
	case bool:
		allow = v
	case map[string]any:
		// richer decision doc (e.g. {allow, reasons}) — derive allow from .allow
		if b, ok := v["allow"].(bool); ok {
			allow = b
		}
	}
	return decideEnvelope{OK: true, Allow: allow, Value: val}
}

func (e *engine) doQuery(query, inputJSON string) queryEnvelope {
	val, defined, errMsg := e.evalOne(query, inputJSON)
	if errMsg != "" {
		return queryEnvelope{OK: false, Error: errMsg}
	}
	if !defined {
		// Undefined is not an error: the query simply has no value here.
		// defined=false and no `value` key.
		return queryEnvelope{OK: true, Defined: false}
	}
	// Pre-marshal so a rule defined as null still carries "value":null.
	b, err := json.Marshal(val)
	if err != nil {
		return queryEnvelope{OK: false, Error: "eval: marshal: " + err.Error()}
	}
	return queryEnvelope{OK: true, Defined: true, Value: b}
}
