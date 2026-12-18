// Unit tests for the engine (registry/decide/partial/envelope), run with
// `make -C public/native test-go` (go test). Each test
// builds its own engine, so none of them touches the package-level `eng`.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"
)

func newEngine() *engine { return &engine{prepared: map[string]rego.PreparedEvalQuery{}} }

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// bundleDir makes a bundle directory: a .manifest plus the given files.
func bundleDir(t *testing.T, manifest string, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	writeFile(t, d, ".manifest", manifest)
	for n, b := range files {
		writeFile(t, d, n, b)
	}
	return d
}

func cfgJSON(t *testing.T, paths []string, queries []string, data map[string]any) string {
	t.Helper()
	c := map[string]any{"bundle_paths": paths, "queries": queries, "allow_lazy": true}
	if data != nil {
		c["data"] = data
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	return toJSON(v)
}

func hasPrefix(t *testing.T, what, got, prefix string) {
	t.Helper()
	if !strings.HasPrefix(got, prefix) {
		t.Fatalf("%s: error %q, want prefix %q", what, got, prefix)
	}
}

// The deny-by-default pack every test reuses: carol is not in the allow list.
const denyPack = `package kx.b

default allow := false

allow if input.user in data.kx.b.users
`

func denyBundle(t *testing.T) string {
	return bundleDir(t, `{"revision":"t","roots":["kx/b"]}`, map[string]string{
		"policy.rego": denyPack,
		"data.json":   `{"kx":{"b":{"users":["alice"]}}}`,
	})
}

// ---- a flat module may not add rules inside a bundle's roots ----

func TestFlatModuleUnderBundleRootIsRefused(t *testing.T) {
	b := denyBundle(t)
	flat := t.TempDir()
	shadow := writeFile(t, flat, "shadow.rego", "package kx.b\n\nallow := true\n")

	e := newEngine()
	if r := e.doInit(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("control init: %s", r.Error)
	}
	if d := e.doDecide("data.kx.b.allow", `{"user":"carol"}`); !d.OK || d.Allow {
		t.Fatalf("control: carol should be refused, got %+v", d)
	}

	r := e.doReload(cfgJSON(t, []string{b, shadow}, []string{"data.kx.b.allow"}, nil))
	if r.OK {
		t.Fatalf("a flat module inside the bundle root was accepted")
	}
	hasPrefix(t, "shadow", r.Error, "config:")
	if !strings.Contains(r.Error, "owned by bundle") {
		t.Fatalf("error does not name the ownership: %q", r.Error)
	}
	// last-known-good: carol is still refused.
	if d := e.doDecide("data.kx.b.allow", `{"user":"carol"}`); !d.OK || d.Allow {
		t.Fatalf("after the refused reload carol should still be refused, got %+v", d)
	}
}

func TestFlatModuleScopeCases(t *testing.T) {
	b := denyBundle(t)
	cases := []struct {
		pkg     string
		refused bool
	}{
		{"kx.b.sub", true},  // under the root
		{"kx", true},        // above the root (OPA's isPathOwned is prefix either way)
		{"kx.other", false}, // a sibling: fine
		{"kx.bb", false},    // segment-wise, not string-prefix
		{"probe", false},    // unrelated
	}
	for _, c := range cases {
		flat := writeFile(t, t.TempDir(), "m.rego", "package "+c.pkg+"\n\nx := 1\n")
		r := newEngine().doInit(cfgJSON(t, []string{b, flat}, nil, nil))
		if c.refused {
			if r.OK {
				t.Errorf("package %s: accepted, want config: refusal", c.pkg)
				continue
			}
			hasPrefix(t, c.pkg, r.Error, "config:")
		} else if !r.OK {
			t.Errorf("package %s: refused (%s), want accepted", c.pkg, r.Error)
		}
	}
}

// Flat DATA under a bundle root is erased by activation (unchanged behaviour):
// it can never override the bundle's own document.
func TestFlatDataUnderBundleRootIsErased(t *testing.T) {
	b := denyBundle(t)
	flat := t.TempDir()
	writeFile(t, flat, "data.json", `{"kx":{"b":{"users":["carol"]}}, "other":{"x":1}}`)
	e := newEngine()
	if r := e.doInit(cfgJSON(t, []string{b, flat}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	if d := e.doDecide("data.kx.b.allow", `{"user":"carol"}`); !d.OK || d.Allow {
		t.Fatalf("flat data under the root reached the decision: %+v", d)
	}
	if q := e.doQuery("data.other.x", `{}`); !q.OK || string(q.Value) != "1" {
		t.Fatalf("flat data outside the root should load: %+v", q)
	}
}

// ---- numbers stay exact on every inbound path ----

func TestNumbersAboveTwoToThe53StayExact(t *testing.T) {
	pol := writeFile(t, t.TempDir(), "p.rego", `package kx.n

eq if input.n == 9007199254740993
seeded := data.kx.seed.n
`)
	b := bundleDir(t, `{"roots":["kx/d"]}`, map[string]string{"x.rego": "package kx.d\n\nv := data.kx.d.n\n"})
	e := newEngine()
	// cfg.data carries an exact number too (raw JSON so no float64 hop in the test itself).
	cfg := `{"bundle_paths":[` + mustJSON(t, pol) + `,` + mustJSON(t, b) + `],"queries":[],"allow_lazy":true,` +
		`"data":{"kx.seed":{"n":9007199254740993}}}`
	if r := e.doInit(cfg); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	// input
	if d := e.doDecide("data.kx.n.eq", `{"n":9007199254740993}`); !d.OK || !d.Allow {
		t.Fatalf("2^53+1 did not match itself: %+v", d)
	}
	if d := e.doDecide("data.kx.n.eq", `{"n":9007199254740992}`); !d.OK || d.Allow {
		t.Fatalf("2^53 matched 2^53+1 (float collision): %+v", d)
	}
	if q := e.doQuery("input.n", `{"n":9007199254740993}`); string(q.Value) != "9007199254740993" {
		t.Fatalf("query echo lost precision: %s", q.Value)
	}
	// cfg.data
	if q := e.doQuery("data.kx.n.seeded", `{}`); string(q.Value) != "9007199254740993" {
		t.Fatalf("cfg.data lost precision: %s", q.Value)
	}
	// set_data
	if s := e.doSetData("kx.d.n", `18446744073709551615`); !s.OK {
		t.Fatalf("set_data: %s", s.Error)
	}
	if q := e.doQuery("data.kx.d.v", `{}`); string(q.Value) != "18446744073709551615" {
		t.Fatalf("set_data lost precision: %s", q.Value)
	}
}

// ---- invalid UTF-8 is refused, never replaced with U+FFFD ----

func TestInvalidUTF8IsRefused(t *testing.T) {
	b := denyBundle(t)
	e := newEngine()
	if r := e.doInit(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	bad := "{\"user\":\"\xff\"}"
	d := e.doDecide("data.kx.b.allow", bad)
	if d.OK {
		t.Fatalf("decide accepted invalid UTF-8")
	}
	hasPrefix(t, "decide", d.Error, "input:")
	q := e.doQuery("input.user", bad)
	hasPrefix(t, "query", q.Error, "input:")
	p := e.doPartial("data.kx.b.allow", `["input.user"]`, bad)
	hasPrefix(t, "partial input", p.Error, "input:")
	p = e.doPartial("data.kx.b.allow", "[\"input.\xff\"]", `{}`)
	hasPrefix(t, "partial unknowns", p.Error, "input:")
	s := e.doSetData("kx.b.users", "[\"\xe9\"]")
	if s.OK {
		t.Fatalf("set_data accepted invalid UTF-8")
	}
	hasPrefix(t, "set_data", s.Error, "input:")
	if s.Version != 1 {
		t.Fatalf("refused set_data moved the version: %d", s.Version)
	}
	// cfg_json / cfg.data are the cfg: config:
	r := e.doReload(`{"bundle_paths":[` + mustJSON(t, b) + `],"data":{"kx.x":"` + "\xff" + `"}}`)
	hasPrefix(t, "cfg.data", r.Error, "config:")
	// valid multi-byte UTF-8 still works
	if d := e.doDecide("data.kx.b.allow", `{"user":"é"}`); !d.OK {
		t.Fatalf("valid UTF-8 refused: %s", d.Error)
	}
}

func TestTrailingDataIsRefused(t *testing.T) {
	b := denyBundle(t)
	e := newEngine()
	if r := e.doInit(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	hasPrefix(t, "trailing", e.doDecide("data.kx.b.allow", `{} {}`).Error, "input:")
	hasPrefix(t, "empty", e.doDecide("data.kx.b.allow", ``).Error, "input:")
}

// ---- contract 1: query `defined`, null vs undefined ----

func TestQueryNullIsDefined(t *testing.T) {
	pol := writeFile(t, t.TempDir(), "p.rego", "package t\n\nn := null\n")
	e := newEngine()
	if r := e.doInit(cfgJSON(t, []string{pol}, []string{"data.t.n", "data.t.missing"}, nil)); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	got := toJSON(e.doQuery("data.t.n", `{}`))
	if got != `{"ok":true,"defined":true,"value":null}` {
		t.Fatalf("null rule: %s", got)
	}
	got = toJSON(e.doQuery("data.t.missing", `{}`))
	if got != `{"ok":true,"defined":false}` {
		t.Fatalf("undefined rule: %s", got)
	}
	got = toJSON(e.doQuery("data.t.n", `{`))
	if !strings.HasPrefix(got, `{"ok":false,"defined":false,"error":"input:`) {
		t.Fatalf("error envelope: %s", got)
	}
}

// ---- prepared/data_roots are never omitted ----

func TestListsAreNeverOmitted(t *testing.T) {
	e := newEngine()
	h := toJSON(e.doHealth())
	for _, k := range []string{`"prepared":[]`, `"data_roots":[]`, `"data_version":0`} {
		if !strings.Contains(h, k) {
			t.Fatalf("pre-init health %s lacks %s", h, k)
		}
	}
	f := toJSON(e.doInit(`{"bundle_paths":[]}`))
	for _, k := range []string{`"prepared":[]`, `"data_roots":[]`, `"data_version":0`} {
		if !strings.Contains(f, k) {
			t.Fatalf("failed init %s lacks %s", f, k)
		}
	}
	pol := writeFile(t, t.TempDir(), "p.rego", "package t\n\nx := 1\n")
	ok := toJSON(e.doInit(cfgJSON(t, []string{pol}, nil, nil)))
	if !strings.Contains(ok, `"prepared":[]`) || !strings.Contains(ok, `"data_roots":[]`) {
		t.Fatalf("init with no queries/roots: %s", ok)
	}
}

// ---- a failed init/reload reports the version in force ----

func TestFailedBuildReportsVersionInForce(t *testing.T) {
	b := denyBundle(t)
	e := newEngine()
	good := cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)
	if r := e.doInit(good); !r.OK || r.DataVersion != 1 {
		t.Fatalf("init: %+v", r)
	}
	if s := e.doSetData("kx.b.users", `["carol"]`); !s.OK || s.Version != 2 {
		t.Fatalf("set_data: %+v", s)
	}
	r := e.doReload(cfgJSON(t, []string{b}, []string{"))bad(("}, nil))
	if r.OK || r.DataVersion != 2 {
		t.Fatalf("failed reload: %+v, want data_version 2", r)
	}
	hasPrefix(t, "bad query", r.Error, "prepare:")
	r = e.doInit(`{`)
	if r.OK || r.DataVersion != 2 {
		t.Fatalf("failed init: %+v, want data_version 2", r)
	}
}

// ---- reload before init refuses ----

func TestReloadBeforeInitRefuses(t *testing.T) {
	b := denyBundle(t)
	e := newEngine()
	r := e.doReload(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil))
	if r.OK {
		t.Fatalf("reload before init initialised the engine")
	}
	hasPrefix(t, "reload", r.Error, "config:")
	if !strings.Contains(r.Error, "not initialized") {
		t.Fatalf("error: %q", r.Error)
	}
	if h := e.doHealth(); h.Initialized {
		t.Fatalf("engine reports initialized after a refused reload")
	}
	if r := e.doInit(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("init after the refused reload: %s", r.Error)
	}
	if r := e.doReload(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("reload after init: %s", r.Error)
	}
}

// ---- a root-less .manifest owns all of data ----

func TestRootlessManifestOwnsAllData(t *testing.T) {
	b := bundleDir(t, `{"revision":"only-a-revision"}`, map[string]string{
		"policy.rego": "package kx.r\n\ndefault allow := false\n\nallow if input.user in data.kx.r.users\n",
		"data.json":   `{"kx":{"r":{"users":["alice"]}}}`,
	})
	e := newEngine()
	r := e.doInit(cfgJSON(t, []string{b}, []string{"data.kx.r.allow"}, nil))
	if !r.OK {
		t.Fatalf("root-less manifest refused: %s", r.Error)
	}
	if len(r.DataRoots) != 1 || r.DataRoots[0] != "" {
		t.Fatalf("data_roots %q, want [\"\"]", r.DataRoots)
	}
	if d := e.doDecide("data.kx.r.allow", `{"user":"alice"}`); !d.OK || !d.Allow {
		t.Fatalf("alice: %+v", d)
	}
	// the empty root owns everything, so set_data anywhere is within roots
	if s := e.doSetData("anything.at.all", `{"a":1}`); !s.OK {
		t.Fatalf("set_data under the empty root: %s", s.Error)
	}
	if s := e.doSetData("kx.r.users", `["carol"]`); !s.OK {
		t.Fatalf("set_data: %s", s.Error)
	}
	if d := e.doDecide("data.kx.r.allow", `{"user":"carol"}`); !d.OK || !d.Allow {
		t.Fatalf("carol after set_data: %+v", d)
	}
	// ...and every flat module package
	flat := writeFile(t, t.TempDir(), "f.rego", "package probe\n\nx := 1\n")
	r = e.doReload(cfgJSON(t, []string{b, flat}, nil, nil))
	hasPrefix(t, "flat beside root-less", r.Error, "config:")
	// ...and every other bundle's roots
	r = e.doReload(cfgJSON(t, []string{b, denyBundle(t)}, nil, nil))
	hasPrefix(t, "bundle beside root-less", r.Error, "config:")
	if !strings.Contains(r.Error, "all of data") {
		t.Fatalf("overlap error does not explain the empty root: %q", r.Error)
	}
}

func TestExplicitEmptyRootMatchesRootless(t *testing.T) {
	b := bundleDir(t, `{"roots":[""]}`, map[string]string{"p.rego": "package kx.e\n\nx := 1\n"})
	r := newEngine().doInit(cfgJSON(t, []string{b}, []string{"data.kx.e.x"}, nil))
	if !r.OK || len(r.DataRoots) != 1 || r.DataRoots[0] != "" {
		t.Fatalf("roots [\"\"]: %+v", r)
	}
}

// ---- classify activation failures ----

func TestOverlappingBundleRootsAreConfig(t *testing.T) {
	a := bundleDir(t, `{"roots":["kx/a"]}`, map[string]string{"p.rego": "package kx.a\n\nx := 1\n"})
	b := bundleDir(t, `{"roots":["kx/a/b"]}`, map[string]string{"p.rego": "package kx.a.b\n\ny := 1\n"})
	c := bundleDir(t, `{"roots":["kx/a"]}`, map[string]string{"p.rego": "package kx.a\n\nz := 1\n"})
	for _, pair := range [][]string{{a, b}, {a, c}} {
		r := newEngine().doInit(cfgJSON(t, pair, nil, nil))
		if r.OK {
			t.Fatalf("overlapping roots accepted")
		}
		hasPrefix(t, "overlap", r.Error, "config:")
		if !strings.Contains(r.Error, "overlapping") {
			t.Fatalf("error: %q", r.Error)
		}
	}
	// disjoint roots are fine
	d := bundleDir(t, `{"roots":["kx/d"]}`, map[string]string{"p.rego": "package kx.d\n\nx := 1\n"})
	if r := newEngine().doInit(cfgJSON(t, []string{a, d}, nil, nil)); !r.OK {
		t.Fatalf("disjoint roots refused: %s", r.Error)
	}
}

func TestBundleCompileErrorIsPrepare(t *testing.T) {
	b := bundleDir(t, `{"roots":["kx/c"]}`, map[string]string{
		// parses, but will not compile: an unsafe variable
		"p.rego": "package kx.c\n\nallow if { x == 1 }\n",
	})
	r := newEngine().doInit(cfgJSON(t, []string{b}, nil, nil))
	if r.OK {
		t.Fatalf("uncompilable bundle accepted")
	}
	hasPrefix(t, "compile", r.Error, "prepare:")
}

// ---- malformed unknowns are input: ----

func TestMalformedUnknownsAreInput(t *testing.T) {
	pol := writeFile(t, t.TempDir(), "p.rego", "package repro\n\nallow if input.x == 1\n")
	e := newEngine()
	if r := e.doInit(cfgJSON(t, []string{pol}, []string{"data.repro.allow"}, nil)); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	for _, u := range []string{`["input..x"]`, `["1+"]`, `["1"]`, `"input.x"`, `[1]`} {
		p := e.doPartial("data.repro.allow", u, `{}`)
		if p.OK {
			t.Errorf("unknowns %s accepted", u)
			continue
		}
		hasPrefix(t, u, p.Error, "input:")
	}
	for _, u := range []string{`["input.x"]`, `[]`, `null`} {
		if p := e.doPartial("data.repro.allow", u, `{}`); !p.OK {
			t.Errorf("unknowns %s refused: %s", u, p.Error)
		}
	}
	// the residual itself is unchanged by pre-parsing
	p := e.doPartial("data.repro.allow", `["input.x"]`, `{}`)
	if !strings.Contains(string(p.Partial), `"queries"`) {
		t.Fatalf("residual shape: %s", p.Partial)
	}
}

// ---- a symlinked bundle root, and a bundle path that loads nothing ----

// symlinkTo makes a symlink to target in a fresh temp dir and returns the link's path.
func symlinkTo(t *testing.T, target string) string {
	t.Helper()
	l := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, l); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	return l
}

func TestSymlinkedBundleRootDecidesLikeTheRealPath(t *testing.T) {
	b := denyBundle(t)
	l := symlinkTo(t, b)
	viaReal, viaLink := newEngine(), newEngine()
	if r := viaReal.doInit(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("init on the real path: %s", r.Error)
	}
	r := viaLink.doInit(cfgJSON(t, []string{l}, []string{"data.kx.b.allow"}, nil))
	if !r.OK {
		t.Fatalf("init through the symlink: %s", r.Error)
	}
	if len(r.DataRoots) != 1 || r.DataRoots[0] != "kx.b" {
		t.Fatalf("data_roots through the symlink %q, want [kx.b] (the manifest was not read)", r.DataRoots)
	}
	for _, u := range []string{"alice", "carol"} {
		in := `{"user":"` + u + `"}`
		a, b := viaReal.doDecide("data.kx.b.allow", in), viaLink.doDecide("data.kx.b.allow", in)
		if !a.OK || !b.OK || a.Allow != b.Allow {
			t.Fatalf("%s: real %+v, symlink %+v", u, a, b)
		}
	}
	if d := viaLink.doDecide("data.kx.b.allow", `{"user":"alice"}`); !d.Allow {
		t.Fatalf("alice denied through the symlink: the bundle's data did not load")
	}
}

func TestReloadThroughSymlinkKeepsTheData(t *testing.T) {
	b := denyBundle(t)
	l := symlinkTo(t, b)
	e := newEngine()
	if r := e.doInit(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	r := e.doReload(cfgJSON(t, []string{l}, []string{"data.kx.b.allow"}, nil))
	if !r.OK || len(r.DataRoots) != 1 || r.DataRoots[0] != "kx.b" {
		t.Fatalf("reload through the symlink: %+v (must not replace the engine with an empty one)", r)
	}
	if d := e.doDecide("data.kx.b.allow", `{"user":"alice"}`); !d.OK || !d.Allow {
		t.Fatalf("alice after the reload through the symlink: %+v", d)
	}
}

func TestSymlinkToEmptyDirIsRefused(t *testing.T) {
	b := denyBundle(t)
	empty := symlinkTo(t, t.TempDir())
	e := newEngine()
	r := e.doInit(cfgJSON(t, []string{empty}, []string{"data.kx.b.allow"}, nil))
	if r.OK {
		t.Fatalf("init on a symlink to an empty directory answered ok")
	}
	hasPrefix(t, "empty via symlink", r.Error, "config:")
	// after a good init, a reload through the same link is refused and changes nothing
	if r := e.doInit(cfgJSON(t, []string{b}, []string{"data.kx.b.allow"}, nil)); !r.OK {
		t.Fatalf("init: %s", r.Error)
	}
	ver := e.doHealth().DataVersion
	r = e.doReload(cfgJSON(t, []string{empty}, []string{"data.kx.b.allow"}, nil))
	if r.OK {
		t.Fatalf("reload through a symlink to an empty directory answered ok")
	}
	hasPrefix(t, "reload empty via symlink", r.Error, "config:")
	if r.DataVersion != ver || e.doHealth().DataVersion != ver {
		t.Fatalf("a refused reload moved data_version: %d -> %d", ver, r.DataVersion)
	}
	if d := e.doDecide("data.kx.b.allow", `{"user":"alice"}`); !d.OK || !d.Allow {
		t.Fatalf("alice after the refused reload: %+v", d)
	}
}

func TestBundleWithNoModulesAndNoDataIsRefused(t *testing.T) {
	onlyManifest := bundleDir(t, `{"roots":["kx/n"]}`, nil)
	r := newEngine().doInit(cfgJSON(t, []string{onlyManifest}, nil, nil))
	if r.OK {
		t.Fatalf("a bundle with no modules and no data answered ok")
	}
	hasPrefix(t, "manifest-only bundle", r.Error, "config:")
	r = newEngine().doInit(cfgJSON(t, []string{t.TempDir()}, nil, nil))
	if r.OK {
		t.Fatalf("an empty bundle path answered ok")
	}
	hasPrefix(t, "empty directory", r.Error, "config:")
}
