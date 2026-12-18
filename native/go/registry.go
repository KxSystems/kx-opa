// Engine registry: the prepared-query map, the shared compiler, the in-memory
// data store and the (re)build lifecycle.
//
// init/reload load every configured bundle ONCE into a fresh inmem store, compile
// every module onto ONE shared ast.Compiler, then PrepareForEval each configured
// query against that compiler+store pair. Only on full success is the new state
// swapped in (last-known-good: a failed build leaves the running registry
// untouched). decide/query/partial read under a read lock.
//
// Why one shared compiler and one store rather than a rego.Load per query:
// bundle activation ERASES the data under a manifest's declared roots
// before writing it, so a per-query load would silently undo a set_data the
// moment another query was (lazily) prepared. Loading once and preparing many
// queries against the same store makes set_data durable and makes the store the
// single place data lives — which is what ABI 1.0's data_version counts.
//
// q calls serially on its main thread, so the lock is cheap insurance for the
// reload-vs-in-flight-eval case rather than a contended hot path.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/bundle"
	"github.com/open-policy-agent/opa/v1/loader"
	"github.com/open-policy-agent/opa/v1/metrics"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
)

const abiVersion = "1.0.0"

type config struct {
	BundlePaths []string `json:"bundle_paths"`
	Queries     []string `json:"queries"`
	AllowLazy   bool     `json:"allow_lazy"` // prepare-on-first-decide for unregistered queries
	// Data seeds/replaces data subtrees at init/reload, keyed by DOTTED path
	// ("kx.entitlements.bloomberg.users"). Each key also becomes a declared data
	// root, so set_data on it is permitted afterwards.
	Data map[string]json.RawMessage `json:"data"`
}

type engine struct {
	mu          sync.RWMutex
	cfg         config
	initialized bool
	prepared    map[string]rego.PreparedEvalQuery
	store       storage.Store
	compiler    *ast.Compiler
	roots       [][]string // declared data roots, as path segments
	dataVersion int64
}

var eng = &engine{prepared: map[string]rego.PreparedEvalQuery{}}

func sortedKeys(m map[string]rego.PreparedEvalQuery) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// splitDataPath turns a dotted data path into storage path segments. Rejects the
// empty path: replacing the whole of `data` is not a subtree replace.
func splitDataPath(p string) ([]string, error) {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "data.")
	if p == "" || p == "data" {
		return nil, fmt.Errorf("data path is empty (a set_data path must name a subtree)")
	}
	segs := strings.Split(strings.ReplaceAll(p, "/", "."), ".")
	for _, s := range segs {
		if s == "" {
			return nil, fmt.Errorf("data path %q has an empty segment", p)
		}
	}
	return segs, nil
}

// splitRoot turns a manifest root ("kx/entitlements/bloomberg") into path
// segments. Unlike splitDataPath it accepts the empty root "": OPA's default for
// a .manifest with no `roots` key is [""], which owns ALL of data. The empty root
// is returned as a zero-length (non-nil) segment slice, which withinRoots and
// rootsOverlap treat as containing every path.
func splitRoot(r string) ([]string, error) {
	r = strings.Trim(strings.TrimSpace(r), "/")
	if r == "" {
		return []string{}, nil
	}
	return splitDataPath(r)
}

// rootsOverlap reports whether two paths overlap: one is a prefix of (or equal
// to) the other. A zero-length path (the "" root) overlaps everything. This is
// OPA's own ownership rule (bundle.RootPathsOverlap; the REST server's
// isPathOwned for a policy package).
func rootsOverlap(a, b []string) bool {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// displayRoot renders a root for an error message. The empty root is spelled
// out with a note, since a bare empty string reads as a formatting slip.
func displayRoot(segs []string) string {
	if len(segs) == 0 {
		return "'' (all of data)"
	}
	return dotted(segs)
}

// packageSegs returns a module's package path as data path segments
// (package kx.entitlements.bloomberg -> [kx entitlements bloomberg]).
func packageSegs(m *ast.Module) ([]string, bool) {
	if m == nil || m.Package == nil || len(m.Package.Path) == 0 {
		return nil, false
	}
	segs := make([]string, 0, len(m.Package.Path)-1)
	for _, t := range m.Package.Path[1:] {
		s, ok := t.Value.(ast.String)
		if !ok {
			return nil, false
		}
		segs = append(segs, string(s))
	}
	return segs, true
}

// classifyActivateErr gives a bundle.Activate failure its taxonomy prefix:
// a module that will not compile (or a rule/data path conflict, which the
// compiler reports) is `prepare:`, a store refusal is `store:`, and anything
// else -- a bundle that will not activate -- is `config:`. Root overlap and
// flat-module ownership are refused as `config:` BEFORE Activate runs.
func classifyActivateErr(err error) string {
	var astErrs ast.Errors
	if errors.As(err, &astErrs) {
		return "prepare: "
	}
	var astErr *ast.Error
	if errors.As(err, &astErr) {
		return "prepare: "
	}
	var serr *storage.Error
	if errors.As(err, &serr) {
		return "store: "
	}
	return "config: "
}

// dotted renders path segments the way the q API names them.
func dotted(segs []string) string { return strings.Join(segs, ".") }

// withinRoots reports whether segs sits at or below one of the declared roots.
// A path ABOVE a root is refused: writing it would clobber roots the caller did
// not name. With no declared roots at all nothing is writable — an engine whose
// bundles declare no manifest cannot answer "where did this data come from".
func withinRoots(roots [][]string, segs []string) bool {
	for _, r := range roots {
		if len(r) > len(segs) {
			continue
		}
		match := true
		for i := range r {
			if r[i] != segs[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func rootsDotted(roots [][]string) []string {
	out := make([]string, 0, len(roots))
	for _, r := range roots {
		out = append(out, dotted(r))
	}
	sort.Strings(out)
	return out
}

// isBundleDir reports whether path is a directory carrying a bundle .manifest,
// i.e. a pack that declares its own data roots.
func isBundleDir(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.IsDir() {
		return false
	}
	m, err := os.Stat(filepath.Join(path, ".manifest"))
	return err == nil && !m.IsDir()
}

// resolvePath follows any symlinks in a configured bundle path. OPA's
// file loader walks a bundle root WITHOUT following a symlinked root, so a link to
// a pack used to load nothing -- no .manifest, no modules, no data -- and answer
// ok with an empty engine that owned all of data. Resolving the link first makes a
// symlinked pack load exactly as its real path does. A path that does not resolve
// (missing, a dangling link) is returned unchanged, so the loader reports it.
func resolvePath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// via names a configured path for an error, with its resolved target if a link.
func via(p, target string) string {
	if p == target {
		return p
	}
	return p + " (-> " + target + ")"
}

// hasLoadableFiles reports whether a plain (non-bundle) path could contribute
// anything: a file, or a directory holding at least one .rego or data file. A path
// that does not exist reports true, so the loader's own error names it.
func hasLoadableFiles(root string) bool {
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		return true
	}
	found := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".rego", ".json", ".yaml", ".yml":
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

// failEnv is a failed init/reload: no prepared queries or roots from THIS call
// (both `[]`, never absent), and the data_version still in force -- a failed
// build never touches the running registry, so that is the version a caller's
// decisions are still being made against (0 only if nothing was ever built).
func (e *engine) failEnv(msg string) initEnvelope {
	e.mu.RLock()
	ver := e.dataVersion
	e.mu.RUnlock()
	return initEnvelope{OK: false, Error: msg, Prepared: []string{}, DataRoots: []string{}, DataVersion: ver}
}

// bundleRoots is one loaded bundle's declared roots, kept per bundle so the
// cross-bundle overlap check and the flat-module scope check can name the owner.
type bundleRoots struct {
	path  string
	roots [][]string
}

// build loads bundles + plain paths into a fresh store, compiles once, prepares
// every configured query, and swaps the lot in only on full success.
func (e *engine) build(cfgJSON string) initEnvelope {
	var cfg config
	if err := decodeJSON([]byte(cfgJSON), &cfg); err != nil {
		return e.failEnv("config: " + err.Error())
	}
	if len(cfg.BundlePaths) == 0 {
		return e.failEnv("config: bundle_paths is empty")
	}
	ctx := context.Background()

	// 1. split the configured paths into bundles (dir + .manifest) and plain files.
	bundles := map[string]*bundle.Bundle{}
	var owned []bundleRoots // in bundle_paths order, for deterministic messages
	var plain []string
	var roots [][]string
	for _, p := range cfg.BundlePaths {
		// Load from the resolved path; name the configured one (and its target) in
		// any error, since that is what the caller wrote.
		target := resolvePath(p)
		if !isBundleDir(target) {
			// a path that would contribute nothing is a misconfiguration, not an
			// empty engine that answers ok and denies everyone
			if !hasLoadableFiles(target) {
				return e.failEnv("config: bundle path " + via(p, target) + " holds no .rego or data files")
			}
			plain = append(plain, target)
			continue
		}
		if _, dup := bundles[target]; dup {
			continue
		}
		b, err := loader.NewFileLoader().WithSkipBundleVerification(true).AsBundle(target)
		if err != nil {
			return e.failEnv("config: bundle " + via(p, target) + ": " + err.Error())
		}
		if len(b.Modules) == 0 && len(b.Data) == 0 {
			return e.failEnv("config: bundle " + via(p, target) + " loaded no policy modules and no data")
		}
		bundles[target] = b
		// A .manifest with no `roots` key gets OPA's default [""] (Manifest.Init):
		// the bundle owns ALL of data. Init is idempotent; call it so a nil Roots
		// can never reach Activate or the checks below.
		b.Manifest.Init()
		br := bundleRoots{path: p}
		for _, r := range *b.Manifest.Roots {
			segs, err := splitRoot(r)
			if err != nil {
				return e.failEnv("config: bundle " + p + ": root " + fmt.Sprintf("%q", r) + ": " + err.Error())
			}
			br.roots = append(br.roots, segs)
			roots = append(roots, segs)
		}
		owned = append(owned, br)
	}

	// 1b. two bundles may not own overlapping roots (OPA refuses the same at
	//     activation; checking here gives it the `config:` prefix and names both
	//     roots). An empty root overlaps every other root.
	for i := range owned {
		for j := i + 1; j < len(owned); j++ {
			for _, a := range owned[i].roots {
				for _, b := range owned[j].roots {
					if rootsOverlap(a, b) {
						return e.failEnv(fmt.Sprintf(
							"config: bundles %s and %s declare overlapping data roots %s and %s",
							owned[i].path, owned[j].path, displayRoot(a), displayRoot(b)))
					}
				}
			}
		}
	}

	// 2. plain (non-bundle) paths: rego files and un-namespaced data documents.
	docs := map[string]any{}
	var extra map[string]*ast.Module
	if len(plain) > 0 {
		res, err := loader.NewFileLoader().Filtered(plain, nil)
		if err != nil {
			return e.failEnv("config: " + err.Error())
		}
		if res.Documents != nil {
			docs = res.Documents
		}
		extra = res.ParsedModules()
	}

	// 2b. a flat module may not declare a package inside (or above) a bundle's
	//     roots. bundle.Activate compiles ExtraModules with no ownership check, so
	//     without this a stray `package kx.entitlements.bloomberg` + `allow := true`
	//     beside the bundle would be merged into it and turn its denies into
	//     allows. This is OPA's own checkPolicyPackageScope (its REST server's
	//     "path ... is owned by bundle"), which the embedded API skips. An empty
	//     root owns every package, so a root-less bundle admits no flat modules.
	//     Flat DATA under a bundle root needs no check: activation erases every
	//     declared root before writing the bundle's own data, so it never survives.
	for _, name := range sortedModuleKeys(extra) {
		pkg, ok := packageSegs(extra[name])
		if !ok {
			return e.failEnv("config: " + name + ": cannot determine the package path")
		}
		for _, br := range owned {
			for _, r := range br.roots {
				if rootsOverlap(r, pkg) {
					return e.failEnv(fmt.Sprintf(
						"config: %s: package %s is owned by bundle %s (declared root %s); a flat module may not add rules inside a bundle's roots",
						name, extra[name].Package.Path.String(), br.path, displayRoot(r)))
				}
			}
		}
	}

	// 3. a fresh store + a fresh compiler, then one activation for everything.
	store := inmem.NewFromObject(docs)
	compiler := ast.NewCompiler().WithUseTypeCheckAnnotations(true)
	txn, err := store.NewTransaction(ctx, storage.WriteParams)
	if err != nil {
		return e.failEnv("store: " + err.Error())
	}
	if err := bundle.Activate(&bundle.ActivateOpts{
		Ctx:          ctx,
		Store:        store,
		Txn:          txn,
		Compiler:     compiler,
		Metrics:      metrics.New(),
		Bundles:      bundles,
		ExtraModules: extra,
	}); err != nil {
		store.Abort(ctx, txn)
		return e.failEnv(classifyActivateErr(err) + err.Error())
	}

	// 4. cfg.data — seeded subtrees. Each key becomes a declared root so the
	//    host can keep refreshing it with set_data.
	for _, p := range sortedDataKeys(cfg.Data) {
		segs, err := splitDataPath(p)
		if err != nil {
			store.Abort(ctx, txn)
			return e.failEnv("config: data: " + err.Error())
		}
		// cfg.data is part of cfg_json, so a bad document here is `config:`
		// (the cfg is wrong), not `input:` -- same exact decoding as set_data.
		var doc any
		if err := decodeJSON(cfg.Data[p], &doc); err != nil {
			store.Abort(ctx, txn)
			return e.failEnv("config: data " + p + ": " + err.Error())
		}
		if err := writeSubtree(ctx, store, txn, segs, doc); err != nil {
			store.Abort(ctx, txn)
			return e.failEnv("store: data " + p + ": " + err.Error())
		}
		roots = append(roots, segs)
	}
	if err := store.Commit(ctx, txn); err != nil {
		return e.failEnv("store: " + err.Error())
	}

	// 5. prepare every configured query against the shared compiler + store.
	next := make(map[string]rego.PreparedEvalQuery, len(cfg.Queries))
	for _, q := range cfg.Queries {
		pq, err := rego.New(rego.Query(q), rego.Compiler(compiler), rego.Store(store)).PrepareForEval(ctx)
		if err != nil {
			// last-known-good: do NOT touch e.* on failure
			return e.failEnv(fmt.Sprintf("prepare: %s: %v", q, err))
		}
		next[q] = pq
	}

	e.mu.Lock()
	e.cfg = cfg
	e.prepared = next
	e.store = store
	e.compiler = compiler
	e.roots = roots
	e.initialized = true
	e.dataVersion++
	ver := e.dataVersion
	e.mu.Unlock()
	return initEnvelope{OK: true, Prepared: sortedKeys(next), DataRoots: rootsDotted(roots), DataVersion: ver}
}

func sortedModuleKeys(m map[string]*ast.Module) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func sortedDataKeys(m map[string]json.RawMessage) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// writeSubtree replaces the document at segs, creating parents as needed.
func writeSubtree(ctx context.Context, store storage.Store, txn storage.Transaction, segs []string, doc any) error {
	sp := storage.Path(segs)
	if len(sp) > 1 {
		if err := storage.MakeDir(ctx, store, txn, sp[:len(sp)-1]); err != nil {
			return err
		}
	}
	return store.Write(ctx, txn, storage.AddOp, sp, doc)
}

func (e *engine) doInit(cfgJSON string) initEnvelope { return e.build(cfgJSON) }

// doReload is build() on an engine that is already running. Before the first
// successful init there is nothing to reload, so it refuses (`config:`) rather
// than silently initialising: reload's contract is last-known-good, and with no
// known-good state that contract cannot hold.
func (e *engine) doReload(cfgJSON string) initEnvelope {
	e.mu.RLock()
	initialized := e.initialized
	e.mu.RUnlock()
	if !initialized {
		return e.failEnv("config: engine not initialized (reload before init; call init first)")
	}
	return e.build(cfgJSON)
}

func (e *engine) doHealth() healthEnvelope {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return healthEnvelope{
		OK:          true,
		Initialized: e.initialized,
		Queries:     len(e.prepared),
		Prepared:    sortedKeys(e.prepared),
		DataRoots:   rootsDotted(e.roots),
		DataVersion: e.dataVersion,
		ABI:         abiVersion,
	}
}

// doSetData replaces one data subtree in the live store. Prepared queries read
// the store at Eval time, so the next decide sees it with no re-prepare.
func (e *engine) doSetData(path, jsonDoc string) setDataEnvelope {
	e.mu.RLock()
	initialized := e.initialized
	store := e.store
	roots := e.roots
	ver := e.dataVersion
	e.mu.RUnlock()

	if !initialized {
		return setDataEnvelope{OK: false, Error: "config: engine not initialized", Version: ver}
	}
	segs, err := splitDataPath(path)
	if err != nil {
		return setDataEnvelope{OK: false, Error: "input: " + err.Error(), Version: ver}
	}
	if !withinRoots(roots, segs) {
		return setDataEnvelope{OK: false, Version: ver,
			Error: fmt.Sprintf("store: %s is outside the declared data roots [%s]",
				dotted(segs), strings.Join(rootsDotted(roots), " "))}
	}
	var doc any
	if err := decodeJSON([]byte(jsonDoc), &doc); err != nil {
		return setDataEnvelope{OK: false, Error: "input: " + err.Error(), Version: ver}
	}

	ctx := context.Background()
	e.mu.Lock()
	defer e.mu.Unlock()
	txn, err := store.NewTransaction(ctx, storage.WriteParams)
	if err != nil {
		return setDataEnvelope{OK: false, Error: "store: " + err.Error(), Version: e.dataVersion}
	}
	if err := writeSubtree(ctx, store, txn, segs, doc); err != nil {
		store.Abort(ctx, txn)
		return setDataEnvelope{OK: false, Error: "store: " + err.Error(), Version: e.dataVersion}
	}
	if err := store.Commit(ctx, txn); err != nil {
		return setDataEnvelope{OK: false, Error: "store: " + err.Error(), Version: e.dataVersion}
	}
	e.dataVersion++
	return setDataEnvelope{OK: true, Version: e.dataVersion}
}

// lazyPrepare builds and caches a single prepared query against the SHARED
// compiler and store (double-checked under the write lock), so a late prepare
// can neither re-activate a bundle nor undo a set_data. Only used when
// cfg.AllowLazy and the query is unregistered.
func (e *engine) lazyPrepare(query string) (rego.PreparedEvalQuery, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if pq, ok := e.prepared[query]; ok {
		return pq, nil
	}
	pq, err := rego.New(rego.Query(query), rego.Compiler(e.compiler), rego.Store(e.store)).
		PrepareForEval(context.Background())
	if err != nil {
		return rego.PreparedEvalQuery{}, err
	}
	e.prepared[query] = pq
	return pq, nil
}

// resolve returns the prepared query for a name, preparing it lazily if the
// config allows. Errors carry the `prepare:`/`config:` taxonomy prefix.
func (e *engine) resolve(query string) (rego.PreparedEvalQuery, string) {
	e.mu.RLock()
	pq, ok := e.prepared[query]
	allowLazy := e.cfg.AllowLazy
	initialized := e.initialized
	e.mu.RUnlock()

	if !initialized {
		return pq, "config: engine not initialized"
	}
	if ok {
		return pq, ""
	}
	if !allowLazy {
		return pq, "prepare: unprepared query: " + query
	}
	pq, err := e.lazyPrepare(query)
	if err != nil {
		return pq, "prepare: " + query + ": " + err.Error()
	}
	return pq, ""
}
