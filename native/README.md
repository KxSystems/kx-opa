# The native binding — Go c-shared lib + the `kx.opa.native` binary module

Two layers, built by one Makefile. Layer A (`go/`) wraps OPA's `rego` package and never touches `K`.
Layer B (`c/kxopa_mod.c`) is the only file that includes `k.h`; it exports `kexport`, the KDB-X module
framework's binary-module entry point, and marshals `K` ↔ `char*`.

```
native/go/            -> lib/<arch>/libkxopa.<ext>          the Go c-shared library
native/c/kxopa_mod.c  -> lib/<arch>/init.<platform>.<ext>   module kx.opa.native (kexport)
make install          -> <INSTALL_DIR>/kx/opa/{LICENSE,THIRD_PARTY_NOTICES,native/…,core/…,auth/…}
```

`<platform>` is the **module framework's** identifier — OS (`l`/`m`/`w`) + CPU (`i`/`a`) + word size:
`li64`, `la64`, `ma64`, `mi64`, `wi64`. It is **not** `.z.o`'s `l64`/`m64` code, which still names the
build directory `lib/<arch>/`. `<ext>` is `so` on Linux *and* macOS (the framework looks for `.so` on
both) and `dll` on Windows.

## Why a binary module and not `2:`

`2:` is `'nyi` unless every frame on the call stack is a root-namespace name. The framework resolves
``use`kx.opa.native`` to `mod/kx/opa/native/init.<platform>.so`, dlopens it and calls `kexport` — the
same route the kdb-x modules convention uses for any binary module. `use` is an ordinary function and
is legal inside a module or a function, so the native layer loads cleanly from `init.q` with no root
bind and no runtime library-path variable to set.

`kexport` returns the dict ``abi`init`reload`set_data`decide`query`partial`health`` of `dl()`-wrapped
functions. `kxopa_free` is deliberately **not** exported: freeing is layer B's business, and a q-visible
free would be a double-free waiting to happen.

`libkxopa.<ext>` sits beside the module `.so` and is found through its own install name —
`@loader_path/libkxopa.so` on macOS (set with `install_name_tool -id`), `$ORIGIN` rpath on Linux — which
resolves from the dev symlink and from `$PREFIX/lib/q/mod/kx/opa/native/` in the conda package alike.
Nothing needs `DYLD_LIBRARY_PATH` or `LD_LIBRARY_PATH`.

`make check-third-party-notices` compares the linked modules and Go toolchain embedded in
`libkxopa.<ext>` with the machine-readable inventory at the top of `THIRD_PARTY_NOTICES`. A native
dependency or toolchain change therefore fails until its exact upstream licence and notice text is
reviewed and committed. Release packaging also compares both compliance files byte-for-byte with
the copies inside each zip.

## Loading it

```q
n:use`kx.opa.native                       / the ABI, raw: char-vector JSON in, char-vector JSON out
.kx.opa.core:use`kx.opa.core              / the q wrapper (modules/kx/opa/core/init.q), which does the above
```

Neither module declares a namespace on the `use` route, so both lines are assignments: the host names
what `use` returns. A namespace is a dictionary at the root, so assigning `use`'s result into your own
name (`.kx.opa.core:use`kx.opa.core`) replaces whatever was there — pick a name nothing else already
owns. `kx.opa.core` and `kx.opa.auth` are peers, so this doesn't collide with `kx.opa.auth`'s own
assignment the way a shared `.kx.opa` name once did.

Both need the module's parent directory on the search path: `./install.sh` installs a release at
`~/.kx/mod/kx/opa` (the framework's default `$QPATH`), or set `QPATH=<repo>/modules` against a
source checkout. Either way, `kx.opa.core` also needs `kx.log` and the `kx.printf` it loads on the
same path ([install](../docs/install.md)): with a custom `QPATH`, add
the directory that holds `kx/log.q`.

Run q under `GODEBUG=asyncpreemptoff=1` once the Go library is loaded: Go's signal-based preemption
and q's main thread do not mix.

## ABI 1.0.0 — the envelopes

Every entry point takes and returns NUL-terminated UTF-8 **JSON** in a q char vector. A returned
`char*` is malloc'd by Go, copied into a K vector by layer B and freed exactly once.

Because every argument crosses as a NUL-terminated `char*`, a NUL byte inside a q char vector would
end the string there. Layer B does not check for one. **The q layer is the guard**: `kx.opa.core`
refuses a NUL in a query string or a `set_data` path (`input:`) and in a `cfg` `data` key
(`config:`) before calling in. A JSON-encoded argument is safe, because the encoder escapes a NUL as
`\u0000`. A caller that binds this ABI directly, without `kx.opa.core`, must do the same.

```c
char* kxopa_abi_version(void);                                            // -> "1.0.0"
char* kxopa_init    (char* cfg_json);
char* kxopa_reload  (char* cfg_json);
char* kxopa_set_data(char* dotted_path, char* json);
char* kxopa_decide  (char* query, char* input_json);
char* kxopa_query   (char* query, char* input_json);
char* kxopa_partial (char* query, char* unknowns_json, char* input_json);
char* kxopa_health  (void);
void  kxopa_free    (char* p);
```

`cfg_json`:

```json
{ "bundle_paths": ["…"], "queries": ["…"], "allow_lazy": false,
  "data": { "kx.entitlements.bloomberg.users": { … } } }
```

A `bundle_paths` entry that is a **directory carrying a `.manifest`** is loaded as an OPA bundle, and
the manifest's `roots` become declared data roots. Anything else (a `.rego` file, a plain directory) is
loaded flat. Each `data` key is applied at init/reload **and** becomes a declared root, so the host can
keep refreshing it with `set_data`.

**Root ownership** follows OPA's own rules, which the embedded API would otherwise skip:

- A bundle **owns** its roots. Two bundles whose roots overlap (one equal to, or a prefix of, the
  other) are refused with `config:`.
- A **flat module** may not declare a package at, under, or above a bundle root (OPA's REST server
  refuses the same write as "owned by bundle"). Without this, a stray `package <root>` file beside a
  bundle would be compiled into the bundle's package and could turn its denies into allows. Refused
  with `config:`, naming the module, the package and the owning bundle.
- Flat **data** under a bundle root is not refused: activation erases every declared root before it
  writes the bundle's own data, so flat data there never survives into the store.
- A `.manifest` with **no `roots` key** (a revision only) gets OPA's default root `""`, which owns
  **all** of `data`. It is reported in `data_roots` as `""`. Because the empty root overlaps every path,
  such a bundle must be the only bundle, no flat module may load beside it, and `set_data` may write any
  path. A manifest that says `"roots": [""]` means the same thing.

**Inbound JSON is decoded exactly.** Every document the engine reads (`input`, `unknowns`, a
`set_data` document, `cfg_json` and each `cfg.data` subtree) keeps numbers exact, so integers above
2^53 do not collide. Invalid UTF-8 is **refused**, not replaced with U+FFFD, so two different byte
strings can never decode to the same subject. Trailing data after the JSON value is refused. The
error is `input:` for the caller's input, unknowns or `set_data` document and `config:` for
`cfg_json`/`cfg.data`, because those are the configuration. (The q side's own `.j.k` still reads a
returned number as a float, so an exact integer above 2^53 is exact through the engine but not
through a q `fromJSON` of the result.)

| Call | Envelope |
|---|---|
| `init` / `reload` | `{ok, error?, prepared[], data_roots[], data_version}` — `prepared` and `data_roots` are always present (`[]` when empty, and `[]` on failure); on failure `data_version` is the version still in force (0 only if nothing was ever initialised) |
| `set_data` | `{ok, error?, version}` — `version` is always the version in force |
| `decide` | `{ok, allow, value?, error?}` |
| `query` | `{ok, defined, value?, error?}` — on `ok=true`, `defined` is always present; `value` is present iff the query is defined, **including** a rule defined as JSON null (`"value":null`). Undefined is `defined:false` with no `value` |
| `partial` | `{ok, partial?, error?}` — `partial` is the inner `{"queries":[…]}` residual |
| `health` | `{ok, initialized, queries, prepared[], data_roots[], data_version, abi}` — lists always present, `[]` before init |

`error` is present only when `ok=false`. A caller should not rely on an absent key: the q wrapper
fills every documented key.

`reload` refuses with `config: engine not initialized` until an `init` has succeeded: its contract is
last-known-good, and before the first `init` there is no known-good state to keep.

`data_roots` are reported **dotted**, the way the q API names a data path, even though a `.manifest`
declares them slash-separated.

`ok=false` is never a deny. `decide` answers `ok=true, allow=false` for a refusal and for an undefined
rule (OPA semantics), and `ok=false` only for an engine/eval/input/store error.

### Error taxonomy

Every `ok=false` `error` starts with one of six prefixes, so a log line or a seam refusal reason is
greppable:

| Prefix | Means |
|---|---|
| `config:` | the `cfg_json` or the lifecycle is wrong — bad JSON (including invalid UTF-8, in `cfg_json` or a `cfg.data` document), empty `bundle_paths`, a bundle that would not load, two bundles with overlapping roots, a flat module inside a bundle's roots, engine not initialised (including `reload` before `init`) |
| `prepare:` | a module or query would not compile (including a rule/data path conflict), or a query is unregistered with `allow_lazy` off |
| `eval:` | OPA raised during `Eval`/`Partial`, or a result would not marshal |
| `input:` | the caller's `input` / `unknowns` / `set_data` document or data path is malformed — bad JSON, invalid UTF-8, trailing data, or an unknown that is not a Rego reference |
| `store:` | the in-memory store refused the write — including a path outside the declared roots |
| `call:` | added by the q wrapper when the native call itself signalled (a wrong-typed `K`) |

### Store model

Bundle data and `cfg.data` load into one `inmem` store at init/reload. Every configured query is
prepared against **that** store and **one shared `ast.Compiler`**, and `set_data` writes to the same
store — so a prepared query sees new data on its next `Eval` with no re-prepare, and `health`'s
`prepared` list does not change across a `set_data`.

Loading once, rather than per query, is load-bearing rather than tidy: bundle activation **erases**
the data under a manifest's declared roots before writing it, so a per-query (or lazy) load would
silently undo a `set_data`.

Measured on Apple Silicon (OPA v1.17): a **10,000-user document replace** costs ~155 ms end to end, of
which ~90 ms is the q-side encode plus `.j.j` of 1.7 MB of JSON and the rest is the JSON decode plus
the store write. It is a refresh-path cost, not a decision-path cost.

## Building and testing

Run these from the directory that holds `native/` and `modules/` (`public/` in the GitLab repository).

```
make -C native install                  # INSTALL_DIR defaults to <repo>/modules
make -C native test-policies            # opa test --bundle on every pack present; bloomberg alone is 24/24
make -C native test-go                  # go vet + go test for the engine; needs only Go
```

`INSTALL_DIR` chooses where the module tree is laid out — a packaging prefix, or `$HOME/.kx/mod` for a source install
(see [`install.md`](../docs/install.md)). With it unset the built binaries land under `<repo>/modules/kx/opa/native/`.
`Q` defaults to the first of `$QHOME/bin/q` (a KDB-X install), `$QHOME/q`, or `q` on `PATH`; override
with `make Q=/path/to/q`.

The build has no `GOEXPERIMENT` pin. Go ≥ 1.27 builds with `encoding/json` v2, and OPA ≥ 1.19 needs
it, so the engine marshals `ast.Term` with v2. That changes the residual's shape from the v1 form, so
the DACS translator has been checked against the v2 residual: `make test` runs the partial → translate
→ oracle round trip through the binding.

OPA is pinned at `v1.23.0` in `go/go.mod`, and `test:rego` in CI runs the same version. `k.h` is
fetched from `KxSystems/kdb` at a pinned commit, and the build checks its SHA-256.

### Memory and leak checking

The build and its C↔Go boundary are checked with instrumented allocators on both platforms:
Apple's `libgmalloc` and debug `Malloc*` env vars on macOS, valgrind memcheck and glibc
`MALLOC_CHECK_=3`/`MALLOC_PERTURB_` on Linux. Both classes of check pass clean on real hardware, with
zero errors and zero bytes definitely lost. `valgrind-go.supp` suppresses the memory-access reports
valgrind cannot avoid for Go's own runtime (it has no model of goroutine stacks or the GC heap) while
keeping the C shim and any cgo allocation fully instrumented.

Running the Linux checks from a non-Linux machine needs an actual linux/amd64 host or CI runner —
amd64 emulation on Apple Silicon is unreliable for the Go toolchain itself and is not a supported way
to exercise this pass.
