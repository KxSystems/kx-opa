# AGENTS.md

Guidance for coding agents working on **kx.opa**: its contracts, the q traps behind them, and the CHANGELOG
rule. The terms are defined in [GLOSSARY.md](GLOSSARY.md).

## What this is

**In-process OPA (Rego) policy evaluation for KDB-X.** Two peer q modules under `modules/kx/opa/`
— `core/init.q` (the wrapper, no dependency on any particular seam) and `auth/init.q` (an optional
seam provider); `native/` builds the binary submodule they both share, a Go `c-shared` library
wrapping `open-policy-agent/opa` behind a thin C shim that exports the KDB-X module framework's
`kexport`. `policies/bloomberg/` is a worked example: Bloomberg B-PIPE entitlements, re-keyed onto a
feed handler's live document, decided in-process.

`kx.opa.core` has one module dependency, `kx.log` (it logs through one instance, exported as `log`),
and `kx.log` loads `kx.printf`. Any q process that loads `kx.opa.core`, a test included, needs both on
its module path; `docs/install.md` lists where they come from. Pass user text to the logger as a `%s`
argument, never inside the format string: `kx.printf` interprets `%`.

## Contracts

- **The export dicts are a public contract.** A change to a verb of `kx.opa.core` or `kx.opa.auth`, or to what
  it returns, updates [docs/core/reference.md](docs/core/reference.md) or
  [docs/auth/reference.md](docs/auth/reference.md) in the same commit.
- **The `ok` flag is not a deny.** `decide` answers `ok=0b` for engine/eval/input errors and `allow=0b`
  for a refusal. `allow[]` fails closed on `ok=0b`. Never collapse the two.
- **`kx.opa.core` knows nothing about any particular seam.** No seam-specific name, `use`, or
  assumption may appear in `modules/kx/opa/core/init.q`; anything seam-shaped goes in
  `modules/kx/opa/auth/`. The dependency is one-way.
- **Policies are immutable at runtime; data is not.** No API mutates a rule. `setData`/`reload` are
  local-only (`.z.w=0`) and root-restricted.
- **A pack answers through its `decision` rule** (`{allow, obligations, needs, reasons}`), which
  [docs/policy-authoring.md](docs/policy-authoring.md) specifies.

## Traps

1. **Load the native layer with `use`, never `2:`.** `2:` is `'nyi` unless every frame on the call stack is
   a root-namespace name. The native layer is a `kexport` binary module, which `use` loads from inside a
   module or a function.
2. **Run q under `GODEBUG=asyncpreemptoff=1` once the Go library is loaded.** Go's signal-based preemption
   can land mid-cgo-call otherwise.
3. **Go ≥ 1.27 builds `encoding/json` v2 by default, and OPA ≥ 1.19 needs it.** The Makefile sets no
   `GOEXPERIMENT`; the integration suite checks the residual still translates.
4. **Assigning `use`'s export dict over a namespace another module's child key lives under destroys
   that child.** A q namespace *is* a dictionary in the root, so this only bites when two modules
   share one: keep no `\d` on the `use` route, mutate globals with `::`, and put `export` at the end
   of each `init.q`. `kx.opa.core` and `kx.opa.auth` are peers precisely to stay clear of this — each
   binds its own key, so neither can replace the other's.

## Before committing

- **Record every user-visible change in the CHANGELOG.** A commit that changes what `public/` does for a user
  adds a bullet under `[Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md), in the same commit. Its sections are
  the GitHub Release notes. Internal refactors, tests and dev-only scaffolding need none. When the change has a
  GitHub issue, end the bullet `(#N)`.
- **Keep `THIRD_PARTY_NOTICES` exact.** A change to `native/go/go.mod`, the Go toolchain, `native/c/k.h`, or
  any other code linked into the shipped binary updates `THIRD_PARTY_NOTICES` from the exact upstream
  licence/notice files in the same commit. Run `native/check-third-party-notices.sh` against the built
  library; its embedded Go module manifest must exactly match the committed `MODULE` inventory.

## Layout

```
modules/kx/opa/core/init.q   module kx.opa.core — the wrapper
modules/kx/opa/auth/init.q   module kx.opa.auth — an optional seam provider; peer of core, not a child
modules/kx/opa/native/       build OUTPUT (gitignored): init.<platform>.so (kexport) + libkxopa.<ext>
native/go/                   Go c-shared lib (OPA rego pkg) — never touches K
native/c/kxopa_mod.c         the K<->char* layer (k.h) — module kx.opa.native, exports kexport
native/Makefile              builds the binaries; make -C native test-policies runs the Rego suite
native/README.md             ABI 1.0 envelopes, error taxonomy, the build, $PLATFORM naming
policies/bloomberg/          the pack — policy.rego + bloomberg_test.rego + data.json + .manifest
recipe/recipe.yaml           the rattler-build recipe: outputs q-kx-opa (core + native), q-kx-opa-auth (auth)
modules/kx/opa/*/module.yml  the catalog entries, one per package (core/, auth/)
docs/                        install.md, core/reference.md, auth/reference.md, policy-authoring.md, explainers/
GLOSSARY.md                  the terms the docs use
LICENSE                      the module's Apache-2.0 project licence
THIRD_PARTY_NOTICES          exact linked-dependency licences and notices; MODULE records are CI-checked
```

**Loading the module.** ``.kx.opa.core:use`kx.opa.core`` off the module search path is the shipped
route (`./install.sh` installs a release there, or set `QPATH=<repo>/modules:<the dir holding
kx/log.q>` against a source checkout); `core/init.q` pulls its native layer in with ``use`kx.opa.native``. Neither module
declares a namespace on the `use` route — a bare ``use`kx.opa.core`` publishes nothing and any
alias works (``o:use`kx.opa.core``). `kx.opa.core` and `kx.opa.auth` are **peers**: each binds its
own key of whatever dict the host names, so loading them in either order is safe.

## Testing

```
make -C native install          # -> modules/kx/opa/native/{init.<platform>.so, libkxopa.<ext>}
make -C native test-policies    # opa test --bundle policies/bloomberg
native/check-third-party-notices.sh native/lib/<arch>/libkxopa.<ext> THIRD_PARTY_NOTICES
make -C native sbom             # -> native/lib/<arch>/sbom.cdx.json, which `install` ships as kx/opa/sbom.cdx.json
```

Plain `opa test policies/` won't find the data — each pack is its own OPA bundle (a `.manifest`
declares its data roots); use `make -C native test-policies` or `opa test --bundle policies/bloomberg`
directly.

## Conventions

- Rego: `package kx.<pack>`; `default <rule> := false` on every decision rule; a `decision` entry rule
  answering `{allow, obligations, needs, reasons}` for anything the host calls; a `_test.rego` beside
  every `.rego`.
- State a design rule inline where it matters, rather than citing an external document — this tree
  should read on its own.
