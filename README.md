# kx.opa — Rego/OPA policy engine for KDB-X

**In-process OPA (Rego) policy evaluation inside q**, via a native binary module built from a Go
`c-shared` library — microsecond latency, no sidecar, no `2:` bind.

`kx.opa.core` is the wrapper — any q process can ask Rego a question (run from this directory, so the
relative bundle path below resolves):

```q
.kx.opa.core:use`kx.opa.core;
.kx.opa.core.init `bundlePaths`queries!(enlist "policies/bloomberg"; enlist "data.kx.entitlements.bloomberg.decision");
.kx.opa.core.decide["data.kx.entitlements.bloomberg.decision"; `subject`ctx!((enlist[`sub]!enlist`alice); (enlist[`eids]!enlist enlist 14005))]    / -> `ok`allow`value`error
```

`kx.opa.auth` plugs it into a decision seam as the policy provider, when one is present, so a
gateway function can declare a context and get back what it may do:

```q
.kx.opa.auth:use`kx.opa.auth;
getQuote:{[sym] o:.someSeam.scope[`read; `data.quotes; `syms!enlist sym]; .kx.opa.auth.apply.all[o; select from quotes where sym=sym; cols quotes] };
```

## What is here

| Path | What |
|---|---|
| [`modules/kx/opa/`](modules/kx/opa/README.md) | peer modules `kx.opa.core` (the q wrapper, ABI 1.0 surface, under `core/`) and `kx.opa.auth` (an optional seam provider, under `auth/`); `native/` holds the binary module `kx.opa.native` they both share. `kx.opa.core` needs the `kx.log` module beside them ([install](docs/install.md)) |
| [`native/`](native/README.md) | Go c-shared lib wrapping `open-policy-agent/opa` + the C layer that exports `kexport` (the binary module the framework loads); ABI 1.0.0 |
| [`policies/bloomberg/`](policies/bloomberg/README.md) | one worked-example Rego pack (an OPA bundle — `.manifest` declares its data roots): Bloomberg B-PIPE entitlements, re-keyed onto a feed handler's live `USERSENTITLEMENTS` document |
| [`LICENSE`](LICENSE), [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES) | Apache-2.0 project terms plus the exact licences, attributions and patent grant for code linked into the native binaries; both ship in every installed module and release zip |
| [`recipe/`](recipe/recipe.yaml) | the `rattler-build` recipe, with one output per module: `q-kx-opa` (`kx.opa.core` and `kx.opa.native`) and `q-kx-opa-auth` (`kx.opa.auth`) |
| [`docs/`](docs/install.md) | install guide, verb-by-verb reference, and a guide to writing your own policy pack (Rego included, for readers new to it) |

## Documentation

| Doc | For |
|---|---|
| [`docs/install.md`](docs/install.md) | installing both modules, and checking they load |
| [`docs/core/reference.md`](docs/core/reference.md) | `kx.opa.core`'s verbs, the `cfg` dict, the `ok`/`allow` contract, the q↔JSON mapping, the error taxonomy |
| [`docs/auth/reference.md`](docs/auth/reference.md) | `kx.opa.auth`'s verbs, `policy[cfg]`'s config shape, the algorithm, the appliers |
| [`GLOSSARY.md`](GLOSSARY.md) | the terms the docs use: decision, envelope, pack, bundle, obligation, seam and the rest |
| [`docs/policy-authoring.md`](docs/policy-authoring.md) | Rego from first principles, the pack layout, the `decision` rule contract, testing |
| [`docs/explainers/bloomberg.html`](docs/explainers/bloomberg.html) | the Bloomberg pack's entitlement model traced end to end, from Bloomberg's own terms through to one real decision |

## Trust model

Policy is loaded from local paths named in the `cfg` dict (`bundlePaths`) and is trusted as found.
The module does not fetch bundles and does not verify bundle signatures; signature verification is
neither provided nor tested, and upstream OPA's bundle-signing guarantees do not carry over to this
embedding. Anyone who can write to a bundle path can change what the process enforces, so treat
those paths like the q process's own code. [`docs/core/reference.md`](docs/core/reference.md) has
the detail.

## Installing

Install the conda package `q-kx-opa` from KX's `kx` channel, with qmamba or pixi; it brings `kx.log`, the
logging module `kx.opa.core` needs. For `kx.opa.auth`, install `q-kx-opa-auth`, which brings `q-kx-opa`.
[`docs/install.md`](docs/install.md) has both routes, and the fallbacks: the release zip (`./install.sh`) and a
source build.

## Building and testing

Run these from this directory (`public/` in the GitLab repository).

```
brew install go opa                     # Go >= 1.26 (cgo), opa 1.23.0 (the same version the embedded library pins)
make -C native install                  # -> modules/kx/opa/{native/…,core/…,auth/…}; INSTALL_DIR=<dir> adds LICENSE and THIRD_PARTY_NOTICES
make -C native test-policies            # opa test --bundle policies/bloomberg
```

Each pack is its own OPA **bundle** (a `.manifest` declaring its data roots) — test one with
`make -C native test-policies` or `opa test --bundle policies/bloomberg` directly. Run q under
`GODEBUG=asyncpreemptoff=1` once the Go library is loaded (see [`native/README.md`](native/README.md)).
[`modules/kx/opa/README.md`](modules/kx/opa/README.md) is the q surface as shipped;
[`native/README.md`](native/README.md) is the ABI envelopes, the error taxonomy and the build.

Distributed as a conda package via `rattler-build` (see [`recipe/`](recipe/recipe.yaml)) — not yet
published to a channel; see [`docs/install.md`](docs/install.md) for what ships today.

## License

Apache-2.0: see [`LICENSE`](LICENSE). Third-party notices for the Go dependencies linked into the native
library are in [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES).
