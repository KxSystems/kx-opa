# `kx.opa` — module tree

Three peer modules, one directory:

| Module | Path | What |
|---|---|---|
| [`kx.opa.core`](core/README.md) | `core/init.q` | the general-purpose Rego PDP — no seam knowledge |
| [`kx.opa.auth`](auth/README.md) | `auth/init.q` | the optional seam provider, depends on `kx.opa.core` |
| `kx.opa.native` | `native/` | the binary submodule (build output, gitignored) `kx.opa.core` loads with `use` |

`kx.opa.core` and `kx.opa.auth` are peers, not parent/child — loading order between them doesn't
matter. `kx.opa.native` sits beside them rather than under `core/`; it's resolved by dotted name,
not by relative path, so its location is independent of either module's own.

One module from outside this tree is required: `kx.opa.core` logs through `kx.log`, which loads
`kx.printf`. Both have to be on the module search path beside `kx/opa`; see
[`install.md`](https://github.com/KxSystems/kx-opa/blob/main/docs/install.md#kxlog-and-kxprintf-for-the-zip).
