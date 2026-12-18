# `kx.opa.core` — the q module

A general-purpose Rego PDP for any q process. It knows about Rego queries, JSON, bundles and data
documents; it does not know what a principal, a grant or an obligation is, and it names no other `kx`
module. The seam provider that plugs it in behind `kx.auth` is a peer module,
**[`kx.opa.auth`](../auth/README.md)** (`auth/init.q`) — the dependency runs one way: this module
never names `kx.auth`, `kx.rbac`, or anything seam-shaped.

One file, `init.q`, plus the binary submodule `kx.opa.native` (a sibling directory, `../native/` —
build output, gitignored, `make -C native install`).

## Loading

```q
.kx.opa.core:use`kx.opa.core;
```

`kx.opa.core` and `kx.opa.auth` are peers: each binds its own key of whatever dict the host names,
so loading them in either order is safe — neither assignment replaces the other's. (That was not
always true; see `auth/init.q`'s header for the footgun peer naming retired.)

A caller that needs the module's private state reaches it through the framework's own context,
never through the host's alias: `` ` sv .Q.m.mn[`kx.opa.core],`priv``.

Run q under `GODEBUG=asyncpreemptoff=1`.

The module needs `kx.log`, and the `kx.printf` it loads, on the same search path. It logs through
one `kx.log` instance, exported as `log`, which is where a host sets the level and sinks for both
`kx.opa` modules.
[`install.md`](https://github.com/KxSystems/kx-opa/blob/main/docs/install.md#kxlog-and-kxprintf-for-the-zip)
lists the sources, and
[Logging](https://github.com/KxSystems/kx-opa/blob/main/docs/core/reference.md#logging) in the
reference shows the calls.

## Reference

The full verb surface, the q↔JSON mapping, the error taxonomy, the data lifecycle and the audit
record are in `docs/core/reference.md` of the source repository. That page is not in this zip, so
this README stays to loading. `docs/auth/reference.md` there is `kx.opa.auth`'s own, separate reference.

## Tests

This module's q-side contract — every load route, the type mapping, `setData` visibility and
locality, the `onDecision` record, and one provoked error per taxonomy prefix — is covered by a q
test suite maintained alongside the module's source. `make -C native test-policies` (see
`native/README.md` in the source repository) runs the Rego side, `opa test --bundle
policies/bloomberg`.
