# `kx.opa.auth` — the seam provider

One installable rank-4 policy function for `kx.auth`'s authorization seam. A host swaps one line —

```q
.kx.auth.setPolicy .kx.rbac.policy[]                       / capability only: a boolean
.kx.auth.setPolicy .kx.opa.auth.policy[cfg]                / capability + narrowing: obligations
```

— and `scope`/`authorize`/`entitled` start answering with **obligations** computed in-process by OPA
over a Rego pack, while capability and the control plane stay with `kx.rbac`. A capability engine
answers yes or no; this one additionally hands back *what subset* of the request is entitled, as a
narrowing of the caller's own context rather than a bare refusal.

The module is deliberately thin. It owns four things: the mapping between the seam's vocabulary and
OPA's input/decision envelopes, the delegation to `kx.rbac`, the final seam audit record, and the
appliers. It uses **no private state of `kx.opa.core`** — every evaluation goes through that module's
public verbs — so either can be versioned without the other noticing. The dependency runs one way:
`kx.opa.core` never names this module.

## Loading

```q
.kx.opa.auth:use`kx.opa.auth;
```

`kx.opa.core` and `kx.opa.auth` are peers — load them in either order, since neither's assignment
replaces the other's. This module resolves `kx.opa.core` for itself internally, with
``use`kx.opa.core``, never off a host global, so the alias the host picked for it (or the absence
of one) is not this module's business. Needs `kx.opa.core`'s parent directory on the search path
(`./install.sh` installs a release there, or `QPATH=<repo>/modules` against a source checkout),
plus `kx.auth` and `kx.rbac` for the host that installs it.

This module has no logger of its own. It writes through the `kx.log` instance `kx.opa.core` exports
as `log`, with each line tagged `kx.opa.auth:`, so the level and sinks a host sets there cover both
modules. `kx.log` and `kx.printf` need to be on the search path for `kx.opa.core` to load at all; see
[`install.md`](https://github.com/KxSystems/kx-opa/blob/main/docs/install.md#kxlog-and-kxprintf-for-the-zip).

## Reference

The full verb surface, `policy[cfg]`'s config shape, the algorithm, and the six guarantees it gives
the seam are in `docs/auth/reference.md` in the source repository — this
README stays to loading; that page is where the detail lives.

## Tests

This module's behaviour against `kx.auth`'s own obligation shapes — every seam rule, both
capability modes, and the appliers' three load-bearing semantics — is covered by a q test suite
maintained alongside the module's source, run with `kx.auth` and `kx.rbac` loaded flat.
