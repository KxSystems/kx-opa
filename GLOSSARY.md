# Glossary

The terms `kx.opa`'s docs use, each defined once. [`docs/core/reference.md`](docs/core/reference.md) and
[`docs/auth/reference.md`](docs/auth/reference.md) hold the detail.

**Applier.** One of `kx.opa.auth`'s `apply.*` functions, which narrows a result the caller has already
queried to what an obligation allows. An absent axis is unnarrowed; an empty one means no rows.

**Audit record.** The dict `onDecision`'s callback receives for each `decide`, `query` or `partial`. `kx.opa.auth`
emits its own record only once the seam's final answer is known.

**Bundle.** A directory OPA loads as a unit: Rego modules, data, and a `.manifest` declaring its data roots.
`init` and `reload` take bundle paths. A bundle loads from a trusted local path; its signature isn't checked.

**Capability.** Whether a principal may do an action on a resource at all. Under `kx.opa.auth` it comes from
`kx.rbac`; a pack never sees a `kx.*` resource. Compare entitlement.

**Control plane.** The seam's own administrative requests, on resources under `kx.*`. `kx.rbac` decides them,
and a context-aware policy allows them on an empty context.

**Data document.** The JSON a pack's rules read, under its data roots. It changes at runtime through
`setData` or `reload`; the rules don't.

**Data roots.** The paths under `data` a bundle owns, as its `.manifest` declares. Two bundles may not overlap.

**Decision.** One call of `decide`: does a query's rule hold for an input, and what value did the rule
compute alongside it.

**`decision` rule.** The entry rule a pack exposes to the seam, answering `{allow, obligations, needs,
reasons}`.

**Entitlement.** Which subset of an already-granted resource a principal may see: the narrowing a pack
computes from its data document. Compare capability.

**Envelope.** The fixed-key dict a verb returns, such as `decide`'s `` `ok`allow`value`error ``. Every key is
present on every answer.

**Native layer.** The binary module `kx.opa.native`: a Go `c-shared` library embedding OPA, behind a C layer
that exports the module framework's `kexport`. `kx.opa.core` loads it with `use`.

**Needs.** The context axes a pack asks the caller to declare before it can narrow, instead of answering a
wide-open allow. `kx.opa.auth` turns it into the refusal "declare `<axes>` to receive a narrowing".

**Obligation.** The narrowing a decision hands back with an allow: a dict of axes (such as `eids` or `syms`),
each a subset of what the caller declared, of the same q type.

**`ok` flag.** Whether the engine answered. `ok=0b` is an error asking the question, never a deny: a refusal
is `ok=1b, allow=0b`.

**Pack.** A policy for one domain, shipped as a bundle: its rules, their tests, its data and its manifest.
`policies/bloomberg` is the worked example.

**Partial evaluation.** OPA evaluating a query with some inputs declared unknown, and returning the residual:
the conditions left over them. `partial` returns it.

**Policy provider.** The rank-4 policy function a host installs behind the seam with `.kx.auth.setPolicy`.
`.kx.opa.auth.policy[cfg]` is one.

**Prepared query.** A query `init` or `reload` compiled ahead of time from `cfg`'s `queries`. An unprepared
query is an error, unless `cfg`'s `allowLazy` lets it be evaluated on demand.

**Seam.** `kx.auth`'s authorization point, which a gateway calls with `scope`, `authorize` or `entitled`, and
which asks the installed policy provider.
