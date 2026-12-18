# `kx.opa.auth` reference

The verb surface, the config shape, the algorithm, and the guarantees it gives `kx.auth`'s seam.
[`install.md`](../install.md) gets you to a running module; [`core/reference.md`](../core/reference.md)
is `kx.opa.core`'s own reference — nothing on this page is its surface, and this page assumes
you've already read at least its "Loading" and "`ok` versus `allow`" sections. Skip this page
entirely if you're calling `kx.opa.core` directly with no seam in the picture.

## Loading

```q
.kx.opa.auth:use`kx.opa.auth;
```

`kx.opa.core` and `kx.opa.auth` are peer modules — load them in either order. This module resolves
`kx.opa.core` for itself internally, with ``use`kx.opa.core``, never off a host global.

## What this module does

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
appliers. It uses no private state of `kx.opa.core` — every evaluation goes through that module's
public verbs — so either can be versioned without the other noticing.

## Why capability stays in `kx.rbac`

This module never decides whether a principal may touch a resource at all — only what narrowed
subset of an *already-granted* resource they're entitled to. `kx.rbac` runs first on every request,
and a Rego pack only ever sees resources that survived that check. That split is deliberate:

- **A narrowing engine must not decide capability.** If a pack's own entitlement data controlled
  whether, say, `admin kx.rbac` succeeded, a gap or bug in that data could take out the one path an
  operator has to repair a broken grant table — the engine that is supposed to be *narrowing*
  requests would have quietly started *granting* them instead.
- **Grants and entitlements live on different clocks.** `kx.rbac`'s grant table is static and
  admin-managed; a pack's data can be a live feed that changes under the process on every update
  (Bloomberg's B-PIPE entitlements are exactly this). Mixing the two means a live-data change could
  accidentally move capability itself, not just narrow a request's context.
- **`kx.rbac` already has the tooling.** The grant table, its admin verbs, save/load, the CLI — a
  second copy of any of that inside Rego would put a grant somewhere an operator doesn't look.

Concretely: control-plane requests and per-resource capability are answered by `kx.rbac` **before**
any Rego evaluation runs at all (steps 1–2 below); a pack is only ever asked about resources that
already survived a grant check, and it is never asked about a reserved `kx.*` resource. See "Modes"
below for the one case where a host has no `kx.rbac` to delegate to at all.

### Two admin surfaces, not one

Running this in production means administering **two separate things, in two separate places**, and
a host that only tends one of them will see a decision that looks wrong but isn't:

| | Decides | Where it's managed | If you skip it |
|---|---|---|---|
| Capability | may this principal touch this resource **at all** | `kx.rbac`'s grant table — its own admin verbs, save/load, CLI; not part of this module or repo | the request never reaches Rego (step 1–2 above): an ungranted resource is refused before any entitlement data is even consulted |
| Entitlements | **what narrowed subset** of an already-granted resource | this pack's data document, kept current with `.kx.opa.core.setData`/`reload` (see `core/reference.md`), whether that's a one-off load or a live feed pushing on every change | the resource is granted but the pack narrows it to nothing (an empty obligation, or `needs` — never a wide-open allow), because there's no entitlement data to narrow *to* |

Granting a resource in `kx.rbac` and forgetting to entitle it in the pack's data is *not* a fail-open
— the caller ends up with a grant that resolves to zero rows. Entitling a subject in the pack's data
without a `kx.rbac` grant is inert — the request is refused before the pack's data is ever read. Both
sides have to be current for a decision to reflect what an operator actually intended.

## Verbs

```q
policy  [cfg]                          / -> the rank-4 function .kx.auth.setPolicy installs
explain [principal; action; resources; ctx]   / the same decision, reported; never raises
onDecision [fn]                       / LOCAL-ONLY; final seam decision records

apply.syms   [obl; t; symCol]          / keep rows whose col is in obl`syms  (no-op if absent)
apply.window [obl; t; timeCol]         / clip rows to [obl`from; obl`to]     (each bound optional)
apply.all    [obl; t; (symCol;timeCol)]  / both
apply.list   [axis; obl; t; col]       / keep rows for any caller-declared list axis
```

`apply` is exported as a nested dict, so `.kx.opa.auth.apply.syms` resolves directly — q's
dotted-name resolution reaches into a dictionary the same way it reaches into a namespace.
`priv.*` holds the installed config, the type-name map and the default `resourceMap`; nothing there
is a contract.

### `policy[cfg]`

| cfg key | Meaning | Default |
|---|---|---|
| `pack` | the Rego package whose `decision` rule answers — the query is `data.<pack>.decision` | **required** |
| `capability` | `` `rbac `` — ask `.kx.rbac.check` first and narrow the survivors; `` `none `` — Rego decides capability too | `` `rbac `` |
| `vocab` | the context axes this policy may **narrow**; anything else declared still travels to Rego | `` `syms`from`to `` |
| `resourceMap` | resource symbol → OPA resource object | split the dotted path |
| `denyOnError` | an engine error refuses (`1b`) or signals (`0b`) | `1b` |

`cfg` is validated **when `policy[cfg]` is called**, so a bad key is a startup error rather than a
first-decision one. The returned value is a projection of a 5-argument lambda with `cfg` bound, which
`kx.auth`'s `rankOf` reads as rank 4.

The default `resourceMap` produces `` `id`kind`path `` — `` `db.US_COMP.TRD `` becomes
`{"id":"db.US_COMP.TRD","kind":"db","path":["US_COMP","TRD"]}`. A pack with a richer resource model
— one keyed by database and tick type rather than a flat dotted path, say — defines its own map and
passes it as `cfg`resourceMap`; this module's public surface is exactly `policy`/`explain`/`onDecision`/`apply`,
so a resource model belongs to the pack and its host, never here.

### `explain`

The same decision against the same **installed** config — `policy[cfg]` records it — plus the pack's
`reasons` and its raw `needs`:

```q
`allowed`obligations`reason`reasons`needs
```

It never raises: not for an engine error, not for a malformed pack answer, not for `denyOnError=0b`,
and not when no policy has been built yet. That is what lets `kx auth check --resource … --ctx …`
route to it.

### `onDecision`

```q
.kx.opa.auth.onDecision callback
.kx.opa.auth.onDecision (::)                       / disable
```

Installing, replacing or disabling the hook is local-only. For a seam request, the callback receives
exactly one record after capability checks, pack-envelope validation, `needs`, type checks and both
resource intersections have produced the final answer. Its `allowed`, `obligations` and `reasons`
therefore describe what `kx.auth` receives, including RBAC-only/control-plane decisions that never
call OPA. Such engine-free records have an empty `pack` and `data_version=0`. A refusal that
carries `needs` records the refusal `kx.auth` receives ("declare … to receive a narrowing") as its
one reason, not the pack's own reasons; `explain` keeps the pack's.

The provider installs a tap on `kx.opa.core` to capture engine metadata during seam calls. A direct
core decision—such as an output-contamination check that is not shaped like the authorization
seam—is still widened and delivered immediately. Callback errors are reported and never alter the decision.

Every record ends with `verb`. A final seam record, and a widened direct `decide`, carry
`` `decide ``. `kx.opa.core` also audits direct `query` and `partial` calls, and those reach this
callback widened too, with `` `query `` or `` `partial ``. They carry `allowed` as `(::)`, because
nothing was decided, and they have no `obligations` or `reasons`.

The hook is checked the way `kx.opa.core` checks its own. It must be a function (100h–112h), or a
symbol naming one, which is resolved with `get` once, when you install it. Anything else, including the
retired `` `fn`sample!(fn;n) `` dict form, is refused, and the hook already installed stays in
place. Every final seam decision is recorded; there is no sampling.

**Threads.** q refuses a global assignment on a secondary thread (`peach`, or `-s N`). `policy` and
`onDecision` assign the module's state, so from a secondary thread they signal `kx.opa.auth.<verb>: main thread
only (a q secondary thread cannot assign globals)`. A seam call with no hook installed assigns nothing in this
module and runs on any thread, so a gateway can check permissions inside a `peach` worker; it needs a `kx.rbac`
that does not write its capability cache off the main thread (kx-auth after 0.5.1), and an older one fails with
`noupdate: . memo`. With a hook installed, the provider correlates the core record with the final seam record
through shared state that two threads could not share without crossing their records, so a hooked seam call is
main-thread only and signals `kx.opa.auth: with onDecision installed the seam provider is main-thread only (a q
secondary thread cannot assign globals)`. Off the main thread `kx.rbac` cannot cache, so a threaded check scans
its grant store on a miss. That costs about as much as a cache hit up to a few thousand grants and about 8 µs at
10,000 and 80 µs at 100,000 (measured on one core), so a very large grant store may need attention.

## The algorithm

1. **Control plane, by delegation.** If every resource is under the reserved `kx.*` root, or the
   request is exactly one of `` `assert`kx.identity ``, `` `admin`kx.rbac `` or `` `eval`kx.q ``,
   return `kx.rbac`'s answer verbatim with **no obligations**. An action name alone is not an
   exemption: `` `admin`db.trades `` still passes through the pack after capability. The exact gates
   cannot apply an obligation, so a partial answer there is a refusal, not a subset. This is why a
   narrowing engine must not decide capability: one that denied `` `admin `` on `` `kx.rbac `` from
   entitlement data would take the remote repair path with it.
2. **Capability, per resource.** `.kx.rbac.check` each. None allowed → refuse, naming the grant.
   A strict subset → that is already a `resources` obligation. Under `capability=`rbac`` a `kx.*`
   resource that gets here (a host using the reserved root with a non-control-plane verb) is carried
   as capability-only and is **never shown to the pack**. Under `` `none `` there is no `kx.rbac` to
   have decided it, so it goes to the pack like any other resource (see "Modes").
3. **One `decide`.** Symbols, resources and window travel as a single input:
   `{subject, action, resources, ctx, env:{now}}`. `subject` is the **promoted** principal minus
   `claims` — raw claims stay char vectors precisely so high-cardinality values never intern, and no
   rule may decide on them. `ctx` is the whole declared context: `vocab` bounds what may be narrowed,
   not what a pack may read. The q↔JSON mapping is applied by `kx.opa.core`'s `decide` itself, so
   there is one encoding on the path, not two.
4. **`ok=0b` is an engine error, never a deny.** Fail closed with the error as the reason, or signal
   when `denyOnError=0b`.
5. **Parse the envelope, then the obligations.** `{allow, obligations, needs, reasons}` is validated
   *before* anything is parsed, so a malformed answer is a named refusal and not a bare `'type`.
   Each obligation is parsed by the **declared** type (`.kx.opa.core.fromJSON`), never guessed from
   the JSON. `needs` becomes the named refusal *"declare `<axes>` to receive a narrowing"*.
6. Return `` `allowed`obligations`reason ``.

### The six guarantees this gives the seam

1. **Narrows only declared axes.** Step 5: a narrowing on an axis the caller did not declare is a
   named refusal, and the pack is told to use `needs` instead. A narrowing outside `cfg`vocab` is
   refused too.
2. **Exact type equality.** Step 5's parse-by-declared-type. Anything still mismatched (a JSON string
   where a list was declared, a list where an atom was) is a named `'type mismatch`, which is the
   point of parsing by type rather than by shape. So is a value the parse would have to change to
   fit: `1.5` on a long axis, an unparseable timestamp, a full timestamp on a date axis (a date is
   exactly `YYYY-MM-DD`). The empty string is the documented null round trip and passes.
3. **A list axis is narrowed, never widened.** Step 5 intersects every list axis with the declared
   value, so a pack bug cannot widen it. `` `from ``/`` `to `` get the ordered-atom analogue — `from`
   may only move later, `to` only earlier; `kx.rbac` leaves ordered atoms to the policy, and this
   module *is* the policy. A null bound is an open bound: a declared open `to` takes the pack's
   bound, an open bound from the pack leaves the declared one, and `apply.window` keeps every row
   on the open side.
4. **`resources` narrowed to nothing is a refusal.** Steps 2 and 5, with a named reason so `explain`
   can report it.
5. **Control-plane triples are allowed on an empty context.** Step 1.
6. **A malformed answer is a named refusal.** The envelope check (`allow`, and `reasons` and `needs`,
   which must each be an array of strings), plus a protected parse: any signal from inside becomes a
   refusal carrying its reason.

`resources` from the capability step and from the pack meet by **intersection, never union**, in the
caller's declared order — so the answer is visibly a subset of the request.

## Appliers

An engine must not invent context, so a host that wants entitlement treatment declares it — defaults
belong to the caller. These exist so that is not a chore.

```q
getTrades:{[syms;from;to]
  o:.kx.auth.scope[`read; `db.US_COMP.TRD; `syms`from`to!(syms;from;to)];
  asked:select from trades where sym in syms, time within (from;to);
  .kx.opa.auth.apply.all[o; asked; `sym`time] };
```

Note the order: the caller runs **its own** query first and the applier narrows *that*. An obligation
is a narrowing of the request, not a substitute for it.

Three semantics, all load-bearing:

- an **absent** axis is unnarrowed;
- an **empty** `` `syms `` is *"allowed, nothing"* — zero rows, not every row. `if[count o`syms; …]`
  conflates the two and silently fails open; the applier keys on `` `syms in key o `` for exactly
  that reason;
- `` `from ``/`` `to `` are clips, each independently optional. A `from` narrowed **past** `to` yields
  nothing, which is how "allowed, but none of what you asked for" is expressed.

## Modes

`capability=`rbac`` is the recommended shape. `` `none `` exists for a host with **no `kx.rbac` at
all**: the grant table is out of the picture, the pack decides capability too, and the host takes on
the control-plane exemption itself. It is not recommended, and nothing here loads `kx.rbac` in that
mode.

In that mode a request on the reserved `kx.*` root is decided by the pack like any other, and a pack
that does not allow it refuses it. Nothing is granted on the authority of a `kx.rbac` that is not
loaded. A host that relied on the pack never seeing `kx.*` must allow its own control plane in its
pack.

## Logging

`kx.opa.auth` makes no logger. It writes through the `kx.log` instance that `kx.opa.core` exports as
`log`, tagging each line `kx.opa.auth:`, so one call such as `.kx.opa.core.log[`setlvl] `warn` sets the
level for both modules. Today it logs only when an `onDecision` hook raises, or when its audit tap
fails. Levels, sinks and the line format are described under
[Logging](../core/reference.md#logging) in `kx.opa.core`'s reference.

## Further reading

[`core/reference.md`](../core/reference.md) is `kx.opa.core`'s reference, including the raw audit record
this module taps. [`policy-authoring.md`](../policy-authoring.md) is for writing the Rego pack a
`policy[cfg]` points at.
