# `kx.opa.core` reference

The full verb surface, the shapes it speaks in, and the contracts that aren't obvious from the
function signature alone. [`install.md`](../install.md) gets you to a running module;
[`policy-authoring.md`](../policy-authoring.md) is for writing the Rego a pack needs. This document is
for looking things up once you're already calling `kx.opa.core` from your own code.
[`kx.opa.auth`](../auth/reference.md) — the optional seam provider — has its own, separate reference;
nothing on this page is its surface.

## Loading

```q
.kx.opa.core:use`kx.opa.core;
```

`kx.opa.core` and `kx.opa.auth` are peer modules — load them in either order. Each binds its own
key of whatever dict you name (`.kx.opa.core`, `.kx.opa.auth`), so one's assignment never replaces
the other's.

`kx.opa.core` needs [`kx.log`](#logging), and the `kx.printf` module it loads, on the same module
path. [`install.md`](../install.md) lists where to get them. Without them, loading
`kx.opa.core` signals `kx.opa.core: needs the kx.log module (conda package q-kx-log) on the module path`.

## The `cfg` dict

`init` and `reload` both take one dict:

| Key | Type | Meaning |
|---|---|---|
| `bundlePaths` | list of strings, required | Where to load policy from. An entry naming a directory that carries a `.manifest` loads as an OPA bundle, and the manifest's `roots` become declared data roots. Anything else — a lone `.rego` file, a plain directory with no manifest — loads flat. |
| `queries` | list of strings, required | Dotted `data.` paths to prepare up front, e.g. `"data.kx.entitlements.bloomberg.decision"`. `()` prepares none (useful with `allowLazy`). |
| `allowLazy` | boolean, optional | Whether an unprepared query may still be evaluated on demand rather than erroring. Defaults to `0b`. |
| `data` | dict, optional | Dotted path (symbol or string) → q document. Each key is applied at `init`/`reload` **and** becomes a declared root, so `setData` can keep refreshing it afterwards. |

The shape is checked before anything reaches the engine. A `cfg` that isn't a dict, a missing
`bundlePaths` or `queries`, a lone string where a list is expected (`enlist` a single path), a
non-boolean `allowLazy`, or a `data` that isn't a path-keyed dict comes back as an `ok=0b` envelope
whose error starts `config:`, and the running engine is left exactly as it was. A symbol list is
accepted wherever a list of strings is.

A `.manifest` doesn't need a `roots` key. A manifest that carries only a revision still loads as a
bundle. As in OPA, it then owns the whole `data` tree: `data_roots` reports it as the single root
`""`, it must be the only bundle, no flat module may load beside it, and `setData` may write any path.

A bundle owns its roots. Two bundles whose roots overlap are refused with `config:`, and so is a
flat `.rego` file whose package sits at, under or above a bundle's root, because it would otherwise
be compiled into the bundle's package.

A `bundlePaths` entry may be a symlink. `init` and `reload` resolve it first, so a linked pack loads
exactly as its real path does, and an error names both the link and its target. An entry that would
load nothing is refused with `config:`: a bundle with no policy modules and no data, or a directory
with no `.rego` or data files. A refused `reload` leaves the engine and `data_version` as they were.
(The plain `opa` CLI's `--bundle` flag doesn't follow a symlinked bundle root, so point it at the
real path.)

**Bundles are trusted local files.** `bundlePaths` names directories and files on the local
filesystem, and the module loads exactly what it finds there. It does not download bundles, and it
does not verify bundle signatures: signature verification is neither provided nor tested. Whoever can
write to a bundle path can change the policy the process enforces, so protect those paths the way you
protect the q process's own scripts. Upstream OPA's bundle-signing and bundle-service guarantees do
not apply to this embedding.

## Verbs

```q
/ lifecycle
init    [cfg]              -> initialise the engine. LOCAL-ONLY. `ok`prepared`data_roots`data_version`error
reload  [cfg]              -> re-load + re-prepare; last-known-good on failure. LOCAL-ONLY. Same keys as init
setData [path; doc]        -> replace one data subtree. LOCAL-ONLY, root-restricted. `ok`version`error
health  []                 -> `ok`initialized`queries`prepared`data_roots`data_version`abi

/ decisions
decide  [query; input]     -> `ok`allow`value`error     ok=0b is an ERROR, not a deny
query   [query; input]     -> `ok`value`error`defined    any Rego value: sets, tables, limits
allow   [query; input]     -> 1b/0b, fail-closed on error
partial [query; unknowns; input]        -> `ok`partial`error — the residual OPA's partial
                                            evaluation left over the declared unknowns

/ audit
onDecision [fn]            -> LOCAL-ONLY; fn[record] per decide/query/partial; (::) to turn off

/ the q <-> JSON mapping
toJSON  [value]            -> q value -> JSON text
fromJSON[type; value]      -> a .j.k result, parsed as a DECLARED q type

/ logging
log                        -> the module's kx.log instance (a dict, not a function) — see Logging
```

Every verb returns exactly the keys shown, in that order, whatever the native layer sent. A key the
engine had nothing to put in is filled: `error` is `""` on success, `value` and `partial` are `(::)`
when there is none, and `prepared` and `data_roots` are `()`. `health[]` has the same seven keys
before `init` as after it.

A few of these need more than the one-line gloss above:

**`decide`** is the point decision. It answers whether a query's `allow` rule holds for a given
`input`, plus whatever `value` the rule computed alongside it (the pack's obligations, for instance).

**`query`** is the general-purpose escape hatch — any Rego value, not just a boolean. Useful for
pulling back a set, a table shape, or a computed limit that isn't a plain allow/deny. `defined` says
whether the rule produced a value at all. An undefined rule (one that didn't fire) answers
`defined=0b` with `value` `(::)`. A rule defined as JSON `null` answers `defined=1b` with `value` `0n`,
which is how `.j.k` reads a JSON null. Test `defined`, not the value, to tell the two apart. On
`ok=0b`, `defined` is `0b`.

**`partial`** runs OPA's partial evaluation, treating the paths named in `unknowns` as not-yet-known
and leaving behind the residual conditions that still have to hold. Translating that residual into
a q predicate, SQL expression or another enforcement form belongs to a policy/schema-specific tool;
the general-purpose core does not assume a resource-table shape or translator.

**`init`**, **`reload`** and **`setData`** are all **local-only** (refused for a remote caller,
`.z.w≠0`). `setData` is additionally refused for a path outside the bundle manifests' declared roots
or a `data` key `init` was given. The reasoning is the same for all three: a remote caller who could
build or replace the policy registry, rewrite the entitlement document, or repoint which bundle is
loaded could entitle themselves. Every successful `setData` write bumps `data_version`.

The `setData` path is one string or one symbol. A list of strings, a symbol list or a mixed list
answers `ok=0b` with a `call:` error, the same as `decide` given a wrong-typed query, and leaves the
store and `data_version` as they were.

**`reload`** is a refresh. Before the first successful `init` there's nothing to refresh, so it's
refused with a `config:` error and the engine stays uninitialised. It never initialises it.

A **failed `init` or `reload`** leaves the last-known-good engine and its data in force, and its
envelope's `data_version` is the version still in force. It is 0 only when nothing was ever
initialised.

**`onDecision`** is off by default — the disabled path costs exactly one identity compare, so leaving
it off has no measurable cost. Installing, replacing or disabling the hook is local-only; a qIPC
caller cannot silence or redirect the audit stream. Once wired up, it fires for every `decide` (and
so every `allow`), every `query` and every `partial`, with the record described [below](#the-audit-record). `query` is audited
because it can read any document the engine holds, the entitlement data included.

The hook must be a function: a lambda, a projection, a composition or any other q function type
(100h–112h). A symbol naming a function is also accepted. It's resolved with `get` once, when you
install it, so if you redefine the named function afterwards, call `onDecision` again to pick up the
new definition. Anything else, such as a string, a number or a symbol that names no function, is
refused when you install it, and the hook already installed stays in place. That includes a dict:
the old `` `fn`sample!(fn;n) `` sampling form is gone, and every decision is recorded. The hook runs on
the caller's thread, so a decision made on a q secondary thread (`peach`) is recorded too; the callback
itself must not assign globals there, because q forbids it. A callback that raises, or that can't be called
with one argument, is logged and does not break the decision it was watching: `decide` still answers
its envelope and `allow` still fails closed.

**Threads.** q refuses a global assignment on a secondary thread (`peach`, or `-s N`). `init`, `reload`,
`setData` and `onDecision` assign the module's own state, so called from a secondary thread they signal
`kx.opa.core.<verb>: main thread only (a q secondary thread cannot assign globals)`. They are refused before
they touch the engine, so a refused call changes nothing. `decide`, `query`, `allow`, `partial`, `health`,
`toJSON` and `fromJSON` assign nothing and run on any thread. `health` is read-only and is not local-only:
a remote caller may use it.

## `ok` versus `allow`

This is the one contract worth its own section, because collapsing it is the easiest mistake to make.

**`ok=0b` is never a deny.** `decide` answers `ok=0b` only for an engine, evaluation, input, or store
error — something went wrong asking the question, not an answer to it. A refusal, and an undefined
rule (which is OPA's own semantics for "this rule didn't fire"), both come back as `ok=1b,
allow=0b`.

`allow[query;input]` deliberately collapses the two and fails closed: an error and a refusal both
read as `0b`. Set `KX_OPA_DENY_ON_ERROR` to `false` (in any case) if you'd rather have `allow` signal
on an engine error instead of quietly denying. Either way, `allow` never answers `1b` on an error.

## Inbound limits

`decide`, `query` and `partial` take their `input` from whoever calls them. Through `kx.opa.auth`,
part of it is a remote caller's declared context. Encoding a q value as JSON isn't linear in its
size for every shape. A dict whose value is a one-row table, nested, roughly doubles q's own `.j.j`
cost with each level, so a 300-byte qIPC message could cost a second. So the input's **nesting depth
is capped at 16 levels**, counted the way JSON nests. A dict (an object) and a general, mixed-type
list (an array) are one level each, and a table (an array of objects) is two. Atoms and typed vectors
are leaves. The check runs before anything is encoded, and it's linear in depth.
Deeper input comes back as `ok=0b` with an `input:` error, like any other malformed input, so
`allow` denies it. The shipped packs' inputs nest three or four levels deep. `setData`
documents, `cfg` `data` and `toJSON` itself aren't capped: they're local-only.

## The q ↔ JSON mapping

One table drives both directions, indexed by q type code going out and by declared type name coming
back:

| Declared type | JSON out | JSON in → q |
|---|---|---|
| `symbol` | string / array of strings | `` `$ `` |
| `timestamp` | ISO-8601 with nanoseconds, explicit `Z` | `` "P"$ `` |
| `date` | `YYYY-MM-DD` | `` "D"$ `` |
| `long` / `int` / `float` | number | `` "j"$ `` / `` "i"$ `` / `` "f"$ `` |
| `boolean` | `true` / `false` | as is |
| `char` | string | as is |
| `dict` / `table` | object / array of objects | `.j.k` shape |

`toJSON` walks dicts, tables (column-wise — a 1,000-symbol column is one `string` call, not a
thousand), and general lists, running every leaf through this table.

The return path always uses the *declared* type, never a guess, because that's the only way to tell
`` `abc `` from `"abc"` — identical on the wire, and the distinction PyKX callers in particular
introduce. Name a scalar's type through `fromJSON` to get it back correctly; left undeclared inside a
container, it comes back as a JSON number (a float). A null timestamp or date round-trips through the
empty string on the wire, back to `0Np`/`0Nd`.

**Integers above 2^53 aren't exact on the way back.** The engine keeps every inbound number
exact, so a long id or limit is compared exactly inside the policy. The return path goes through
q's `.j.k`, though, which reads every JSON number as a float, and a float carries 53 bits. So
`` fromJSON[`long; …] `` recovers a long exactly only up to 2^53 (9007199254740992). If a policy
returns a larger integer that you need exactly, return it as a string and parse it in q.

## Error taxonomy

Every `ok=0b` error string starts with one of six prefixes, so a log line or a refusal reason stays
greppable:

| Prefix | Means |
|---|---|
| `config:` | the `cfg` dict or the lifecycle call is wrong — bad shape, empty `bundlePaths`, a bundle that wouldn't load, overlapping bundle roots, a flat module inside a bundle's roots, or the engine isn't initialized yet (including `reload` before `init`) |
| `prepare:` | a query wouldn't compile, or is unregistered with `allowLazy` off |
| `eval:` | OPA raised during evaluation or partial evaluation, or a result wouldn't marshal |
| `input:` | the caller's `input`, `unknowns`, or data-path argument is malformed — including invalid UTF-8, an `input` nested past the [inbound limit](#inbound-limits), and a NUL byte in the query of `decide`/`query`/`partial` or in a `setData` path (refused before any audit hook runs, so `allow` denies it; a NUL in a `cfg` `data` key is a `config:` error) |
| `store:` | the in-memory data store refused the write, including a path outside the declared roots |
| `call:` | added by the q wrapper itself, when the native call signalled on a wrong-typed `K` value |

## Logging

`kx.opa.core` logs through the `kx.log` module ([install](../install.md)). It makes
**one** instance when it loads and exports it as `log`. `kx.opa.auth` writes through the same
instance, so both modules share one line format and one level, and you configure them in one place.
The module never takes an instance from you. You change the one it exports, with `kx.log`'s own API:

| Call | Effect |
| --- | --- |
| `log[`setlvl] lvl` | drop lines below `lvl`, one of `` `trace`debug`info`warn`error`fatal ``; the default is `` `info `` |
| `log[`add][h; lvls]` | also write the levels `lvls` to handle `h`, such as a file opened with `hopen` |
| `log[`remove][h; lvls]` | stop writing those levels to `h` |
| `log[`setfmt] fmt` | the line format: `` `basic `` (the default: time, level, PID, host, message), `` `raw `` or `` `syslog `` |
| `log[`getlvl]` | the name of the global holding the current level; `get` it to read the level |

Out of the box, `trace` to `warn` go to stdout (handle 1) and `error` and `fatal` to stderr (handle
2). To keep errors in a file as well, and stop the `info` lines:

```q
L:.kx.opa.core`log;
h:hopen `:kxopa.log;
L[`add][h; `error`fatal];
L[`setlvl] `warn;
```

Every message starts with the module that wrote it, `kx.opa.core:` or `kx.opa.auth:`, and a line
from the engine can run over several lines when the error it carries does (an OPA parse error
includes the offending text and a caret). `kx.log` formats messages with `kx.printf`, which reads `%`
as a directive. Text that came from a caller, such as a query, a data path or an engine error, is
handed to it as an argument rather than as the format, so a `%` or `$` in that text is written as is.

The level functions only read the instance's state, so a decision made on a q secondary thread logs
normally. Changing the level or the sinks assigns globals, so do that on the main thread.

## Environment variables

`KX_OPA_DENY_ON_ERROR` is the only one the q wrapper reads — see [above](#ok-versus-allow). It's
read once, when the module loads, and compared case-insensitively. Unset, or any value other than
`false` (`FALSE` and `False` count as `false`), keeps `allow[]` failing closed: an engine error
reads as `0b`. Set to `false`, `allow[]` signals on an engine error instead. It never answers `1b`
on one. `kx.opa.auth` doesn't read this variable; its own `denyOnError` config key governs it.

`GODEBUG=asyncpreemptoff=1` isn't read by this module — it's a Go runtime setting the *process*
needs once the native library is loaded, covered in [`install.md`](../install.md#each-new-session).

## Data lifecycle

Policy rules are immutable in-process: nothing in this surface mutates a rule. `init` builds the first
registry and `reload` replaces it from bundles on disk, re-preparing from scratch.
Data is different — `setData[path; doc]` replaces one subtree, and every query already prepared
against the store sees the new data on its very next `decide`, with no re-preparation needed. All
three lifecycle mutations are local-only, for the reason given [above](#verbs).

## The audit record

`onDecision`'s callback receives exactly what this module can know about one call, independent
of any seam sitting on top of it:

```q
`ts`query`input`ok`allow`value`error`data_version`latency_us`verb
```

`verb` is `` `decide `` (for `allow` too), `` `query `` or `` `partial ``. For `query` and `partial`,
which don't decide anything, `allow` is `(::)`. `value` is the call's value, or for `partial` the
residual. `error` is `""` on success, and `data_version` is the data the call was answered against.

`kx.opa.auth`, the optional seam provider, captures this metadata during a seam call and emits its
own record only after the final authorization answer is known; it also widens direct-core records
that have no seam phase. See [`auth/reference.md`](../auth/reference.md) if you're using it.

## The native binding and the seam provider

Two things live one layer away from this surface, each with its own reference document:

- **The C ABI** — the envelope every native entry point takes and returns, the same error taxonomy
  from the Go side down, and the build itself — is [`../native/README.md`](../../native/README.md).
- **`kx.opa.auth`** — the optional policy provider that plugs this module into `kx.auth`'s decision
  seam — is [`auth/reference.md`](../auth/reference.md). Skip it entirely if you're calling
  `kx.opa.core` directly with no seam in the picture.

## Further reading

A Rego query is a dotted path into a `data` document that OPA's evaluator resolves — the
[policy language guide](https://www.openpolicyagent.org/docs/policy-language) is the place to see
what that actually means. `partial` builds on OPA's own
[data filtering](https://www.openpolicyagent.org/docs/filtering) and
[partial evaluation](https://www.openpolicyagent.org/docs/filtering/partial-evaluation) machinery.
