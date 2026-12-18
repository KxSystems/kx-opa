# `kx.entitlements.bloomberg` — Bloomberg B-PIPE entitlements, in Rego, over the live FH document

Bloomberg entitles **EIDs** to **users**. The KX B-PIPE feed handler publishes that state as one
table and keeps it current; this pack decides against it, in-process, and hands the seam a
**narrowing** rather than a bare yes/no.

| | Bloomberg / the FH | Here |
|---|---|---|
| the entitlement state | `USERSENTITLEMENTS` (`userID`, `IP`, `valid`, `received`, `permissionedEIDs`) | [`data.json`](data.json) at `data.kx.entitlements.bloomberg.users`, keyed by the KDB-X subject |
| who publishes it | the FH's EMRS component, on every change | the feed handler integration → `.kx.opa.core.setData`, on the FH's update callback |
| the check | `Identity.hasEntitlements(service, eids)` | [`policy.rego`](policy.rego) — `has_entitlements` / `allow` |
| the diagnostic | `Identity.getFailedEntitlements()` | `failed_entitlements` |
| — | *(nothing: BLPAPI answers a boolean)* | `decision` — the seam's `{allow, obligations, needs, reasons}` envelope |

## The model

The FH's snapshot carries no service column, so this pack does not gate on service — a host that
provisions services separately gates the *call* (its own `//blp/…` subscription fails), not the row.
What is implemented is the simplest faithful model of the FH's shape:

> **allowed iff `valid` ∧ the requested EID(s) ⊆ `permissionedEIDs`**

**`valid` is a gate in its own right**, and it is not implied by a non-empty EID set — the FH
publishes rows carrying EIDs *and* `valid: false` while a user's entitlements are being re-checked
(`\\KX\USER5` in the fixture). Every decision rule conjoins it.

**`IP` is carried and referenced by no rule.** It travels so an audit record can name the address the
entitlement was issued against, and never enters a decision — a test flips `IP` on every user and
asserts the decision stays byte-identical, so a future rule cannot quietly start reading it.

The input shape `{user_id, requested_eids}` is answered directly, with any `service` field ignored.

**The requested EIDs must be a list.** A request whose `requested_eids` (or `ctx.eids`) is present and is
not an array (an atom, a string, `null`, a boolean or an object) is refused, whatever the subject's
entitlements. Without this, a non-list would be read as an empty set and pass the all-must-hold test
vacuously. An empty list is a valid request and is still allowed. A missing field keeps its behaviour.

## Two shapes, one rule set

A per-request boolean check and the seam's narrowing never diverge, because both are computed from
the same helpers (`granted_eids`, `requested_eids`, `permitted_eid_list`).

**(a) The per-request gate** — `allow`, `has_entitlements`, `failed_entitlements`. BLPAPI-faithful:
`hasEntitlements` is **all-must-hold**, so a partially entitled request is a boolean deny and
`failed_entitlements` names what was missing.

**(b) The seam's narrowing** — `decision`, the envelope that `.kx.opa.auth.policy` installs. The
*same* set arithmetic, delivered as an obligation rather than as a refusal: `allow` is the
subject-level question (known ∧ valid) and the declared `eids` axis comes back narrowed to the
permissioned subset — keep rows whose EID ∈ the subject's set ∧ `valid`, delivered as a narrowing.

The two never disagree about a row: an empty narrowing is "allowed, nothing" (zero rows), so the
difference is only whether a *partial* answer is a deny or a subset.

### The axes

| Axis | Narrowed to | Needs |
|---|---|---|
| `eids` (long list) | the requested EIDs that are in `permissionedEIDs`, in the caller's declared order | — |
| *(not declared)* | — | `eids` — otherwise a vacuously empty request would be an unconditional allow, a silent fail-open |

**Only a strict subset is an obligation.** A request the subject is fully entitled to carries none at
all, so `.kx.auth.allows` ("allowed **and** no obligations") stays usable — the same convention
applies to every axis this pack narrows.

**`needs` is how the pack asks rather than narrows.** A policy narrows only a *declared* axis, or
refuses; `kx.opa.auth` turns a `needs` into the named refusal *"declare eids to receive a
narrowing"*, which makes declaring more context monotone — it can only unlock a narrowing, never
lose one.

### The resource, and what this pack does *not* decide

`input.resources` is whatever the host's `resourceMap` produced — a data root or table, e.g.
`data.quotes` under the default dotted map. **No rule decides on the resource identity**: Bloomberg's
snapshot says nothing about tables, the subject's EID set is the whole entitlement, and which roots a
subject may touch at all is a separate capability layer's question — this pack only narrows.

### Host table contract

The canonical row-filtering integration assumes that every protected row carries **one Bloomberg
EID** — the FH's own delivery shape (`EID_DATA`/`eidData`, checked via `hasEntitlements`) — in a long
column named `eid` by default. The policy does not inspect the table or infer that label: the host
must maintain the row-to-EID association and declare the requested EIDs to `scope`. It must use that
same requested set in its own query predicate, then apply the returned `eids` obligation to the `eid`
column with `apply.list`. Unlabelled rows or a declaration that does not describe the rows selected by
the query are outside this example's security contract.

`tools/bpipe/bpipe.q`'s `applyEids[o;t]` is a documented convenience over the general applier, fixed
to the default `eid` column; a host whose table uses a different column calls
`.kx.opa.auth.apply.list[`eids; o; t; `myCol]` directly, with its own column name — there is no `cfg`
key for this, since the column name is a host-side detail and never a policy input.

## The data document

```json
"users": {
  "alice": {
    "userID": "\\\\KX\\USER1",
    "permissionedEIDs": [14005, 14006, 39491, 39492, 70123],
    "valid": true,
    "IP": "172.17.0.6",
    "received": "2026-09-08T10:33:33.344901880Z"
  }
}
```

Keyed by the **KDB-X subject** (`input.subject.sub`), not by the Bloomberg `userID` — the host applies
its own `sub → userID` map on the way in, so the pack does one hash lookup and never scans. The
`userID` rides along for audit and for the refusal reason.

**`data.json` is generated — do not hand-edit it.** What is committed is only the last-known-good
starting point: a running host replaces the `users` subtree with `.kx.opa.core.setData` on every FH
update.

## Rule names and the data path

A rule may not share a data path with the base document. This package mounts at
`data.kx.entitlements.bloomberg`, where the document already keeps `users`, so no rule may take that
name — OPA rejects a colliding rule (*"conflicting rule for data path"*). The `.manifest` declares
both this package's root and its test package's, so the pack's declared roots stay disjoint.

## Tests

```
opa test --bundle public/policies/bloomberg     # 24/24 -- the rules, both shapes, and the IP invariant
```
