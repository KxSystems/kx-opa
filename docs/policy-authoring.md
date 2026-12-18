# Writing a policy pack

This is the document for someone who has `kx.opa` running — see [`install.md`](install.md) if you
don't yet — and now wants to write or read the Rego a pack is made of. It assumes no prior exposure
to Rego or OPA at all, and links out to the real OPA documentation at every concept rather than
re-explaining what's already explained well elsewhere.

## Rego, for a q reader

Rego is a query language, and the thing it queries is one big nested document called `data`. A pack
is a text file full of **rules**, and each rule adds one more named value into that document.

```rego
package kx.entitlements.bloomberg

default allow := false

allow if {
	subject_valid
	has_entitlements
}
```

Two rules here. `subject_valid` and `has_entitlements` are referenced but not shown — they're rules
too, defined elsewhere in the same file, each contributing their own named value. `allow` becomes
`data.kx.entitlements.bloomberg.allow` — the
[package](https://www.openpolicyagent.org/docs/policy-language#packages) declaration at the top sets
where in `data` this file's rules live, the same way a q namespace sets where a function's name
resolves.

`default allow := false` and `allow if { ... }` are two definitions of the same rule. The
[`default` keyword](https://www.openpolicyagent.org/docs/policy-language#default-keyword) says what
`allow` is worth if nothing else fires; the `if` body is a set of conditions that, if every one holds,
makes `allow` true instead. `allow` here evaluates to true only when both `subject_valid` and
`has_entitlements` are themselves true — a rule body's conditions are ANDed together by writing them
one after another, no explicit `and` required.

**Undefined is not false**, and this is the trap worth knowing before anything else. A rule with no
matching body and no `default` doesn't evaluate to false — it evaluates to *nothing at all*, which
propagates: anything that references it becomes undefined too. `default allow := false` exists
precisely to close that hole, which is why it's a convention this repo enforces on every decision
rule rather than a style preference. Skip it, and a subject the pack has simply never heard of makes
`allow` undefined instead of denied — a decision that looks like nothing happened rather than one
that looks like a refusal.

A handful of other building blocks come up constantly in a real pack:

**[Sets](https://www.openpolicyagent.org/docs/policy-language#sets)** are Rego's native collection —
unordered, deduplicated — built with
[comprehensions](https://www.openpolicyagent.org/docs/policy-language#comprehensions):

```rego
granted_eids := {eid | some eid in permissioned_eid_list}
```

reads as "the set of every `eid` such that `eid` is in `permissioned_eid_list`" — a comprehension
over an undefined collection is the *empty* set, not undefined, which is what keeps rules like this
one total even for input the pack has no data for.

**[`contains`](https://www.openpolicyagent.org/docs/policy-language#contains-keyword)** builds a
different kind of set, one rule contributing one element at a time:

```rego
needs contains "eids" if {
	not eids_declared
}
```

every body across every `needs contains ...` rule in the file that holds adds its value to the same
set. It's how one pack can name several distinct reasons a narrowing wasn't possible, each from its
own rule, without merging them by hand.

**[Negation](https://www.openpolicyagent.org/docs/policy-language#negation)** — `not
eids_declared` above — asks whether a rule is *not* true, which for an undefined rule is true. Rego
also has [`some`](https://www.openpolicyagent.org/docs/policy-language#some-keyword) for "there
exists" and [`every`](https://www.openpolicyagent.org/docs/policy-language#every-keyword) for "for
all", both usually seen inside a comprehension rather than standing alone.

None of this is exhaustive — the [policy language
guide](https://www.openpolicyagent.org/docs/policy-language) covers the rest, and the
[policy reference](https://www.openpolicyagent.org/docs/policy-reference) is the page to search when
a specific keyword or built-in function needs its exact behaviour rather than an introduction.

## What `kx.opa.core` asks a pack for

From the q side, none of the above is visible directly — `decide[query; input]` sends a q dict as
`input` and asks for one dotted path, and gets back `` `ok`allow`value`error ``. `query` is that
path: `"data.kx.entitlements.bloomberg.decision"` asks Rego to resolve `data`, then `kx`, then
`entitlements`, then `bloomberg`, then `decision` — exactly the nested-document walk a package
declaration sets up. `allow` in the returned envelope is that rule's own truth value, with undefined
folded to false at the boundary — which is the other reason `default <rule> := false` matters: it's
what makes a pack's own notion of undefined line up with what the q caller sees.

## The pack layout

A pack is a directory, and every pack in this repo has the same four things in it. Using
[`policies/bloomberg/`](../policies/bloomberg) as the concrete example:

```
policy.rego           the rules
bloomberg_test.rego    a _test.rego beside every .rego, same package convention
data.json              the base data document
.manifest              declares the bundle's data roots
```

[`.manifest`](../policies/bloomberg/.manifest) for this pack:

```json
{
  "revision": "kx-opa-bloomberg-0.1.0",
  "roots": [
    "kx/entitlements/bloomberg",
    "kx/entitlements/bloomberg_test"
  ]
}
```

Two roots, one for the pack's own package and one for its test package — kept separate so the test
file's data doesn't collide with the base document's, and both declared so OPA knows this bundle
owns that whole slice of `data` and nothing outside it.

## Bundles and data roots

Every pack in this repo is loaded as its own OPA **bundle** — a directory carrying a `.manifest`, per
the [bundles documentation](https://www.openpolicyagent.org/docs/management-bundles). The manifest's
`roots` list is what makes a bundle's data ownership explicit rather than implicit, and it's not just
bookkeeping: **bundle activation erases the data under a manifest's declared roots before writing
it.** That's why every configured query goes against one shared store rather than a store per query —
loading a bundle per query, or lazily, would silently undo any `setData` call a host had already made
against that same root. One store, prepared once, is what lets `setData` and a prepared `decide`
coexist safely.

A rule inside a pack also can't take a data path the base document already uses — if `data.json` at
this pack's root already keeps a `users` key, no rule in `policy.rego` may define a `users` rule of
its own; OPA rejects that outright as a "conflicting rule for data path."

## The `decision` rule contract

Every pack the seam calls answers one entry rule, `decision`, shaped `{allow, obligations, needs,
reasons}`. `allow` is the subject-level question — is this caller known and in good standing at all —
and `obligations` is where a pack narrows *what* that caller may see, rather than just answering yes
or no to the whole request.

Two rules on `obligations` matter more than they might look at first:

**Only a strict subset is an obligation.** A caller who's fully entitled to everything they asked for
gets back no obligation at all for that axis — an obligation, by definition, is a narrowing, and an
axis handed back unchanged isn't one.

**A pack narrows a declared axis, or it refuses — it never widens one, and it never narrows an axis
the caller didn't declare.** `needs` is the pack's way of asking for a declaration instead of
guessing at one: `needs contains "eids"` says "declare the `eids` axis and I can narrow it," which
keeps declaring more context a caller can only benefit from, never something that can cost them a
narrowing they'd already have. Both properties are enforced by the pack's own rules — `needs` fires
exactly when neither axis is declared, closing off the alternative where a vacuously empty request
would otherwise read as an unconditional allow.

Reading [`policy.rego`](../policies/bloomberg/policy.rego) end to end with those two rules in mind is
worth doing once — every `default ..._obl := {}` paired with a conditional body that only fires on a
genuine strict subset is the same pattern applied to a different axis.

## Data versus policy

Rules are immutable once a pack is loaded — nothing in `kx.opa.core`'s surface mutates a rule, and
`reload` is the only way to change what's running, by loading fresh from disk and re-preparing from
scratch. Data is not immutable: `setData` replaces one subtree and is visible on the very next
decision, no re-preparation needed. It's also local-only and root-restricted — see
[`core/reference.md`](core/reference.md#data-lifecycle) for the full contract.

A pack's `data.json` is usually a checked-in *starting point*, not the live document — the Bloomberg
pack's own comment says as much: it's generated, and a running host replaces its `users` subtree on
every upstream update rather than having anyone hand-edit the file. Keying that document by the
caller's own subject, rather than by whatever identifier the upstream system happens to use, is what
turns a decision into a single hash lookup instead of a scan across every known user.

## Testing

```
opa test --bundle policies/bloomberg
```

`--bundle` matters — plain `opa test policies/` used to work, back when a single flat directory held
every pack, but doesn't any more now that each pack owns its own manifest: OPA only honours a nested
manifest when it's explicitly told it's looking at a bundle. `--bundle` per pack, or the Makefile
target that runs it for you, are the two supported routes.

Test files follow OPA's own [testing conventions](https://www.openpolicyagent.org/docs/policy-testing):
a `test_` prefix names a test rule, and `_test.rego` names the file it lives in, conventionally in a
package suffixed `_test` of its own. A pack test asserts against the pack's rules the same way any
other Rego expression would — call the rule with a given `input`, and check what comes back.

## Partial evaluation

`partial[query; unknowns; input]` asks OPA to evaluate as far as it can *without* knowing everything
— the paths named in `unknowns` are treated as not-yet-determined, and what comes back is whatever
conditions still have to hold once everything else has been resolved. That residual is the basis for
policy/schema-specific translators that can turn it into a q predicate or another enforcement form,
and for OPA's own [data filtering](https://www.openpolicyagent.org/docs/filtering) use case more generally —
[partial evaluation](https://www.openpolicyagent.org/docs/filtering/partial-evaluation) is the
detailed treatment, and [policy performance](https://www.openpolicyagent.org/docs/policy-performance)
covers how much of a rule OPA can resolve statically before a query is even run.

Writing a rule so it partially evaluates cleanly is mostly about keeping the parts that depend on an
unknown separate from the parts that don't — a rule that mixes both in one body forces OPA to leave
more of it as residual than a rule that keeps them apart would.

## The worked example

[`../policies/bloomberg/README.md`](../policies/bloomberg/README.md) is the pack's own account of
itself — the entitlement model in Bloomberg's own terms, and how it maps onto the rules. The
[Bloomberg use-case explainer](explainers/bloomberg.html) goes further still: the same model, a hand-
drawn decision flow, and a real request walked end to end from the input JSON through to the rows a
caller actually gets back.

## Further reading

| Concept | OPA documentation |
|---|---|
| The Rego language, start to finish | [policy-language](https://www.openpolicyagent.org/docs/policy-language) |
| Authoritative language reference | [policy-reference](https://www.openpolicyagent.org/docs/policy-reference) |
| Built-in functions | [policy-reference/builtins](https://www.openpolicyagent.org/docs/policy-reference/builtins) |
| One keyword at a time, with examples | [policy-reference/keywords/if](https://www.openpolicyagent.org/docs/policy-reference/keywords/if) and its siblings (`contains`, `default`, `some`, `every`, `not`, `import`, `logical`) |
| Why a policy language at all | [philosophy](https://www.openpolicyagent.org/docs/philosophy) |
| `opa test`, and the `test_`/`_test.rego` convention | [policy-testing](https://www.openpolicyagent.org/docs/policy-testing) |
| Bundles, `.manifest`, and `roots` | [management-bundles](https://www.openpolicyagent.org/docs/management-bundles) |
| Data filtering, and partial evaluation underneath it | [filtering](https://www.openpolicyagent.org/docs/filtering), [filtering/partial-evaluation](https://www.openpolicyagent.org/docs/filtering/partial-evaluation) |
| Common errors, once you're past the basics | [errors](https://www.openpolicyagent.org/docs/errors) |
| The `opa` CLI itself | [cli](https://www.openpolicyagent.org/docs/cli) |
| A browser sandbox for trying a rule out | [play.openpolicyagent.org](https://play.openpolicyagent.org/) |
| The Go API the native layer wraps | [pkg.go.dev/.../opa/rego](https://pkg.go.dev/github.com/open-policy-agent/opa/rego) |
