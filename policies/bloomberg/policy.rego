package kx.entitlements.bloomberg

# Bloomberg B-PIPE input-side entitlement policy, over the LIVE
# `USERSENTITLEMENTS` document the standalone B-PIPE feed handler publishes.
#
# ============================================================================
# THE MODEL
# ============================================================================
# The pack is keyed on the ONE table a real deployment actually has — the FH's
# `USERSENTITLEMENTS` snapshot, re-keyed and pushed through `.kx.opa.core.setData`
# on the FH's update callback:
#
#   data.kx.entitlements.bloomberg.users[<subject>] = {
#     "userID":           "\\KX\\USER1",   # Bloomberg's EMRS id, carried for audit
#     "permissionedEIDs": [14005, ...],    # the EIDs Bloomberg has entitled
#     "valid":            true,            # the FH's own validity flag
#     "IP":               "172.17.0.6",    # CARRIED, NEVER DECIDED ON (below)
#     "received":         "2026-09-08T10:33:33.344901880Z"
#   }
#
# Three properties of this model:
#
# 1. THERE IS NO SERVICE GATE. The FH's snapshot has no service column, so
#    this pack does not decide against one. A host that really does provision
#    services separately gates the CALL (its own `//blp/...` subscription is
#    what fails), not the row. The simplest faithful model of the FH's shape
#    is what is implemented here:
#
#        allowed  iff  `valid`  ∧  the requested EID(s) ⊆ `permissionedEIDs`
#
# 2. `valid` IS A GATE IN ITS OWN RIGHT, and it is not implied by the EID set.
#    A row can carry EIDs *and* `valid: false` (the FH publishes exactly that
#    while a user's entitlements are being re-checked) — see `\\KX\USER5` in
#    the fixture. Every decision rule here conjoins it.
#
# 3. `IP` IS CARRIED AND REFERENCED BY NO RULE. It travels so an audit record
#    can name the address the entitlement was issued against, and never
#    decides anything. `test_ip_is_carried_but_never_decided_on` flips `IP`
#    on every user and asserts the decision is byte-identical.
#
# ============================================================================
# TWO SHAPES, ONE RULE SET
# ============================================================================
# Both shapes below are computed from the same three helpers (`granted_eids`,
# `requested_eids`, `permitted_eid_list`), so they never disagree about a row.
#
# (a) THE PER-REQUEST GATE — `allow`, `has_entitlements`, `failed_entitlements`.
#     BLPAPI-faithful: `hasEntitlements` is ALL-must-hold, so a partially
#     entitled request is a boolean deny and `failed_entitlements` names what
#     was missing. The input shape `{user_id, requested_eids}` is answered
#     directly, alongside the seam's own shape.
#
# (b) THE SEAM'S NARROWING — `decision`, the `{allow, obligations, needs,
#     reasons}` envelope that `.kx.opa.auth.policy` installs. Here the same
#     set arithmetic is delivered as an OBLIGATION rather than as a refusal:
#     `allow` is the subject-level question (known ∧ valid) and the declared
#     `eids` axis comes back narrowed to the permissioned subset — keep rows
#     whose EID ∈ the subject's set ∧ `valid`, delivered as a
#     narrowing. An empty narrowing is "allowed, nothing" (zero rows), so
#     nothing is widened by the difference: the two shapes agree on every
#     row, they disagree only on whether a partial answer is a deny or a
#     subset.
#
# THE RESOURCE. `input.resources` is whatever the host's `resourceMap` produced
# — a data root or table, e.g. `data.trades` under the default dotted map. The
# B-PIPE snapshot says nothing about tables, so no rule here decides on the
# resource identity: the subject's EID set is the whole entitlement, and a
# separate capability layer decides which roots the subject may touch at
# all -- this pack only narrows what capability already grants.
#
# A RULE MAY NOT SHARE A DATA PATH WITH THE BASE DOCUMENT: this package mounts
# at data.kx.entitlements.bloomberg, where the document already keeps `users`,
# so nothing here may take that name (OPA rejects a colliding rule:
# "conflicting rule for data path").

import rego.v1

# ----------------------------------------------------------------------------
# the subject — one lookup, keyed by what the document is keyed by
# ----------------------------------------------------------------------------
# The host keys the document by the KDB-X `sub` (applying its own
# sub → userID map on the way in), so the pack does one hash lookup and never
# scans. `input.user_id` is the per-request shape, kept as a fallback.
subject_key := object.get(input, ["subject", "sub"], object.get(input, "user_id", ""))

record := data.kx.entitlements.bloomberg.users[subject_key]

default subject_known := false

subject_known if record

default subject_valid := false

subject_valid if record.valid == true

# `object.get` with a path keeps these TOTAL: an unknown subject yields the
# empty set rather than an undefined rule, so `default ... := false` on the
# decision rules is what actually denies, and a missing user can never make a
# decision rule undefined in a way the envelope would have to guess about.
granted_eids := {eid |
	some eid in object.get(data.kx.entitlements.bloomberg.users, [subject_key, "permissionedEIDs"], [])
}

# The EIDs this request touches. The seam declares them on the `eids` ctx axis;
# the per-request shape puts them at the top level.
requested_eid_list := object.get(input, ["ctx", "eids"], object.get(input, "requested_eids", []))

requested_eids := {eid | some eid in requested_eid_list}

# A REQUEST MUST CARRY A LIST. `some eid in <scalar|string|null>` yields no
# elements, so `requested_eids` would be the empty set and the subset test below
# would pass vacuously: a malformed `requested_eids: 14005` (or "14005", or null)
# would otherwise allow every entitled subject. An empty list is still a valid
# request (the all-must-hold test over nothing); anything that is not an array is
# refused, fail-closed.
default request_well_formed := false

request_well_formed if is_array(requested_eid_list)

# ----------------------------------------------------------------------------
# (a) the per-request gate — BLPAPI's hasEntitlements, all-must-hold
# ----------------------------------------------------------------------------
# `count(... - ...) == 0` is the idiomatic subset spelling, chosen because
# both the .NET (3.23) and Python (3.20) Identity docs agree the API returns
# true only when EVERY requested EID is present.
default has_entitlements := false

has_entitlements if {
	request_well_formed
	count(requested_eids - granted_eids) == 0
}

default allow := false

allow if {
	subject_valid
	has_entitlements
}

# Mirrors blpapi.Identity.getFailedEntitlements — diagnostic, not a decision.
failed_entitlements := requested_eids - granted_eids

# The other half of the same difference, and the whole of the narrowing.
permitted_eids := requested_eids & granted_eids

# ----------------------------------------------------------------------------
# (b) the seam's envelope
# ----------------------------------------------------------------------------
# `allow` here is the SUBJECT-level question, because the axis narrowings answer
# the row-level one. A subject the snapshot does not name, or one the FH has
# marked invalid, is a flat refusal with its reason.
default scope_allow := false

scope_allow if {
	subject_known
	subject_valid
	request_well_formed
}

default eids_declared := false

eids_declared if input.ctx.eids

# ORDER FOLLOWS THE CALLER'S DECLARATION, so the answer is visibly a subset of
# what came in — and `kx.opa.auth` additionally intersects with the declared
# value, so a bug here cannot widen it.
permitted_eid_list := [eid |
	some eid in requested_eid_list
	eid in granted_eids
]

# Both guarded by `scope_allow`, so a REFUSAL carries no obligations at all. The
# seam discards them on a refusal anyway (`kx.opa.auth` answers an empty set), but
# an envelope that offered a narrowing beside `allow: false` would be a decision
# that reads two ways, and `explain` shows it to an operator verbatim. `default`
# rather than a `not …` second body: two undefined bodies would make `obligations`
# undefined, which the envelope check would have to refuse.
# AND ONLY A STRICT SUBSET IS AN OBLIGATION. A request the subject is fully entitled to carries none
# at all -- an obligation is a narrowing, and an axis handed back unchanged is a narrowing of nothing
# that `kx.auth.allows` would nonetheless read as "allowed, with conditions". The same convention
# applies to every axis the seam narrows, window axes included: a request already inside the entitled
# window and narrowed anyway is a bug. `permitted != requested` is the strict-subset test here,
# because the permitted list is built by filtering the requested one in place, so it can only be
# equal or shorter.
default eids_obl := {}

eids_obl := {"eids": permitted_eid_list} if {
	scope_allow
	eids_declared
	permitted_eid_list != requested_eid_list
}

obligations := eids_obl

# ----------------------------------------------------------------------------
# needs — "declare this axis and I can narrow it"
# ----------------------------------------------------------------------------
# The seam's rule is that a policy narrows only a DECLARED axis, or refuses.
# `needs` is how a pack asks for the declaration instead,
# and `kx.opa.auth` turns it into the named refusal "declare eids to receive a
# narrowing". Both branches are fail-closed: without a narrowable axis this pack
# would otherwise answer an unconditional allow on a vacuously empty request,
# which is a silent fail-open — the whole point of the ask.
needs contains "eids" if {
	scope_allow
	not eids_declared
}

# ----------------------------------------------------------------------------
# reasons
# ----------------------------------------------------------------------------
reasons contains sprintf("subject %v is not in the B-PIPE USERSENTITLEMENTS snapshot", [subject_key]) if {
	not subject_known
}

reasons contains sprintf(
	"B-PIPE entitlements are not valid for %v (userID %v) as of %v",
	[subject_key, record.userID, record.received],
) if {
	subject_known
	not subject_valid
}

reasons contains sprintf("eids narrowed to the permissioned subset %v", [permitted_eid_list]) if {
	scope_allow
	eids_declared
}

reasons contains sprintf("failed_entitlements %v", [sort(failed_entitlements)]) if {
	scope_allow
	eids_declared
	count(failed_entitlements) > 0
}

reasons contains "requested eids must be a list" if {
	subject_known
	subject_valid
	not request_well_formed
}

reasons contains "declare eids to receive a narrowing" if {
	scope_allow
	not eids_declared
}

# ----------------------------------------------------------------------------
# the decision envelope — THIS is the rule the seam installs
# ----------------------------------------------------------------------------
decision := {
	"allow": scope_allow,
	"obligations": obligations,
	"needs": needs,
	"reasons": reasons,
}
