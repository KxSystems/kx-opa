package kx.entitlements.bloomberg_test

# Tests for the Bloomberg B-PIPE input-side entitlement policy, re-keyed onto
# the feed handler's `USERSENTITLEMENTS` shape. Worked example: EID 14005 =
# NASDAQ Level 1 (cited from Bloomberg fact sheets).
#
# The package stays `kx.entitlements.bloomberg_test` so the pack's `.manifest`
# declares its own roots, disjoint from the base package's.
#
# Test-fixture shape: OPA 1.x is conservative about `with data as <expr>` —
# replacing the whole `data` document flags every test rule as a potential
# recursion source through the `data` graph. Each `with` is therefore scoped to
# the exact sub-tree the policy reads (`…bloomberg.users`), which is unambiguous
# and recursion-free. A handful of tests deliberately use NO `with` at all: they
# read the SHIPPED data.json directly, so the pack and its data document cannot
# drift apart silently.

import rego.v1

import data.kx.entitlements.bloomberg

# ----------------------------------------------------------------------------
# fixtures
# ----------------------------------------------------------------------------
# The FH's snapshot, re-keyed by `.bpipe.toDoc`: keyed by the KDB-X subject,
# carrying the Bloomberg userID, the permissioned EID set, the validity flag, and
# `IP`/`received` for audit.
users := {
	"alice": {
		"userID": "\\\\KX\\USER1",
		"permissionedEIDs": [14005, 14006, 39491, 39492, 70123],
		"valid": true,
		"IP": "172.17.0.6",
		"received": "2026-09-08T10:33:33.344901880Z",
	},
	"bob": {
		"userID": "\\\\KX\\USER2",
		"permissionedEIDs": [14005, 39491, 70123],
		"valid": true,
		"IP": "172.17.0.5",
		"received": "2026-09-08T10:33:33.344901880Z",
	},
	"carol": {
		"userID": "\\\\KX\\USER3",
		"permissionedEIDs": [],
		"valid": false,
		"IP": "172.17.0.4",
		"received": "2026-09-08T10:33:33.344901880Z",
	},
	# The load-bearing case: EIDs held AND `valid: false`. The FH publishes
	# exactly this while a user's entitlements are being re-checked, so `valid`
	# is not implied by a non-empty EID set.
	"erin": {
		"userID": "\\\\KX\\USER5",
		"permissionedEIDs": [14005, 14006, 39491],
		"valid": false,
		"IP": "172.17.0.3",
		"received": "2026-09-08T10:33:33.344901880Z",
	},
	"agent_research_001": {
		"userID": "\\\\KX\\AGENT1",
		"permissionedEIDs": [14005],
		"valid": true,
		"IP": "10.20.30.40",
		"received": "2026-09-08T10:33:33.344901880Z",
	},
}

# The seam's input: promoted subject, action, the mapped resources, and the
# DECLARED context axes.
scope_input(sub, ctx) := {
	"subject": {"sub": sub, "groups": ["traders"]},
	"action": "read",
	"resources": [{"id": "data.trades", "kind": "data", "path": ["trades"]}],
	"ctx": ctx,
	"env": {"now": "2026-09-08T14:00:00.000000000Z"},
}

# ----------------------------------------------------------------------------
# (a) the per-request gate — BLPAPI's hasEntitlements, all-must-hold
# ----------------------------------------------------------------------------

test_has_entitlements_allow_when_user_holds_eid_14005_nasdaq_level1 if {
	bloomberg.has_entitlements with input as {"user_id": "alice", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as users
}

test_has_entitlements_deny_when_any_requested_eid_missing if {
	# Alice holds 14005 and 39491 but not 55001; hasEntitlements is
	# ALL-must-hold, so the partial overlap denies — mirrors
	# blpapi.Identity.hasEntitlements, which returns true only when every
	# requested EID is present.
	not bloomberg.has_entitlements with input as {"user_id": "alice", "requested_eids": [14005, 39491, 55001]}
		with data.kx.entitlements.bloomberg.users as users
}

test_has_entitlements_allow_when_requested_eids_empty if {
	# Vacuous case: the empty request is a subset of any granted set. The SEAM
	# path deliberately does NOT rely on it (see
	# test_decision_asks_for_eids_when_no_axis_is_declared).
	bloomberg.has_entitlements with input as {"user_id": "carol", "requested_eids": []}
		with data.kx.entitlements.bloomberg.users as users
}

test_allow_when_valid_and_every_requested_eid_is_permissioned if {
	bloomberg.allow with input as {"user_id": "alice", "requested_eids": [14005, 14006]}
		with data.kx.entitlements.bloomberg.users as users
}

test_allow_for_workload_identity_with_eid_14005 if {
	# A workload (agent) identity is a Bloomberg subject in its own right; the
	# document does not distinguish it, which is the point.
	bloomberg.allow with input as {"user_id": "agent_research_001", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as users
}

test_allow_requires_valid_even_when_every_eid_is_held if {
	# erin holds 14005/14006/39491 and asks only for 14005, so the EID half
	# passes — and `valid: false` denies anyway.
	bloomberg.has_entitlements with input as {"user_id": "erin", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as users

	not bloomberg.allow with input as {"user_id": "erin", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as users
}

test_valid_must_be_exactly_true_not_merely_truthy if {
	# `valid == true`, not `valid`: a document whose flag arrived as a string
	# (a hand-edited fixture, a JSON coercion upstream) must not entitle.
	not bloomberg.allow with input as {"user_id": "mallory", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as {"mallory": {
			"userID": "\\\\KX\\USERX",
			"permissionedEIDs": [14005],
			"valid": "yes",
			"IP": "10.0.0.1",
			"received": "2026-09-08T10:33:33.344901880Z",
		}}
}

test_allow_denies_an_unknown_subject if {
	not bloomberg.allow with input as {"user_id": "no_such_user", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as users
}

test_failed_entitlements_lists_missing_eids if {
	missing := bloomberg.failed_entitlements with input as {"user_id": "bob", "requested_eids": [14005, 14006, 55001]}
		with data.kx.entitlements.bloomberg.users as users
	missing == {14006, 55001}
}

test_failed_entitlements_empty_when_all_held if {
	missing := bloomberg.failed_entitlements with input as {"user_id": "alice", "requested_eids": [14005, 14006]}
		with data.kx.entitlements.bloomberg.users as users
	count(missing) == 0
}

test_permitted_eids_is_the_intersection if {
	got := bloomberg.permitted_eids with input as {"user_id": "bob", "requested_eids": [14005, 14006, 39491]}
		with data.kx.entitlements.bloomberg.users as users
	got == {14005, 39491}
}

test_per_request_shape_still_answers_off_the_shipped_document if {
	# A caller may still drive the pack with `{user_id, requested_eids}` (and
	# a `service` field this pack ignores — see property 1 above). No `with`:
	# the shipped data.json.
	bloomberg.allow with input as {
		"user_id": "alice",
		"service": "//blp/mktdata",
		"requested_eids": [14005, 14006],
	}

	not bloomberg.allow with input as {
		"user_id": "agent_research_001",
		"service": "//blp/mktdata",
		"requested_eids": [14005, 14006],
	}

	missing := bloomberg.failed_entitlements with input as {
		"user_id": "agent_research_001",
		"service": "//blp/mktdata",
		"requested_eids": [14005, 14006],
	}
	missing == {14006}
}

test_the_shipped_document_keys_an_unmapped_user_by_its_bloomberg_userid if {
	# `.bpipe.subjectMap` names no `sub` for `\\KX\USER6`, so the row falls back
	# to being keyed by the Bloomberg userID itself — a partial map is legal and
	# the unmapped rows are still carried.
	d := bloomberg.decision with input as scope_input("\\\\KX\\USER6", {"eids": [39491, 14005]})
	d.allow == true
	d.obligations.eids == [39491]
}

# ----------------------------------------------------------------------------
# (b) the seam's envelope — {allow, obligations, needs, reasons}
# ----------------------------------------------------------------------------

test_decision_allows_a_valid_known_subject_and_narrows_eids if {
	d := bloomberg.decision with input as scope_input("bob", {"eids": [14005, 14006, 39491, 55001]})
		with data.kx.entitlements.bloomberg.users as users
	d.allow == true
	d.obligations.eids == [14005, 39491]
	count(d.needs) == 0
}

test_decision_narrowing_keeps_the_callers_declared_order if {
	# So the answer is visibly a subset of what came in; `kx.opa.auth` then
	# intersects with the declared value, so a bug here cannot widen.
	d := bloomberg.decision with input as scope_input("alice", {"eids": [70123, 14005, 55001, 39492]})
		with data.kx.entitlements.bloomberg.users as users
	d.obligations.eids == [70123, 14005, 39492]
}

test_a_fully_entitled_request_carries_no_obligation_at_all if {
	# An axis handed back unchanged is a narrowing of nothing, and `kx.auth.allows`
	# ("allowed AND no obligations") would still read it as conditional. Only a
	# STRICT subset is an obligation.
	d := bloomberg.decision with input as scope_input("alice", {"eids": [14005, 14006, 39491]})
		with data.kx.entitlements.bloomberg.users as users
	d.allow == true
	d.obligations == {}
	count(d.needs) == 0
}

test_decision_narrows_to_nothing_rather_than_widening if {
	# "Allowed, nothing" — an EMPTY narrowing, which the applier turns into zero
	# rows. Not a deny, and emphatically not "no constraint".
	d := bloomberg.decision with input as scope_input("bob", {"eids": [55001]})
		with data.kx.entitlements.bloomberg.users as users
	d.allow == true
	d.obligations.eids == []
}

test_decision_refuses_an_invalid_subject_with_its_reason if {
	d := bloomberg.decision with input as scope_input("erin", {"eids": [14005]})
		with data.kx.entitlements.bloomberg.users as users
	d.allow == false
	count([r | some r in d.reasons; contains(r, "are not valid for erin")]) == 1
}

test_a_refusal_carries_no_obligations if {
	# An envelope offering a narrowing beside `allow: false` would read two ways,
	# and `explain` shows it to an operator verbatim.
	d := bloomberg.decision with input as scope_input("erin", {"eids": [14005]})
		with data.kx.entitlements.bloomberg.users as users
	d.allow == false
	d.obligations == {}
	count(d.needs) == 0
}

test_decision_refuses_an_unknown_subject_with_its_reason if {
	d := bloomberg.decision with input as scope_input("no_such_user", {"eids": [14005]})
		with data.kx.entitlements.bloomberg.users as users
	d.allow == false
	count([r | some r in d.reasons; contains(r, "not in the B-PIPE USERSENTITLEMENTS snapshot")]) == 1
}

test_decision_asks_for_eids_when_no_axis_is_declared if {
	# A request that declares NOTHING narrowable would otherwise be a vacuous
	# subset check and an unconditional allow — a silent fail-open. `needs` turns
	# it into the seam's named refusal "declare eids to receive a narrowing".
	d := bloomberg.decision with input as scope_input("alice", {})
		with data.kx.entitlements.bloomberg.users as users
	d.needs == {"eids"}
	d.obligations == {}
}

test_decision_carries_the_failed_entitlements_reason if {
	d := bloomberg.decision with input as scope_input("bob", {"eids": [14005, 55001]})
		with data.kx.entitlements.bloomberg.users as users
	count([r | some r in d.reasons; contains(r, "failed_entitlements")]) == 1
}

# ----------------------------------------------------------------------------
# IP — carried, never decided on
# ----------------------------------------------------------------------------

flipped_ip[k] := object.union(v, {"IP": "203.0.113.99"}) if some k, v in users

test_ip_is_carried_but_never_decided_on if {
	# Every user's IP replaced with a single foreign address; every decision this
	# pack can make must be byte-identical.
	base := bloomberg.decision with input as scope_input("bob", {"eids": [14005, 14006, 39491]})
		with data.kx.entitlements.bloomberg.users as users

	moved := bloomberg.decision with input as scope_input("bob", {"eids": [14005, 14006, 39491]})
		with data.kx.entitlements.bloomberg.users as flipped_ip

	base == moved

	# and the same for the per-request gate
	gate := bloomberg.allow with input as {"user_id": "bob", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as users

	gate_moved := bloomberg.allow with input as {"user_id": "bob", "requested_eids": [14005]}
		with data.kx.entitlements.bloomberg.users as flipped_ip

	gate == gate_moved
	gate == true
}

test_the_ip_is_still_in_the_document if {
	# The other half: it is CARRIED. An audit record has to be able to name the
	# address the entitlement was issued against, so a "fix" that dropped the
	# field would break the non-goal in the other direction.
	data.kx.entitlements.bloomberg.users.alice.IP == "172.17.0.6"
	data.kx.entitlements.bloomberg.users.alice.received == "2026-09-08T10:33:33.344901880Z"
}

# A non-list requested_eids was a vacuous allow. `some eid in
# <scalar|string|null>` yields nothing, so the requested set was empty and the subset
# test passed for any entitled subject. A malformed request is now a refusal.
test_non_list_requested_eids_refused if {
	not bloomberg.allow with input as {"user_id": "bob", "requested_eids": 14005}
	not bloomberg.allow with input as {"user_id": "bob", "requested_eids": "14005"}
	not bloomberg.allow with input as {"user_id": "bob", "requested_eids": null}
	not bloomberg.has_entitlements with input as {"user_id": "bob", "requested_eids": 14005}
}

test_non_list_requested_eids_refused_on_seam_envelope if {
	d := bloomberg.decision with input as {"user_id": "bob", "ctx": {"eids": 14005}}
	d.allow == false
	d.obligations == {}
	"requested eids must be a list" in d.reasons
}

test_empty_list_requested_eids_still_allowed if {
	bloomberg.allow with input as {"user_id": "bob", "requested_eids": []}
}

# Every non-array shape is refused on BOTH input shapes, and the
# present-but-non-array `ctx.eids` the seam sends is refused on the envelope too.
test_non_list_bool_and_object_refused if {
	not bloomberg.allow with input as {"user_id": "bob", "requested_eids": true}
	not bloomberg.allow with input as {"user_id": "bob", "requested_eids": false}
	not bloomberg.allow with input as {"user_id": "bob", "requested_eids": {}}
	not bloomberg.allow with input as {"user_id": "bob", "requested_eids": {"eid": 14005}}
	not bloomberg.has_entitlements with input as {"user_id": "bob", "requested_eids": true}
	not bloomberg.has_entitlements with input as {"user_id": "bob", "requested_eids": {}}
}

test_non_list_ctx_eids_refused_on_both_shapes if {
	not bloomberg.allow with input as {"user_id": "bob", "ctx": {"eids": 14005}}
	not bloomberg.allow with input as {"user_id": "bob", "ctx": {"eids": "14005"}}
	not bloomberg.allow with input as {"user_id": "bob", "ctx": {"eids": null}}
	not bloomberg.allow with input as {"user_id": "bob", "ctx": {"eids": true}}
	not bloomberg.allow with input as {"user_id": "bob", "ctx": {"eids": {}}}
	not bloomberg.has_entitlements with input as {"user_id": "bob", "ctx": {"eids": 14005}}
}

test_ctx_eids_list_allowed_on_the_seam_shape if {
	bloomberg.allow with input as {"user_id": "bob", "ctx": {"eids": [14005]}}
	d := bloomberg.decision with input as {"user_id": "bob", "ctx": {"eids": [14005]}}
	d.allow == true
	d.obligations == {}
}
