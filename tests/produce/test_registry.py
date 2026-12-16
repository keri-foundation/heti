"""The produce registry, graded against the code grammar and against what actually raises it.

The grading rules are the anchored bundle's, and `tests/anchored/test_registry.py` states them:
the grammar, the closed first-descriptor set, the reserved disposition token, complete-sentence
titles, and detail templates that agree with their declared arguments. This file applies the same
grading to the produce leaves and then adds the discipline `~5rx5` exists to enforce and that the
plan's E group asks for — **every code is raised by a real code path, and nothing sits in the
registry unraised**.

That last one is the point of the file. A registry entry nobody raises is a promise heti made to a
consumer and then never kept: a caller writes a handler for it, the handler is never reached, and
the absence looks like the condition never happening rather than like the code being decorative.
"""

import re
import string

import pytest

from heti.anchored.produce import errors
from heti.errors import ErrorCode

_TAXONOMY = {
    "input": {"missing", "format", "range", "multi"},
    "id": {"missing", "invalid", "expired"},
    "grant": {"missing", "scope", "quota"},
    "feature": {"unsupported", "unlicensed", "deprecated"},
    "proof": set(),
    "party": set(),
    "state": {"conflict", "missing", "pending"},
    "env": set(),
    "self": {"resource", "config", "corrupt"},
    "rule": set(),
}
_GRAMMAR = re.compile(r"^[ew](\.[a-z0-9]+(-[a-z0-9]+)*)+\.[fr]$")

_MINTED_HERE = {
    "NO_FRESH_COPY", "CONTEXT_COPY_NOT_OFFERED", "CONTEXT_COPY_LACKS_SCHEMA", "AMBIGUOUS_COPY",
    "COPY_CLAIM_PENDING", "COPY_CLAIM_RACED",
    "BAD_PASSCODE", "SHORT_PASSCODE", "MALFORMED_PASSCODE", "LOCKBOX_EXISTS", "LOCKBOX_OPEN", "LOCKBOX_CLOSED",
    "LOCKBOX_BUSY", "LOCKBOX_HELD", "LOCKBOX_LOOP",
    "MALFORMED_RECOVERY", "WRONG_RECOVERY", "RECOVERY_REQUIRED", "NO_RECOVERY_SET",
    "RECOVERY_EXISTS", "SEALED_KEY_UNREADABLE",
    "NO_LOCKBOX", "NO_PARENT", "FILESYSTEM_REFUSED", "NO_SUCH_FACET", "AMBIGUOUS_ALIAS",
    "REMOTE_FILESYSTEM", "UNVERIFIED_FILESYSTEM", "UNENFORCEABLE_PERMISSIONS", "PERMISSIONS_NOT_KEPT",
    "MALFORMED_WITNESS", "TRANSFERABLE_WITNESS", "DUPLICATE_WITNESS", "UNDESIGNATED_WITNESS",
    "WITNESS_CUT_AND_ADDED", "BAD_TOAD", "ALREADY_MINE", "MALFORMED_SEAL", "TRAIT_FORBIDS",
    "UNKNOWN_ALGORITHM",
    "MALFORMED_CONTACT", "TRANSFERABLE_CONTACT", "NO_OOBI", "OVERSIZE",
    "DATA_OOBI", "ROLELESS_OOBI_EMPTY", "IDENTIFIER_OOBI",
    "OOBI_UNANSWERED", "EGRESS_REFUSED", "EGRESS_ADDRESS", "EGRESS_RANGE", "NO_ENDPOINT", "ABANDONED", "ROTATION_DIGEST_MISMATCH",
    "PENDING_CORROBORATION", "REPLAY_UNFINISHED", "PENDING_APPROVAL", "WRONG_DELEGATOR", "DELEGATION_FORBIDDEN",
    "MALFORMED_REQUEST", "UNSAFE_WITNESS_CHANGE", "NOT_DELEGATED",
    "MALFORMED_SCHEMA", "UNKNOWN_SCHEMA", "MISNAMED_SCHEMA", "SCHEMA_DIALECT", "SCHEMA_MISMATCH",
    "MALFORMED_RULES", "MISSAIDED_RULES", "MISSAIDED_ATTRIBUTES",
    "UNDECLARED_ATTRIBUTE_SAID",
    "NOTHING_TO_CONCEAL",
    "ALREADY_REVOKED", "NOT_ISSUED", "NO_REGISTRY_SALT", "UNSEALABLE_ISSUEE", "PRIOR_SETTLED",
    "NOT_RETAINED", "FOREIGN_REGISTRY", "UNSETTLED_REGISTRY", "USED_REGISTRY",
    "NOT_AN_ACDC", "ACDC_OVERSIZE", "EDGE_BEARING", "TOO_MANY_FAR_NODES", "FAR_NODE_OVERSIZE",
    "ISSUANCE_OVERSIZE",
    "FAR_NODE_UNNEEDED",
    "AS_OF_MISSING",
    "AS_OF_UNBOUND",
    "AS_OF_BEYOND_EVIDENCE",
    "AS_OF_UNNEEDED",
    "TOO_MANY_AS_OF",
    "FAR_NODE_MISSING", "FAR_NODE_REVOKED", "FAR_NODE_INDETERMINATE",
    "EDGE_UNSATISFIED", "EDGE_UNDECIDABLE", "FAR_ISSUEE_UNDISCLOSED", "DELEGATION_PENDING",
    "EDGE_MALFORMED", "MISFIT_ACDC", "MISAGGREGATED", "MISBOUND",
    "PRESENTATION_REGISTRY_MISMATCH", "UNSUPPORTED_SEDI_PROFILE",
    "WARD_ISSUEE_MISMATCH", "WARD_AUTHORITY_MISMATCH", "WARD_GUARDIANSHIP_UNDATED",
    "SEDI_AGE_UNBOUND", "SEDI_GUARDIANS_UNBOUND",
    "MISANCHORED",
    "UNANCHORED", "REGISTRY_WITHHELD", "REGISTRY_SEALS_UNTIED", "ANCHOR_SUPERSEDED", "STALE_OBSERVATION", "ACDC_REVOKED", "ISSUANCE_NOT_ISSUED", "DIRECT_REGISTRY_CONFLICT",
    "DIRECT_REGISTRY_ADMITTED", "DIRECT_SEAL_SHAPE",
    "REGISTRY_CONFLICT", "MALFORMED_REGISTRY", "UNVERIFIED_BLIND", "MISSING_BLINDER",
    "BLINDER_OVERSIZE",
    "NOT_A_CURRENT_MEMBER", "MALFORMED_GRANT", "GRANT_OVERSIZE", "GRANT_BODY_OVERSIZE", "EXCHANGE_OVERSIZE", "EXCHANGE_BODY_OVERSIZE", "MALFORMED_NEST", "NEGOTIATION_DEFERRED", "STRANGER_PRESENTER", "ISSUEE_UNDISCLOSED", "GRANT_SIG_MISMATCH", "GRANT_MISADDRESSED",
    "GRANT_CHALLENGE_MISMATCH", "GRANT_SHORT_OFFLINE", "PRESENTER_KEL_UNVERIFIED",
    "GRANT_TOO_OLD",
    "MALFORMED_SECRET", "BAD_SECRET", "ARCHIVE_EXISTS", "MALFORMED_ARCHIVE", "FOREIGN_ARCHIVE",
    "UNSUPPORTED_BACKUP",
    "NESTED_THRESHOLD", "DUPLICATE_MEMBER", "NOT_IN_ROSTER", "MULTI_KEY_MEMBER", "BAD_SITH",
    "MALFORMED_PROPOSAL", "WRONG_GROUP", "MEMBER_MOVED", "PENDING_SIGNATURES",
    "MEMBERS_NOT_ROTATED", "WRONG_PRIOR", "DIVERGED_ROTATION",
    "CANNOT_EJECT", "NOT_A_MEMBER", "NOBODY_REMAINS", "CONTRADICTORY_DEPARTURE",
    "UNSEALED_PROPOSAL", "REGISTRY_EXISTS", "DIVERGED_ACT", "WRONG_REGISTRY",
    "UNOPENED_SALT", "MISBLINDED_PROPOSAL",
    "NO_MAILBOX", "MAILBOX_UNANSWERED", "MALFORMED_DELIVERY", "NOT_MINE_TO_SEND", "CLOCK_SKEWED",
    "MUST_BE_PROPOSED", "DECLARATIONS_UNREADABLE",
    "SIGNED_ACDC_MALFORMED", "SIGNED_ACDC_KEY_STATE", "SIGNED_ACDC_REFERENCE",
    "SIGNED_ACDC_SIGNATURE",
    "SIGNED_ACDC_FIELDS", "SIGNED_ACDC_PROOFING_TIME", "MISSING_NONCE_SEAL",
    "MALFORMED_NONCE_SEAL_REQUEST",
    "OBSERVER_UNAVAILABLE", "OBSERVED_REGISTRY_UNKNOWN", "OBSERVER_STALE", "OBSERVER_GAP",
    "NO_REGISTRY", "BATCH_UNAUTHENTICATED", "BATCH_MALFORMED", "BATCH_OLD",
    "BATCH_BACKLOG",
    "REGISTRAR_UNAVAILABLE", "REGISTRAR_REFUSED", "OBSERVER_UNAUTHENTICATED", "OBSERVER_NOT_LOCAL",
    "BATCH_FOREIGN",
    "READ_MALFORMED",
    "EXTERNAL_SIGNER_UNSUPPORTED", "SIGNER_DETACHED", "SIGNER_KEYS_MISMATCH", "SIGNER_LOCAL",
    "SIGNER_SIGNATURE", "SIGNER_TIMEOUT", "SIGNER_UNAVAILABLE", "KEL_MOVED",
}
"""The leaves this half minted, as opposed to the ones it re-exports from the consume half.

Written out rather than discovered, because this set is what the raise-site sweep below is graded
against and a discovered set would grade itself.
"""

_REGISTRY = sorted(
    ((name, entry) for name, entry in vars(errors).items() if isinstance(entry, ErrorCode)),
    key=lambda pair: pair[0],
)
_IDS = [name for name, _ in _REGISTRY]


def _placeholders(template):
    return {field for _, field, _, _ in string.Formatter().parse(template) if field is not None}


# --- the grammar, applied to this half's leaves ---

def test_the_registry_holds_what_this_half_minted_plus_what_it_reuses():
    """Reuse is deliberate: a code classifies by meaning and never by origin (@cohnne)."""
    found = {name for name, _ in _REGISTRY}
    assert _MINTED_HERE <= found, f"missing from the registry: {_MINTED_HERE - found}"
    assert found - _MINTED_HERE == {"DUPLICITY", "MISSING_KEL", "PENDING_WITNESS",
                                    "UNSUPPORTED_TIME_ADDRESSING"}


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_code_obeys_the_grammar(name, entry):
    assert _GRAMMAR.match(entry.code), f"{name}: {entry.code} isn't a well-formed code"


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_code_sits_under_the_closed_taxonomy(name, entry):
    tokens = entry.code.split(".")
    descriptor = tokens[1]
    assert descriptor in _TAXONOMY, f"{name}: {descriptor} isn't a first descriptor"
    assert len(tokens) > 3, f"{name}: {entry.code} is a bare descriptor"
    if standard := _TAXONOMY[descriptor]:
        assert tokens[2] in standard, (
            f"{name}: {tokens[2]} isn't one of {descriptor}'s standard sub-descriptors"
        )


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_the_disposition_token_is_reserved(name, entry):
    tokens = entry.code.split(".")
    assert tokens[-1] in ("f", "r")
    assert "f" not in tokens[1:-1] and "r" not in tokens[1:-1]


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_title_is_a_complete_sentence(name, entry):
    assert entry.title[0].isupper(), f"{name}: a title starts as a sentence does"
    assert entry.title.endswith("."), f"{name}: a title ends as a sentence does"
    assert _placeholders(entry.title) == set(), f"{name}: a title never varies with the occurrence"


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_the_detail_template_and_the_declared_args_agree(name, entry):
    if entry.detail is None:
        assert entry.args == ()
        return
    assert _placeholders(entry.detail) == set(entry.args)
    assert entry.detail.endswith(".")


def test_codes_are_unique():
    codes = [entry.code for _, entry in _REGISTRY]
    assert len(set(codes)) == len(codes)


# --- E1, E2: every code is raised, and nothing decorative sits here ---

RAISED_BY = {
    "NO_FRESH_COPY": "test_copies.py",
    "CONTEXT_COPY_NOT_OFFERED": "test_copies.py",
    "CONTEXT_COPY_LACKS_SCHEMA": "test_copies.py",
    "AMBIGUOUS_COPY": "test_copies.py",
    "COPY_CLAIM_PENDING": "test_copies.py",
    "COPY_CLAIM_RACED": "test_copies.py",
    "BAD_PASSCODE": "test_lockbox.py",
    "MALFORMED_RECOVERY": "test_recovery_code.py",
    "WRONG_RECOVERY": "test_recovery_code.py",
    "RECOVERY_REQUIRED": "test_recovery_code.py",
    "NO_RECOVERY_SET": "test_recovery_code.py",
    "RECOVERY_EXISTS": "test_recovery_code.py",
    "SEALED_KEY_UNREADABLE": "test_recovery_code.py",
    "OVERSIZE": "test_bounds.py",
    "SHORT_PASSCODE": "../interop/test_keri1_edges.py",
    "MALFORMED_PASSCODE": "test_generated_passcode.py",
    "LOCKBOX_EXISTS": "test_lockbox.py",
    "LOCKBOX_OPEN": "test_lockbox.py",
    "LOCKBOX_CLOSED": "test_lockbox.py",
    "LOCKBOX_BUSY": "test_archive.py",
    "LOCKBOX_HELD": "test_lockbox.py",
    "NO_LOCKBOX": "test_lockbox.py",
    "NO_PARENT": "test_lockbox.py",
    "FILESYSTEM_REFUSED": "test_lockbox.py",
    "REMOTE_FILESYSTEM": "test_mounts.py",
    "UNVERIFIED_FILESYSTEM": "test_mounts.py",
    "UNENFORCEABLE_PERMISSIONS": "test_archive.py",
    "PERMISSIONS_NOT_KEPT": "test_archive.py",
    "NO_SUCH_FACET": "test_lockbox.py",
    "AMBIGUOUS_ALIAS": "test_lockbox.py",
    "MALFORMED_WITNESS": "test_designation.py",
    "TRANSFERABLE_WITNESS": "test_designation.py",
    "DUPLICATE_WITNESS": "test_designation.py",
    "UNDESIGNATED_WITNESS": "test_designation.py",
    "WITNESS_CUT_AND_ADDED": "test_designation.py",
    "BAD_TOAD": "test_designation.py",
    "NO_ENDPOINT": "test_witnessing.py",
    "LOCKBOX_LOOP": "test_witnessing.py",
    "OOBI_UNANSWERED": "test_witnessing.py",
    "EGRESS_REFUSED": "test_egress.py",
    "EGRESS_ADDRESS": "test_egress_address.py",
    "EGRESS_RANGE": "test_egress_address.py",
    "PENDING_WITNESS": "test_witnessing.py",
    "ABANDONED": "test_rotate.py",
    "ROTATION_DIGEST_MISMATCH": "test_rotate.py",
    "MALFORMED_SEAL": "test_anchor.py",
    "TRAIT_FORBIDS": "test_anchor.py",
    "ALREADY_MINE": "test_others.py",
    "MALFORMED_CONTACT": "test_others.py",
    "TRANSFERABLE_CONTACT": "test_others.py",
    "NO_OOBI": "test_others.py",
    "DATA_OOBI": "test_schemas.py",
    "ROLELESS_OOBI_EMPTY": "test_schemas.py",
    "IDENTIFIER_OOBI": "test_schemas.py",
    "MISSING_KEL": "test_others.py",
    "DUPLICITY": "test_others.py",
    "PENDING_CORROBORATION": "test_corroboration.py",
    "REPLAY_UNFINISHED": "test_consumer_kel.py",
    "PENDING_APPROVAL": "test_delegating.py",
    "WRONG_DELEGATOR": "test_delegating.py",
    "DELEGATION_FORBIDDEN": "test_delegating.py",
    "MALFORMED_REQUEST": "test_delegating.py",
    "UNSAFE_WITNESS_CHANGE": "test_delegating.py",
    "NOT_DELEGATED": "test_delegating.py",
    "MALFORMED_SCHEMA": "test_registries.py",
    "UNKNOWN_SCHEMA": "test_registries.py",
    "MISNAMED_SCHEMA": "test_schemas.py",
    "SCHEMA_DIALECT": "test_schema_dialect.py",
    "SCHEMA_MISMATCH": "test_registries.py",
    "MALFORMED_RULES": "test_rules.py",
    "MISSAIDED_RULES": "test_rules.py",
    "MISSAIDED_ATTRIBUTES": "test_compaction.py",
    "UNDECLARED_ATTRIBUTE_SAID": "test_compaction.py",
    "NOTHING_TO_CONCEAL": "test_compaction.py",
    "ALREADY_REVOKED": "test_registries.py",
    "NOT_ISSUED": "test_group_grant.py",
    "NO_REGISTRY_SALT": "test_blinded_issuance.py",
    "UNSEALABLE_ISSUEE": "test_blinded_issuance.py",
    "PRIOR_SETTLED": "test_registries.py",
    "NOT_RETAINED": "test_credentials.py",
    "FOREIGN_REGISTRY": "test_registries.py",
    "UNSETTLED_REGISTRY": "test_registries.py",
    "USED_REGISTRY": "test_registries.py",
    "NOT_AN_ACDC": "test_verify_acdc.py",
    "ACDC_OVERSIZE": "test_verify_acdc.py",
    "EDGE_BEARING": "test_verify_acdc.py",
    "TOO_MANY_FAR_NODES": "test_verify_chain.py",
    "FAR_NODE_OVERSIZE": "test_verify_chain.py",
    "ISSUANCE_OVERSIZE": "test_issuance_bounds.py",
    "FAR_NODE_UNNEEDED": "test_verify_chain.py",
    "AS_OF_MISSING": "test_asof_chains.py",
    "AS_OF_UNBOUND": "test_asof_chains.py",
    "AS_OF_BEYOND_EVIDENCE": "test_asof_chains.py",
    "AS_OF_UNNEEDED": "test_asof_chains.py",
    "TOO_MANY_AS_OF": "test_asof_chains.py",
    "UNSUPPORTED_TIME_ADDRESSING": "test_asof_chains.py",
    "FAR_NODE_MISSING": "test_verify_chain.py",
    "FAR_NODE_REVOKED": "test_verify_chain.py",
    "FAR_NODE_INDETERMINATE": "test_verify_chain.py",
    "EDGE_UNSATISFIED": "test_verify_chain.py",
    "EDGE_UNDECIDABLE": "test_verify_chain.py",
    "FAR_ISSUEE_UNDISCLOSED": "test_verify_chain.py",
    "DELEGATION_PENDING": "test_verify_chain.py",
    "EDGE_MALFORMED": "test_verify_chain.py",
    "MISFIT_ACDC": "test_verify_acdc.py",
    "MISAGGREGATED": "test_verify_acdc.py",
    "MISBOUND": "test_verify_acdc.py",
    "PRESENTATION_REGISTRY_MISMATCH": "test_county_presentation.py",
    "UNSUPPORTED_SEDI_PROFILE": "test_guardianship.py",
    "WARD_ISSUEE_MISMATCH": "test_guardianship.py",
    "SEDI_AGE_UNBOUND": "test_sedi_age_bindings.py",
    "SEDI_GUARDIANS_UNBOUND": "test_guardianship.py",
    "WARD_AUTHORITY_MISMATCH": "test_guardianship.py",
    "WARD_GUARDIANSHIP_UNDATED": "test_guardianship.py",
    "MISANCHORED": "test_verify_acdc.py",
    "UNANCHORED": "test_verify_acdc.py",
    "ANCHOR_SUPERSEDED": "test_recheck_after_recovery.py",
    "STALE_OBSERVATION": "test_verify_acdc.py",
    "ACDC_REVOKED": "test_verify_acdc.py",
    "ISSUANCE_NOT_ISSUED": "test_ipex.py",
    "DIRECT_REGISTRY_CONFLICT": "test_verify_acdc.py",
    "DIRECT_REGISTRY_ADMITTED": "test_verify_acdc.py",
    "DIRECT_SEAL_SHAPE": "test_verify_acdc.py",
    "REGISTRY_CONFLICT": "test_verify_acdc.py",
    "MALFORMED_REGISTRY": "test_verify_acdc.py",
    "UNVERIFIED_BLIND": "test_blinded_verification.py",
    "MISSING_BLINDER": "test_blinded_verification.py",
    "BLINDER_OVERSIZE": "test_blinded_verification.py",
    "MALFORMED_GRANT": "test_ipex.py",
    "GRANT_OVERSIZE": "test_ipex.py",
    "NOT_A_CURRENT_MEMBER": "test_membership.py",
    "GRANT_BODY_OVERSIZE": "test_ipex.py",
    "EXCHANGE_OVERSIZE": "test_exchange.py",
    "EXCHANGE_BODY_OVERSIZE": "test_exchange.py",
    "MALFORMED_NEST": "test_exchange.py",
    "NEGOTIATION_DEFERRED": "test_ipex.py",
    "STRANGER_PRESENTER": "test_ipex.py",
    "ISSUEE_UNDISCLOSED": "test_ipex.py",
    "REGISTRY_WITHHELD": "test_registry_withheld.py",
    "REGISTRY_SEALS_UNTIED": "test_registry_withheld.py",
    "GRANT_SIG_MISMATCH": "test_ipex.py",
    "GRANT_MISADDRESSED": "test_ipex.py",
    # The offline admit's own refusals (G18, @8wvrnmd3), pinned beside the verb they guard.
    "GRANT_CHALLENGE_MISMATCH": "../offline/test_admit_offline.py",
    "GRANT_SHORT_OFFLINE": "../offline/test_admit_offline.py",
    "PRESENTER_KEL_UNVERIFIED": "../offline/test_admit_offline.py",
    "MALFORMED_SECRET": "test_generated_passcode.py",
    "BAD_SECRET": "test_archive.py",
    "ARCHIVE_EXISTS": "test_archive.py",
    "MALFORMED_ARCHIVE": "test_archive.py",
    "FOREIGN_ARCHIVE": "test_archive.py",
    "UNSUPPORTED_BACKUP": "test_archive.py",
    "NESTED_THRESHOLD": "test_grouping.py",
    "DUPLICATE_MEMBER": "test_grouping.py",
    "NOT_IN_ROSTER": "test_grouping.py",
    "MULTI_KEY_MEMBER": "test_grouping.py",
    "BAD_SITH": "test_grouping.py",
    "MALFORMED_PROPOSAL": "test_grouping.py",
    "WRONG_GROUP": "test_grouping.py",
    "MEMBER_MOVED": "test_grouping.py",
    "PENDING_SIGNATURES": "test_grouping.py",
    "MEMBERS_NOT_ROTATED": "test_grouping.py",
    "WRONG_PRIOR": "test_grouping.py",
    "DIVERGED_ROTATION": "test_grouping.py",
    "CANNOT_EJECT": "test_grouping.py",
    "NOT_A_MEMBER": "test_grouping.py",
    "NOBODY_REMAINS": "test_grouping.py",
    "CONTRADICTORY_DEPARTURE": "test_grouping.py",
    "UNSEALED_PROPOSAL": "test_group_registry.py",
    "REGISTRY_EXISTS": "test_group_registry.py",
    "DIVERGED_ACT": "test_group_registry.py",
    "WRONG_REGISTRY": "test_group_registry.py",
    "UNOPENED_SALT": "test_group_registry.py",
    "MISBLINDED_PROPOSAL": "test_group_registry.py",
    "NO_MAILBOX": "test_courier.py",
    "MAILBOX_UNANSWERED": "test_courier.py",
    "MALFORMED_DELIVERY": "test_courier.py",
    "NOT_MINE_TO_SEND": "test_courier.py",
    "GRANT_TOO_OLD": "test_group_grant.py",
    "CLOCK_SKEWED": "test_courier.py",
    "MUST_BE_PROPOSED": "test_group_grant.py",
    "UNKNOWN_ALGORITHM": "test_algorithm.py",
    "DECLARATIONS_UNREADABLE": "test_declarations.py",
    "SIGNED_ACDC_MALFORMED": "test_signed_iar.py",
    "SIGNED_ACDC_KEY_STATE": "test_signed_iar.py",
    "SIGNED_ACDC_REFERENCE": "test_signed_iar.py",
    "SIGNED_ACDC_SIGNATURE": "test_signed_iar.py",
    "SIGNED_ACDC_FIELDS": "test_signed_iar.py",
    "SIGNED_ACDC_PROOFING_TIME": "test_signed_iar.py",
    "MISSING_NONCE_SEAL": "test_signed_iar.py",
    "MALFORMED_NONCE_SEAL_REQUEST": "test_signed_iar.py",
    "OBSERVER_UNAVAILABLE": "test_verify_current.py",
    "OBSERVED_REGISTRY_UNKNOWN": "test_verify_current.py",
    "OBSERVER_STALE": "test_verify_current.py",
    "OBSERVER_GAP": "test_verify_current.py",
    "NO_REGISTRY": "test_verify_current.py",
    "BATCH_UNAUTHENTICATED": "test_observer.py",
    "BATCH_MALFORMED": "test_observer.py",
    "BATCH_OLD": "test_observer.py",
    "BATCH_BACKLOG": "test_observer.py",
    "REGISTRAR_UNAVAILABLE": "test_observer_registrar.py",
    "REGISTRAR_REFUSED": "test_observer_registrar.py",
    "OBSERVER_UNAUTHENTICATED": "test_verify_current.py",
    "OBSERVER_NOT_LOCAL": "test_consumer_surface.py",
    "BATCH_FOREIGN": "test_observer.py",
    "READ_MALFORMED": "test_observer.py",
    "EXTERNAL_SIGNER_UNSUPPORTED": "test_external_signer.py",
    "SIGNER_DETACHED": "test_external_signer.py",
    "SIGNER_KEYS_MISMATCH": "test_external_signer.py",
    "SIGNER_LOCAL": "test_external_signer.py",
    "SIGNER_SIGNATURE": "test_external_signer.py",
    "SIGNER_TIMEOUT": "test_external_signer.py",
    "SIGNER_UNAVAILABLE": "test_external_signer.py",
    "KEL_MOVED": "test_external_signer.py",
}
"""Where each code is provoked by a real operation, rather than constructed in a registry test.

A map rather than a count, so that deleting the test which reaches a code makes this file fail
instead of quietly leaving the code unreachable — which is exactly how a registry rots.
"""


def test_every_code_in_the_registry_has_a_raise_site():
    """E1, E2. `~5rx5`'s discipline: a code nobody raises is a promise heti never keeps."""
    assert set(RAISED_BY) == {name for name, _ in _REGISTRY}


def test_every_named_raise_site_actually_names_that_code():
    """The map above is only worth having if it is checked against the files it names."""
    import pathlib

    here = pathlib.Path(__file__).parent
    for name, filename in sorted(RAISED_BY.items()):
        source = (here / filename).read_text(encoding="utf-8")
        assert f"errors.{name}" in source, f"{filename} does not reach {name}"


@pytest.mark.parametrize("name,entry", _REGISTRY, ids=_IDS)
def test_each_entry_can_actually_be_raised(name, entry):
    raised = entry(**{arg: "x" for arg in entry.args})
    assert raised.code == entry.code
    assert raised.retryable is entry.code.endswith(".r")


# --- E3: prefix matching over the new codes ---

def test_the_lockbox_lifecycle_conflicts_gather_under_one_prefix():
    """E3. A caller that only wants "the box was not in a state to do that" matches the parent."""
    family = (errors.LOCKBOX_EXISTS, errors.LOCKBOX_OPEN, errors.LOCKBOX_CLOSED,
              errors.LOCKBOX_BUSY, errors.LOCKBOX_HELD)
    for entry in family:
        raised = entry(**{arg: "x" for arg in entry.args})
        assert raised.is_a("e.state.conflict.lockbox")
        assert raised.is_a("e.state.conflict")
        assert raised.is_a("e.state")
    assert not errors.NO_LOCKBOX(path="x", found="x").is_a("e.state.conflict.lockbox")


def test_everything_wrong_with_a_named_witness_gathers_under_one_prefix():
    """E3. Five leaves, one question: is something wrong with a witness I named? (@60sgyvuq)"""
    family = (errors.MALFORMED_WITNESS, errors.TRANSFERABLE_WITNESS, errors.DUPLICATE_WITNESS,
              errors.UNDESIGNATED_WITNESS, errors.WITNESS_CUT_AND_ADDED)
    for entry in family:
        raised = entry(**{arg: "x" for arg in entry.args})
        assert raised.is_a("e.input.format.witness")
        assert raised.is_a("e.input")
    assert not errors.BAD_TOAD(toad=1, count=0).is_a("e.input.format.witness"), (
        "a threshold out of range is a range problem, not a malformed witness"
    )


def test_the_pending_prefix_gathers_the_liveness_conditions():
    """E3. `e.state.pending.` is "not yet", which is a different question from "not ever"."""
    assert errors.PENDING_WITNESS(aid="E").is_a("e.state.pending")
    assert not errors.ABANDONED(aid="E", sn=1).is_a("e.state.pending")


# --- E4: the disposition is earned, code by code ---

def test_exactly_twenty_eight_codes_are_retryable_and_each_names_a_remedy():
    """E4. `.r` where another attempt is the remedy, `.f` otherwise — and never as a shrug."""
    retryable = {entry.code for _, entry in _REGISTRY if entry.code.endswith(".r")}
    assert retryable == {
        "e.state.pending.signatures.r",     # the other members may still sign
        "e.state.pending.member-keys.r",    # the members may still rotate their own AIDs
        "e.env.mailbox.timeout.r",          # a witness unreachable now may answer later
        "e.state.pending.witness.r",        # more receipts arrive, and the event is in the KEL
        "e.state.missing.kel.r",            # better material answers it
        "e.state.missing.kel.roleless.r",   # an identifier not yet witnessed may establish
        "e.env.oobi.timeout.r",             # nothing was written, so asking again is honest
        "e.state.pending.corroboration.r",  # a witness that was unreachable may reply later
        "e.state.pending.replay.r",         # a retry replays only what the last one did not
        "e.state.pending.approval.r",       # the delegator may still seal it
        "e.state.pending.approval.edge.r",  # a DI2I issuer's delegator may still seal it
        "e.state.pending.prior.r",          # the prior act settled; asking again performs yours
        "e.state.pending.anchor.r",         # the anchor may still be in flight (the maes posture)
        "e.state.pending.observation.r",    # a fresh gather clears it once a witness answers
        "e.state.pending.establishment.r",  # the named key event may still be in flight
        "e.state.pending.nonce-seal.r",      # the citizen's nonce event may still be in flight
        "e.env.observer.unavailable.r",     # an Observer that is restarting answers again
        "e.state.pending.registry.r",       # the Registrar's next full batch may carry it
        "e.state.pending.freshness.r",      # the next window's batch refreshes the Observer
        "e.state.pending.resync.r",         # a retried or resubscribed head closes the gap
        "e.state.pending.batch.backlog.r",  # the worker drains earlier accepted batches
        "e.env.registrar.unavailable.r",    # a Registrar unreachable now may answer later
        "e.state.conflict.lockbox.loop.r",  # the other loop's witnessed work finishes
        "e.env.signer.timeout.r",           # nothing was written; a later attempt rebuilds
        "e.env.signer.unavailable.r",       # nothing was written; the signer may come back
        "e.state.conflict.kel.moved.r",     # a retry builds on the new latest event
        "e.state.pending.copy-claim.r",     # the copy's witnesses may answer the claim later
        "e.state.conflict.copy-claim.r",    # the next attempt chooses another fresh copy
    }


def test_the_permanent_codes_are_ones_no_retry_could_clear():
    """E4's other half, spot-checked where the judgment was contestable."""
    assert errors.ABANDONED(aid="E", sn=1).retryable is False, "abandonment has no undo"
    assert errors.BAD_PASSCODE().retryable is False, "the same passcode will not work later"
    assert errors.LOCKBOX_EXISTS(path="p").retryable is False, "the box will still be there"
    assert errors.DUPLICITY(aid="E", sn=1).retryable is False, "more evidence cannot unfork a log"
    assert errors.NO_ENDPOINT(aid="B").retryable is False, (
        "resolving the OOBI is a different act, not another attempt at this one"
    )


def test_a_digest_mismatch_is_proof_rather_than_state():
    """E4 and `~6lzy`: it is a mechanical check of supplied material against a reference."""
    raised = errors.ROTATION_DIGEST_MISMATCH(aid="E", digest="E")
    assert raised.is_a("e.proof")
    assert not raised.is_a("e.state")


# --- E6: an untrusted value cannot be echoed unbounded ---

def test_message_arguments_are_capped_before_they_reach_the_message():
    """E6. An alias or a URL comes from outside, and a log line is somewhere it should not grow."""
    from heti.errors import ARG_CAP

    raised = errors.AMBIGUOUS_ALIAS(count=2, alias="A" * 10_000)
    assert len(str(raised)) < ARG_CAP + 500
    assert "A" * (ARG_CAP + 1) not in str(raised)


def test_an_oobi_url_is_capped_too():
    """The same guard on the other value a stranger supplies."""
    from heti.errors import ARG_CAP

    raised = errors.OOBI_UNANSWERED(oobi="http://" + "x" * 10_000, cause="ConnectError")
    assert len(str(raised)) < ARG_CAP + 500
