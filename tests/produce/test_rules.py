"""The rules section at issuance: expanded or compacted, and heti opens both doors (@6lqnrpkh).

``Registry.issue(rules=)`` took a Mapping and nothing else, so six live schemas in
bakobo/schema could not be issued at all — `sedi-age`, `sedi-id`, `sedi-guardian`,
`sedi-present-age-portrait`, `citation` and `org-vet` declare ``r`` as a bare string, which is
the ACDC's *compacted* rules section. The narrowing was heti's own: keripy's ``acdcmap``
documents ``rule`` as ``str|dict|None`` where a str is the SAID of the rule section.

The distinction the old guard got wrong is worth stating once, because every row below rests on
it. The two forms are **not** text-versus-SAID: an expanded rules section carries *both*, its own
``d`` alongside the legal language. What they differ in is whether the section travels expanded
or compacted in this serialization, and the most-compact SAID algorithm makes that difference
free — which `test_the_two_doors_build_the_same_credential` pins as a behaviour rather than
leaving as an assertion in a node.

Two refusals carry the fail-closed half. A str is shape-checked as a digest, because nothing
downstream checks it: a schema saying only ``"type": "string"`` accepts ``"not a said"``, so a
typo would anchor. And a mapping whose own ``d`` disagrees with what its text derives is refused
rather than silently corrected, because keripy's ``Saider`` would overwrite it without a word.
"""

import json

import pytest
from keri.core import Counter, Saider, scheming, serdering
from keri.kering import Version

from heti.anchored import produce
from heti.anchored.produce import errors

from .witnesses import DROP, PASS, Pool

NONE = dict(witnesses=(), toad=0)

ATTRS = {"name": "Zork"}

RULES = {
    "d": "",
    "usageDisclaimer": {"l": "This credential says nothing about the subject being trustworthy."},
}
"""An expanded rules section: its own ``d`` slot, and the legal language beside it."""

RULES_SAID = "EJ3sM9g8j6tltf0gGM_-2iOpMTcnd7mrHPdPqbXMtwNv"
"""What :data:`RULES` derives to. Pinned as a literal so the suite is an oracle over heti's
derivation rather than a restatement of it — a heti that saidified differently would still agree
with itself, and only a value computed outside heti catches that."""

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed SAID that is not :data:`RULES_SAID`."""


def _raw(*, rules: str | None) -> bytes:
    """A schema over this suite's one attribute, varying only in how it declares ``r``.

    ``rules`` is ``None`` for a schema that declares no rules section, ``"string"`` for the
    compacted-only posture the six SEDI-family schemas take, and ``"oneOf"`` for the
    string-or-object posture of `gcd`, `face-to-face`, `proof-of-control` and the rest.
    """
    sed = {
        "$id": "",
        "title": "What the rules suite issues about",
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {"d": {"type": "string"}, "i": {"type": "string"},
                               "name": {"type": "string"}},
                "required": ["name"],
            },
        },
        "required": ["a"],
    }
    if rules == "string":
        sed["properties"]["r"] = {"type": "string"}
        sed["required"] = ["a", "r"]
    elif rules == "oneOf":
        sed["properties"]["r"] = {"oneOf": [{"type": "string"}, {"type": "object"}]}
    return scheming.Schemer(sed=sed).raw


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


async def _witnessed(box, pool):
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    return await box.mint(witnesses=witnesses, toad=2), witnesses


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def facet(box):
    return await box.mint(**NONE)


@pytest.fixture
async def registry(facet):
    return await facet.create_registry()


@pytest.fixture
def permissive(box):
    """A schema that admits either form, so a row can vary the call and not the schema."""
    return box.learn_schema(raw=_raw(rules="oneOf"))


def _parsed(issuance):
    genus = bytes(Counter.makeGVC(version=Version))
    return serdering.SerderACDC(raw=issuance.acdc[len(genus):])


def _sad(issuance):
    return _parsed(issuance).sad


def _said(issuance):
    """The credential's own SAID — computed over its most compact form, so it commits to every
    field at once. What a row should compare when the claim is "the same credential"."""
    return _parsed(issuance).said


# --- the str door: a SAID naming a section heti does not hold ---


async def test_a_rules_said_is_carried_verbatim(box, registry, permissive):
    """The compacted form reaches the credential unchanged. heti never interprets it (@3pszqp);
    what it names is a governance document published somewhere heti has not looked."""
    issuance = await registry.issue(schema=permissive, attributes=ATTRS, rules=RULES_SAID)

    assert _sad(issuance)["r"] == RULES_SAID


async def test_a_schema_that_demands_a_compacted_rules_section_becomes_issuable(box, registry):
    """The row that makes this node worth building rather than merely right.

    `sedi-age`, `sedi-id`, `sedi-guardian`, `sedi-present-age-portrait`, `citation` and `org-vet`
    declare ``r`` as a bare string and put it in ``required``, and ``Registry.issue`` had no
    argument that could put one there — so heti refused a third of its own corpus at
    `registries.py:186`, before anything anchored. The same shape as @8znj834r's nonce finding,
    one field along.
    """
    schema = box.learn_schema(raw=_raw(rules="string"))

    issuance = await registry.issue(schema=schema, attributes=ATTRS, rules=RULES_SAID)

    assert _sad(issuance)["r"] == RULES_SAID


async def test_a_rules_said_that_is_not_a_digest_refuses_by_name(box, facet, raises_code):
    """Fail closed where heti can actually reach.

    heti cannot check what a SAID *names* and does not try. It can check that the value IS a
    digest, and it must: a schema saying only ``"type": "string"`` accepts ``"not a said"``, so
    ``schemer.verify`` would pass and the typo would anchor. Nothing is written for any of them.
    """
    registry = await facet.create_registry()
    schema = box.learn_schema(raw=_raw(rules="string"))
    before = box._hab(facet.aid).kever.sner.num

    for wrong in ("not a said", "", RULES_SAID[:-1], "0AB1z2b3c4d5e6f7g8h9i0jK"):
        with raises_code(errors.MALFORMED_RULES):
            await registry.issue(schema=schema, attributes=ATTRS, rules=wrong)

    assert box._hab(facet.aid).kever.sner.num == before, "no refusal wrote an event"
    assert facet.credentials() == (), "and none of them kept a credential either"


# --- the mapping door, and the compaction that reduces it ---


async def test_a_rules_mapping_travels_expanded_by_default(box, registry, permissive):
    """The default keeps the language and fills the section's own SAID before issuance."""
    issuance = await registry.issue(schema=permissive, attributes=ATTRS, rules=dict(RULES))

    section = _sad(issuance)["r"]
    assert isinstance(section, dict)
    assert section["d"] == RULES_SAID
    assert section["usageDisclaimer"]["l"].startswith("This credential says nothing")


async def test_compact_rules_reduces_a_mapping_to_its_said(box, registry, permissive):
    """heti holds the text and derives the SAID, so nothing about the value is taken on trust."""
    issuance = await registry.issue(schema=permissive, attributes=ATTRS, rules=dict(RULES),
                                    compact_rules=True)

    assert _sad(issuance)["r"] == RULES_SAID


async def test_the_two_doors_build_the_same_credential(box, registry, permissive):
    """The claim @6lqnrpkh rests on, as a behaviour rather than a measurement in a node.

    Compacted-from-text and told-the-SAID are the same credential: the ACDC's SAID is computed
    over its most compact form, where the rules section IS that SAID either way. The two calls
    differ only in what heti had to be told, which is why both doors are worth having.

    Asserted on the whole credential's SAID rather than on ``r`` alone, and from ONE registry so
    that issuer, ``rd``, schema and attributes are literally the same inputs. Comparing ``r``
    across two registries would have pinned nothing — the two ACDCs would differ in ``rd`` by
    construction, so their SAIDs could never have been equal and the row could not have caught a
    regression in the new ``rule`` plumbing that disturbed ``i``, ``a`` or any other committed
    field. The SAID covers all of them at once, which is the whole reason to compare it.
    """
    told = await registry.issue(schema=permissive, attributes=ATTRS, rules=RULES_SAID)
    derived = await registry.issue(schema=permissive, attributes=ATTRS, rules=dict(RULES),
                                   compact_rules=True)

    assert Saider(qb64=RULES_SAID).qb64 == RULES_SAID, "the pinned literal is a real digest"
    assert _sad(derived)["r"] == _sad(told)["r"] == RULES_SAID
    assert _said(derived) == _said(told), "the same credential, reached two ways"


async def test_a_rules_mapping_without_a_d_slot_gets_one(box, registry, permissive):
    """``Saider.saidify`` raises on a mapping carrying no ``d``, and a caller should not have to
    type an empty string to satisfy it. heti supplies the slot — structure the fork's machinery
    needs, never content heti invented, which is @8znj834r's posture applied to a second field."""
    without = {k: v for k, v in RULES.items() if k != "d"}

    issuance = await registry.issue(schema=permissive, attributes=ATTRS, rules=without,
                                    compact_rules=True)

    assert _sad(issuance)["r"] == RULES_SAID, "the same section, derived the same way"


@pytest.mark.parametrize("compact", (False, True))
async def test_a_rules_mapping_whose_own_said_is_wrong_refuses_by_name(box, facet, raises_code,
                                                                       permissive, compact):
    """``Saider.saidify`` OVERWRITES a ``d`` that disagrees, silently, and heti will not ship
    that. A mapping whose own SAID is not what its text derives means the caller has mistaken
    which document they hold, and correcting it quietly would issue against a belief nobody
    checked. A ``d`` that is empty or absent is not a disagreement — it is an unfilled slot."""
    registry = await facet.create_registry()
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.MISSAIDED_RULES) as caught:
        await registry.issue(schema=permissive, attributes=ATTRS,
                             rules={**RULES, "d": A_DIGEST}, compact_rules=compact)

    assert RULES_SAID in caught.value.detail and A_DIGEST in caught.value.detail
    assert box._hab(facet.aid).kever.sner.num == before


# --- arguments that do not cohere ---


async def test_compaction_needs_something_to_compact(box, registry, permissive):
    """``compact_rules=True`` with a str is a caller who has probably mistaken what they hold —
    the value is already the compacted form — and with ``None`` there is nothing to reduce at
    all. Both are the calling programmer's mistake, the way an attributes/aggregate pair is."""
    with pytest.raises(TypeError):
        await registry.issue(schema=permissive, attributes=ATTRS, rules=RULES_SAID,
                             compact_rules=True)
    with pytest.raises(TypeError):
        await registry.issue(schema=permissive, attributes=ATTRS, compact_rules=True)


async def test_the_programmer_errors_are_type_errors(box, registry, permissive):
    """Wrong Python types stay TypeErrors, and the widening did not loosen that."""
    with pytest.raises(TypeError):
        await registry.issue(schema=permissive, attributes=ATTRS, rules=[("usage", "binding")])
    with pytest.raises(TypeError):
        await registry.issue(schema=permissive, attributes=ATTRS, rules=42)
    with pytest.raises(TypeError):
        await registry.issue(schema=permissive, attributes=ATTRS, rules=dict(RULES),
                             compact_rules="yes")


async def test_a_falsy_d_is_a_malformed_block_and_not_an_unfilled_slot(box, registry,
                                                                       permissive):
    """A ``d`` that is present but not a str is refused rather than normalized away.

    ``rules.get("d") or ""`` alone would have collapsed ``False``, ``0`` and ``[]`` into the
    empty slot — derived over as though the caller had left it blank, and skipping the
    disagreement check that exists precisely so heti never decides what a wrong ``d`` meant.
    ``None`` and ``""`` are the unfilled slot and stay legal, because both are ordinary ways to
    spell "heti, fill this in".
    """
    for wrong in (False, 0, [], {}):
        with pytest.raises(TypeError):
            await registry.issue(schema=permissive, attributes=ATTRS,
                                 rules={**RULES, "d": wrong}, compact_rules=True)

    for empty in (None, ""):
        issuance = await registry.issue(schema=permissive, attributes=ATTRS,
                                        rules={**RULES, "d": empty}, compact_rules=True)
        assert _sad(issuance)["r"] == RULES_SAID


# --- what a verifier makes of either form ---


async def test_a_verdict_surfaces_either_form_as_text_and_interprets_neither(box, registry,
                                                                             permissive):
    """@3pszqp unchanged, and @5j6lwe52's three states intact. A compacted section surfaces as
    the bare SAID; an expanded one as its JSON. Neither is read, and a caller comparing the two
    verdicts is looking at the same credential rendered at two degrees of disclosure."""
    compacted = await registry.issue(schema=permissive, attributes=ATTRS, rules=RULES_SAID)
    second = await (await box.mint(**NONE)).create_registry()
    expanded = await second.issue(schema=permissive, attributes=ATTRS, rules=dict(RULES))

    over_said = await box.verify_acdc(acdc=compacted.acdc, tel=compacted.chain, recency=60)
    over_text = await box.verify_acdc(acdc=expanded.acdc, tel=expanded.chain, recency=60)

    assert over_said.rules == RULES_SAID, "the SAID as text, not resolved and not interpreted"
    assert json.loads(over_text.rules)["usageDisclaimer"]["l"].startswith("This credential")


# --- the resume path, which a str is in a position to break ---


async def test_a_compacted_issuance_short_of_toad_is_still_resumed_by_the_retry(box, pool):
    """Y4's row with a str rules value.

    The settle-then-stop contract (@0jqunqv7) recognises a resume by rebuilding the ACDC and
    comparing its SAID against the ``td`` the settled ``upd`` committed to. That rebuild goes
    through ``_built`` from the retained ``built`` mapping, so a str has to survive the round
    trip without being coerced into a mapping — if it did not, the retry would build a different
    credential and the resume would be refused as somebody else's work.
    """
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    schema = box.learn_schema(raw=_raw(rules="string"))
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await registry.issue(schema=schema, attributes=ATTRS, rules=RULES_SAID, timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    written = box._hab(facet.aid).kever.sner.num

    pool.set(witnesses[1], PASS)
    issuance = await registry.issue(schema=schema, attributes=ATTRS, rules=RULES_SAID,
                                    timeout=8.0)

    assert box._hab(facet.aid).kever.sner.num == written, "the retry wrote no second event"
    assert _sad(issuance)["r"] == RULES_SAID, "and it came back with the credential"


async def test_a_retry_asking_for_different_rules_still_refuses_by_name(box, pool, raises_code):
    """The other half of the resume contract. The rules section comes from this call's own
    arguments like everything but the nonces, so a retry naming a different governance framework
    builds a different credential and is refused exactly as it was before this widening."""
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    schema = box.learn_schema(raw=_raw(rules="string"))
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await registry.issue(schema=schema, attributes=ATTRS, rules=RULES_SAID, timeout=4.0)

    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await registry.issue(schema=schema, attributes=ATTRS, rules=A_DIGEST, timeout=8.0)
