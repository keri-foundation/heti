"""Filling the attribute block's ``d``, and the holder's act that conceals part of one (@9qlhzd30).

heti's ``schemas._ENVELOPE`` has promised since it was written that heti fills the attribute
block's own SAID; ``_minted`` filled only the nonce. The consequence is wider than a credential
that cannot compact: a schema that *requires* ``a.d`` refuses the credential at the validation
:meth:`Registry.issue` runs before anything anchors, and most of `bakobo/schema`'s published
corpus requires it. These rows close that, and then close the other end — a holder reducing an
attribute section it already holds.

The governing property, measured and pinned below rather than assumed: a section's ``d`` commits
to its MOST COMPACT form, where every nested block is its bare SAID. That is what lets a holder
withhold one block without changing the credential's identity, and it is the same rule
``test_aggregates.py`` already pins for the edge section.
"""

import json

import pytest
from keri.core import Counter, coring, scheming, serdering
from keri.kering import Kinds, Version

from heti.anchored import produce
from heti.anchored.produce import errors

NONE = dict(witnesses=(), toad=0)

GENUS = bytes(Counter.makeGVC(version=Version))

DETAILS = {"recipientName": "Ada Lovelace", "citation": "for the first algorithm"}
"""The award shape's hidden layer: what the middle disclosure withholds."""

BODY = {"awardName": "Widget of the Year"}
"""What every layer shows."""


def _raw(*, slot: bool = True, demand: bool = False, nested: bool = False,
         nonce: bool = True, inner_demand: bool = True) -> bytes:
    """A schema over the attribute form, varying only what its ``a`` arm declares.

    ``slot`` declares ``d`` on the expanded arm — the thing that makes heti fill it. ``demand``
    also puts it in ``required``, the posture most of the published corpus takes and the one that
    made those schemas unissuable. ``nested`` adds a ``details`` sub-block that is itself a
    ``oneOf`` of its SAID and its contents, which is the award/`sedi-id` pattern and the only
    shape in which the most-compact rule is observable.
    """
    inner = {"type": "object",
             "required": ["d", "u"] if inner_demand else [],
             "properties": {"d": {"type": "string"}, "u": {"type": "string"},
                            "recipientName": {"type": "string"},
                            "citation": {"type": "string"}}}
    properties = {"awardName": {"type": "string"}}
    if slot:
        properties["d"] = {"type": "string"}
    if nonce:
        properties["u"] = {"type": "string"}
    if nested:
        properties["details"] = {"oneOf": [{"type": "string"}, inner]}
    arm = {"type": "object", "properties": properties,
           "required": ["d"] if demand else []}
    return scheming.Schemer(sed={
        "$id": "",
        "title": "What the compaction suite issues about",
        "type": "object",
        "properties": {"u": {"type": "string"},
                       "a": {"oneOf": [{"type": "string"}, arm]}},
        "required": ["a"],
    }).raw


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def issuer(box):
    return await box.mint(**NONE)


@pytest.fixture
async def holder(box):
    return await box.mint(**NONE)


@pytest.fixture
async def registry(issuer):
    return await issuer.create_registry()


def _sad(acdc: bytes):
    return serdering.SerderACDC(raw=acdc[len(GENUS):]).sad


def _derives(block: dict) -> bool:
    """Whether a block's own ``d`` is the SAID of the block exactly as it stands."""
    probe = dict(block)
    probe["d"] = ""
    return coring.Saider.saidify(sad=probe, label="d", kind=Kinds.json)[0].qb64 == block["d"]


# --- the slot: schema-directed, exactly as the nonce is ---


async def test_a_schema_that_declares_an_attribute_d_gets_one(box, registry):
    """The core of it. Before this, `_minted` filled `u` and left `d` to the caller, who had no
    supported way to compute it — so the slot arrived empty or not at all."""
    schema = box.learn_schema(raw=_raw())

    issuance = await registry.issue(schema=schema, attributes=dict(BODY))

    block = _sad(issuance.acdc)["a"]
    assert block["d"], "the slot may not travel empty"
    assert _derives(block), "and it is the SAID of the block as it stands"


async def test_a_schema_that_offers_no_d_slot_gets_none(box, registry):
    """The non-breaking half, and the reason this is schema-directed rather than unconditional:
    a schema closing `additionalProperties` without declaring `d` refuses a credential carrying
    one, at the validation issue() runs before anchoring. Behaviour here is byte-identical to
    what it was before @9qlhzd30."""
    schema = box.learn_schema(raw=_raw(slot=False))

    issuance = await registry.issue(schema=schema, attributes=dict(BODY))

    assert "d" not in _sad(issuance.acdc)["a"]


async def test_a_schema_that_requires_an_attribute_d_becomes_issuable(box, registry):
    """@8znj834r's finding in a fourth field. There, five live schemas put `u` in the attribute
    block's required list and `Registry.issue` could not issue them at all; here it is `d`, and
    most of the published corpus requires it."""
    schema = box.learn_schema(raw=_raw(demand=True))

    issuance = await registry.issue(schema=schema, attributes=dict(BODY))

    assert _sad(issuance.acdc)["a"]["d"]


async def test_the_filled_credential_compacts_to_the_same_said(box, registry):
    """Disclosure invariance, which is the whole point of the slot: the compacted form carries
    the SAID the expanded form carried, so one issuer signature and one TEL entry stand behind
    both. A `d`-less section is fully expanded during most-compact computation and can never be
    reduced at all."""
    from keri.acdc import messaging

    schema = box.learn_schema(raw=_raw())
    issuance = await registry.issue(schema=schema, attributes=dict(BODY))
    sad = _sad(issuance.acdc)

    compact = messaging.acdcmap(israid=sad["i"], regid=sad["rd"], schema=sad["s"],
                                uuid=sad.get("u"), attribute=json.loads(json.dumps(sad["a"])),
                                compactify=True)

    assert compact.said == sad["d"], "compacting may not change the credential's identity"
    assert compact.sad["a"] == sad["a"]["d"], "and the section collapses to the slot heti filled"


async def test_nonce_false_still_fills_the_slot(box, registry):
    """`d` is structure, not privacy. `nonce=False` suppresses what heti mints to defend against
    correlation; the block's own SAID is what makes the section addressable at all, and a caller
    who suppressed nonces has not asked for a credential nobody can compact."""
    schema = box.learn_schema(raw=_raw())

    issuance = await registry.issue(schema=schema, attributes=dict(BODY), nonce=False)

    block = _sad(issuance.acdc)["a"]
    assert "u" not in block, "the nonce is suppressed"
    assert block["d"] and _derives(block), "the slot is not"


# --- nesting: where the most-compact rule becomes observable ---


async def test_a_nested_block_gets_its_own_said(box, registry):
    """The award and `sedi-id` pattern: a sub-block that is itself a `oneOf` of its SAID and its
    contents, so a holder can withhold it alone."""
    schema = box.learn_schema(raw=_raw(nested=True))

    issuance = await registry.issue(schema=schema,
                                    attributes=dict(BODY, details=dict(DETAILS)))

    details = _sad(issuance.acdc)["a"]["details"]
    assert details["d"] and _derives(details), "the inner block addresses itself"


async def test_a_declared_sub_block_the_caller_omits_changes_nothing(box, registry):
    """A compactable sub-block is usually OPTIONAL — `award` does not put `details` in its
    `required` list — so the ordinary case is a schema that declares one and a caller who has
    nothing to put in it. The section still gets its own SAID; the absent block contributes
    nothing and is not invented.

    Also the shape a holder re-issuing from an already-reduced credential would present, where
    the sub-block arrives as a bare SAID string rather than as a mapping.
    """
    schema = box.learn_schema(raw=_raw(nested=True))

    issuance = await registry.issue(schema=schema, attributes=dict(BODY))

    block = _sad(issuance.acdc)["a"]
    assert "details" not in block, "heti does not invent a block nobody supplied"
    assert block["d"] and _derives(block), "and with nothing nested, the two forms coincide"


async def test_the_attribute_sections_said_commits_to_its_compact_form(box, registry):
    """The rule that makes the section disclosable, pinned so a later refactor cannot quietly
    re-derive it over the expanded form. Measured 2026-09-15: a flat `Saider.saidify` over a
    nested block derives a DIFFERENT value than most-compact computation uses, so the flat call
    is right only by coincidence and wrong exactly where it matters."""
    schema = box.learn_schema(raw=_raw(nested=True))

    issuance = await registry.issue(schema=schema,
                                    attributes=dict(BODY, details=dict(DETAILS)))

    block = _sad(issuance.acdc)["a"]
    compact = {name: (value["d"] if name == "details" else value)
               for name, value in block.items()}
    compact["d"] = ""
    assert coring.Saider.saidify(sad=compact, label="d", kind=Kinds.json)[0].qb64 == block["d"]
    assert not _derives(block), "and therefore NOT the said of the expanded section"


# --- a caller who supplies the slot is held to it ---


async def test_a_caller_supplied_attribute_said_that_disagrees_is_refused(box, registry,
                                                                          raises_code):
    """keripy's `Saider` would overwrite it without a word, which would issue a credential
    against a belief nobody checked. Same posture @6lqnrpkh took for the rules block."""
    schema = box.learn_schema(raw=_raw())

    with raises_code(errors.MISSAIDED_ATTRIBUTES):
        await registry.issue(schema=schema,
                             attributes=dict(BODY, d="E" + "A" * 43))


async def test_a_caller_supplied_attribute_said_that_agrees_is_honoured(box, registry):
    """The other half: a caller who derived it correctly is not refused for having done heti's
    work. What they hold and what heti builds are the same block."""
    schema = box.learn_schema(raw=_raw())
    first = await registry.issue(schema=schema, attributes=dict(BODY), nonce=False)
    said = _sad(first.acdc)["a"]["d"]

    second = await registry.issue(schema=schema, attributes=dict(BODY, d=said), nonce=False)

    assert _sad(second.acdc)["a"]["d"] == said


async def test_a_non_string_attribute_said_is_a_type_error(box, registry):
    """`d` is a str when it is there at all; heti does not decide what a malformed one meant."""
    schema = box.learn_schema(raw=_raw())

    with pytest.raises(TypeError, match="`d`"):
        await registry.issue(schema=schema, attributes=dict(BODY, d=object()))


# --- the holder's act: concealing part of a section it already holds ---


async def test_conceal_reduces_a_named_sub_block_to_its_said(box, registry, holder):
    """The award schema's middle layer, which its own index.md describes as "a design intent the
    schema is shaped for, not a form you can present". It is presentable."""
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))
    full = _sad(issuance.acdc)

    reduced = produce.disclose(acdc=issuance.acdc, conceal=("a/details",))

    sad = _sad(reduced)
    assert sad["a"]["details"] == full["a"]["details"]["d"], "the block travels as its SAID"
    assert sad["a"]["awardName"] == BODY["awardName"], "and everything else still shows"
    assert sad["d"] == full["d"], "the credential keeps its identity"


async def test_conceal_reduces_the_whole_section(box, registry, holder):
    """The compact layer, named by the section's own path. Concealing the parent subsumes any
    child, so naming both is not an error."""
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))
    full = _sad(issuance.acdc)

    reduced = produce.disclose(acdc=issuance.acdc, conceal=("a", "a/details"))

    sad = _sad(reduced)
    assert sad["a"] == full["a"]["d"], "the section is its SAID"
    assert sad["d"] == full["d"], "and the credential keeps its identity"


async def test_a_concealed_credential_still_verifies(box, registry, holder, issuer):
    """The far side needs nothing built — a tampered expanded section fails the ACDC's own
    most-compact SAID check — but the property is asserted rather than assumed."""
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))
    expanded = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60.0)
    assert expanded.claims["details"]["recipientName"] == "Ada Lovelace"
    assert "d" not in expanded.claims["details"]

    reduced = produce.disclose(acdc=issuance.acdc, conceal=("a/details",))

    verdict = await box.verify_acdc(acdc=reduced, tel=issuance.chain, recency=60.0)

    assert verdict.said == _sad(issuance.acdc)["d"], "one identity behind every layer"
    assert "details" not in verdict.claims
    assert verdict.claims["awardName"] == "Widget of the Year"
    assert "d" not in verdict.claims
    assert "content" not in verdict.claims

    wholly_hidden = produce.disclose(acdc=issuance.acdc, conceal=("a",))
    hidden_verdict = await box.verify_acdc(acdc=wholly_hidden, tel=issuance.chain,
                                           recency=60.0)
    assert hidden_verdict.claims == {}
    assert len(hidden_verdict.claims) == 0


@pytest.mark.parametrize("path", (("a", "d"), ("a", "details", "d")))
async def test_a_credential_refuses_a_false_disclosed_block_said(box, registry, holder, path):
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))
    sad = _sad(issuance.acdc)
    target = sad
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = "E" + "A" * 43
    forged = GENUS + json.dumps(sad, separators=(",", ":")).encode()
    assert _sad(forged)["d"] == _sad(issuance.acdc)["d"]
    with pytest.raises(errors.BakoboError) as failure:
        await box.verify_acdc(acdc=forged, tel=issuance.chain, recency=60)
    assert failure.value.code == errors.MISSAIDED_ATTRIBUTES.code


async def test_concealing_what_the_section_does_not_carry_is_refused(box, registry, holder,
                                                                     raises_code):
    """A holder who names a block that is not there has mistaken which credential they hold, and
    returning the bytes unchanged would tell them nothing."""
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))

    with raises_code(errors.NOTHING_TO_CONCEAL):
        produce.disclose(acdc=issuance.acdc, conceal=("a/missing",))

    # And a path that is not rooted in the attribute section at all. Refused by NAME rather than
    # ignored, because `conceal` reduces `a` and nothing else: a holder reaching for `e/identity`
    # or a bare label has a model of the verb that heti does not implement, and silently
    # returning the whole credential would leave them believing they had withheld an edge.
    for astray in ("details", "e/identity", "/a", "a/"):
        with raises_code(errors.NOTHING_TO_CONCEAL):
            produce.disclose(acdc=issuance.acdc, conceal=(astray,))


async def test_conceal_and_reveal_are_not_mixed(box, registry, holder):
    """Two sections, two polarities, one verb. An aggregate withholds unless a block is revealed;
    an attribute section travels whole unless something is concealed. A call naming both is
    asking for two different credentials."""
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))

    with pytest.raises(TypeError, match="reveal"):
        produce.disclose(acdc=issuance.acdc, conceal=("a",), reveal=(2,))


async def test_conceal_refuses_a_credential_with_no_attribute_section(box, issuer, raises_code):
    """`conceal` is the attributive arm; an aggregate is reduced by `reveal`, and heti says so
    rather than silently doing nothing."""
    from .test_aggregates import BLOCKS, _raw as _aggregate_raw

    registry = await issuer.create_registry()
    schema = box.learn_schema(raw=_aggregate_raw())
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS)

    with raises_code(errors.NOTHING_TO_CONCEAL):
        produce.disclose(acdc=issuance.acdc, conceal=("a",))


async def test_conceal_is_a_sequence_of_paths(box, registry, holder):
    """The programmer errors, refused as TypeErrors before anything is parsed."""
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))

    for bad in ("a", b"a", 3, {"a": 1}):
        with pytest.raises(TypeError, match="conceal"):
            produce.disclose(acdc=issuance.acdc, conceal=bad)
    with pytest.raises(TypeError, match="conceal"):
        produce.disclose(acdc=issuance.acdc, conceal=(3,))


# --- what the envelope reports, and what both issue paths share ---


async def test_the_block_said_is_not_reported_as_a_nonce(box, registry):
    """``Issuance.nonced`` says which NONCE slots heti minted into, and the block SAID is not one.

    The distinction is the field's whole value. A missing nonce is invisible on the wire and
    leaves the credential's public `td` confirmable by guesswork, which is why a caller has to be
    told; a block SAID sits in `a.d` where anyone can read it and recompute it. Widening the
    tuple to "things heti filled in" would make a published field promise something else.

    Asserted at the function rather than through a verb because this is the seam BOTH issue
    paths now share — the group ceremony's own row is in ``test_group_registry.py``, against the
    same schema, so the two fail together if they ever drift apart again.
    """
    from heti.anchored.produce import registries

    schema = box.learn_schema(raw=_raw(nested=True))
    schemer = box._schema(schema)

    uuid, attrs, nonced = registries._minted(schemer, dict(BODY, details=dict(DETAILS)),
                                             None, None)

    assert uuid, "the top level is nonced where the schema offers a slot"
    assert _derives(attrs) is False, "the section's own said commits to its compact form"
    assert attrs["details"]["d"], "and the nested block addresses itself"
    assert nonced == ("u", "a.u", "a.details.u"), "every nonce, and only the nonces"


# --- what PR #11's review found: three ways the slot could commit to the wrong block ---


async def test_an_issuee_that_contradicts_the_block_is_refused(box, registry, holder):
    """A caller passing BOTH `issuee=` and an `i` in `attributes` was building two credentials.

    `_minted` left the caller's `i` in place and derived the block SAID over it; `acdcmap` then
    overwrote `i` with `iseaid` afterwards. The wire carried one issuee and `a.d` committed to
    another, so the block SAID verified against nothing — the same defect as deriving before the
    injection, reached from the other side. Refused rather than silently preferring one, which is
    the posture `_aggregated` already takes for an aggregate block carrying its own `i`.
    """
    schema = box.learn_schema(raw=_raw())

    with pytest.raises(TypeError, match="issuee"):
        await registry.issue(schema=schema, issuee=holder.aid,
                             attributes=dict(BODY, i="E" + "A" * 43))


async def test_an_issuee_matching_the_block_is_not_a_conflict(box, registry, holder):
    """Only a DISAGREEMENT is refused. A caller who names the same party twice has said one
    thing twice, and heti does not make them choose which spelling to drop."""
    schema = box.learn_schema(raw=_raw())

    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, i=holder.aid))

    block = _sad(issuance.acdc)["a"]
    assert block["i"] == holder.aid
    assert block["d"] and _derives(block), "and the slot commits to the block as it ships"


async def test_a_schema_with_no_d_gets_no_nested_nonce_either(box, registry):
    """The byte-for-byte promise, which the nested nonce was quietly breaking.

    A nested block's nonce exists to protect it once WITHHELD, and a section that cannot compact
    can never withhold one — so on a schema declaring no `a.d` the nonce buys nothing and its
    only effect is to change bytes for a schema that asked for none of this. Worse, `_minted`
    returned before deriving any `d`, so the nested block got a nonce and no SAID at all.

    The sub-block is optional here because the demanding variant is a schema contradicting
    itself — a compactable sub-block inside a section that cannot compact — and the validator
    refuses it outright, which is its own correct answer rather than this row's subject.
    """
    schema = box.learn_schema(raw=_raw(slot=False, nested=True, inner_demand=False))

    issuance = await registry.issue(schema=schema,
                                    attributes=dict(BODY, details=dict(DETAILS)))

    block = _sad(issuance.acdc)["a"]
    assert "d" not in block, "the section declares no slot and gets none"
    assert "u" not in block["details"], "so the nested block gets no nonce either"
    assert "d" not in block["details"], "and certainly no half-filled envelope"


async def test_a_plain_nested_object_is_not_treated_as_a_disclosure_block(box, registry):
    """`_inner` accepted any object whose properties mention `d`, which is not what makes a block
    compactable — the two ARMS are. A schema with an ordinary nested object that happens to carry
    an application field called `d` would have had that value overwritten with a SAID, and
    `conceal` would have offered to hide data that is not a disclosure block at all.
    """
    from heti.anchored.produce import schemas

    both_arms = {"oneOf": [{"type": "string"},
                           {"type": "object",
                            "properties": {"d": {"type": "string"}}}]}
    object_only = {"type": "object",
                   "properties": {"d": {"type": "string"}, "note": {"type": "string"}}}
    # Two arms, but neither is a disclosure block: an ordinary field that may be given as a
    # string or spelled out as an object. The `oneOf` alone must not make it compactable.
    two_armed_but_plain = {"oneOf": [{"type": "string"},
                                     {"type": "object",
                                      "properties": {"note": {"type": "string"}}}]}
    block = {"properties": {"d": {"type": "string"}, "real": both_arms,
                            "plain": object_only, "either": two_armed_but_plain}}

    assert list(schemas._inner(block)) == ["real"], "only the two-armed declaration is a block"
    fixed = {"type": "object", "required": ["d", "u", "value"],
             "properties": {"d": {"type": "string"}, "u": {"type": "string"},
                            "value": {"type": "string"}}}
    block["properties"]["fixed"] = fixed
    assert list(schemas._fixed_inner(block)) == ["fixed"]


@pytest.mark.parametrize("claimed", ["application data", ""])
async def test_a_plain_nested_d_is_refused_because_keripy_treats_it_as_a_said(
        box, registry, raises_code, claimed):
    """The wire compactor treats every nested d as a SAID, even for an object-only schema."""
    raw = json.loads(_raw(demand=True))
    arm = raw["properties"]["a"]["oneOf"][1]
    arm["properties"]["plain"] = {"type": "object", "properties": {
        "d": {"type": "string"}, "note": {"type": "string"}}}
    schema = box.learn_schema(raw=scheming.Schemer(sed={**raw, "$id": ""}).raw)
    before = registry._lockbox._hab(registry._aid).kever.sner.num
    with raises_code(errors.UNDECLARED_ATTRIBUTE_SAID) as caught:
        await registry.issue(schema=schema, attributes={"awardName": "prize",
                                                        "plain": {"d": claimed,
                                                                  "note": "hello"}})
    assert "a/plain" in caught.value.detail
    assert registry._lockbox._hab(registry._aid).kever.sner.num == before


async def test_a_deeper_plain_d_is_refused_before_the_wire_compactor(box, registry,
                                                                    raises_code):
    raw = json.loads(_raw(demand=True))
    arm = raw["properties"]["a"]["oneOf"][1]
    arm["properties"]["plain"] = {"type": "object", "properties": {
        "nested": {"type": "object", "properties": {"d": {"type": "string"}}}}}
    schema = box.learn_schema(raw=scheming.Schemer(sed={**raw, "$id": ""}).raw)

    with raises_code(errors.UNDECLARED_ATTRIBUTE_SAID) as caught:
        await registry.issue(schema=schema, attributes={"awardName": "prize",
                                                        "plain": {"nested": {"d": ""}}})
    assert "a/plain/nested" in caught.value.detail


@pytest.mark.parametrize("plain,path", (
    ({"d": "application-id", "note": "hello"}, "a/plain"),
    ({"d": 7, "note": "hello"}, "a/plain"),
    ({"items": [{"d": "application-id"}]}, "a/plain/items/0"),
))
async def test_a_section_without_d_refuses_an_unverified_nested_d_before_anchor(
        box, registry, raises_code, plain, path):
    raw = json.loads(_raw(slot=False))
    raw["properties"]["a"]["oneOf"][1]["properties"]["plain"] = {"type": "object"}
    schema = box.learn_schema(raw=scheming.Schemer(sed={**raw, "$id": ""}).raw)
    before_kel = registry._lockbox._hab(registry._aid).kever.sner.num
    before_chain = registry.chain()

    with raises_code(errors.MISSAIDED_ATTRIBUTES) as caught:
        await registry.issue(schema=schema, attributes={"awardName": "prize", "plain": plain})

    assert path in caught.value.detail
    assert registry._lockbox._hab(registry._aid).kever.sner.num == before_kel
    assert registry.chain() == before_chain


async def test_a_section_without_d_preserves_a_correct_nested_said(box, registry):
    from keri.core.mapping import Compactor

    raw = json.loads(_raw(slot=False))
    raw["properties"]["a"]["oneOf"][1]["properties"]["plain"] = {"type": "object"}
    schema = box.learn_schema(raw=scheming.Schemer(sed={**raw, "$id": ""}).raw)
    plain = {"d": "", "note": "hello"}
    computed = Compactor(mad=plain, makify=True, kind=Kinds.json)
    computed.compact()
    plain["d"] = computed.said

    issuance = await registry.issue(schema=schema, attributes={"awardName": "prize",
                                                               "plain": plain})
    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60)
    assert "d" not in _sad(issuance.acdc)["a"]
    assert verdict.claims["plain"] == {"note": "hello"}


async def test_a_section_with_d_checks_mappings_inside_lists_before_anchor(
        box, registry, raises_code):
    raw = json.loads(_raw(demand=True))
    raw["properties"]["a"]["oneOf"][1]["properties"]["plain"] = {"type": "object"}
    schema = box.learn_schema(raw=scheming.Schemer(sed={**raw, "$id": ""}).raw)
    before_kel = registry._lockbox._hab(registry._aid).kever.sner.num
    before_chain = registry.chain()

    with raises_code(errors.MISSAIDED_ATTRIBUTES) as caught:
        await registry.issue(schema=schema,
                             attributes={"awardName": "prize",
                                         "plain": {"items": [{"d": "application-id"}]}})

    assert "a/plain/items/0" in caught.value.detail
    assert registry._lockbox._hab(registry._aid).kever.sner.num == before_kel
    assert registry.chain() == before_chain


async def test_a_nested_said_that_disagrees_is_refused_like_the_sections_own(box, registry,
                                                                            raises_code):
    """`_saidified` reset every nested `d` to empty and re-derived it, so a caller's stale or
    wrong sub-block SAID was silently replaced and the credential issued for data other than what
    they thought they were claiming. The section's own `d`, the rules block and the edge section
    all fail closed on a supplied mismatch; the nested block was the one that did not.
    """
    schema = box.learn_schema(raw=_raw(nested=True))

    with raises_code(errors.MISSAIDED_ATTRIBUTES) as caught:
        await registry.issue(schema=schema,
                             attributes=dict(BODY, details=dict(DETAILS, d="E" + "A" * 43)))
    assert "a/details" in caught.value.detail, "and it names which block disagreed"


async def test_a_nested_said_that_agrees_is_honoured(box, registry):
    """The other half, as for the section: a caller who derived it correctly is not refused for
    having done heti's work."""
    schema = box.learn_schema(raw=_raw(nested=True))
    first = await registry.issue(schema=schema, attributes=dict(BODY, details=dict(DETAILS)))
    inner = _sad(first.acdc)["a"]["details"]

    # The whole block back, nonce and all — which is what a holder re-issuing from a credential
    # it already has actually holds. Its `u` is the caller's now, so heti mints none over it, and
    # the `d` it carries is exactly what these contents derive.
    second = await registry.issue(schema=schema,
                                  attributes=dict(BODY, details=dict(inner)))

    assert _sad(second.acdc)["a"]["details"]["d"] == inner["d"]


async def test_a_non_string_nested_said_is_a_type_error(box, registry):
    """Same posture as the section's: heti does not decide what a malformed `d` meant."""
    schema = box.learn_schema(raw=_raw(nested=True))

    with pytest.raises(TypeError, match="a/details"):
        await registry.issue(schema=schema,
                             attributes=dict(BODY, details=dict(DETAILS, d=7)))


async def test_disclosing_an_attribute_credential_naming_nothing_is_refused(box, registry,
                                                                            holder):
    """A call that asks for nothing is refused by name, and the refusal says which verb applies.

    Before, it fell through to the aggregate arm and complained that the credential carried no
    `A` section — true, unhelpful, and describing a shape the caller never mentioned. Returning
    the credential whole would be worse: this module refuses what it cannot reduce precisely
    because a caller who asked for a disclosure and got everything back cannot tell.
    """
    schema = box.learn_schema(raw=_raw(nested=True))
    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    attributes=dict(BODY, details=dict(DETAILS)))

    with pytest.raises(TypeError, match="conceal"):
        produce.disclose(acdc=issuance.acdc)

    # And once the section IS compacted there is no `a` mapping left to recognise, so the same
    # empty call falls to the aggregate wording. A holder re-reducing something already reduced
    # is the realistic way here: the credential is genuinely as small as this verb can make it.
    already = produce.disclose(acdc=issuance.acdc, conceal=("a",))
    with pytest.raises(TypeError, match="aggregate section"):
        produce.disclose(acdc=already)
