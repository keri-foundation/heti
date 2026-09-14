"""Issuing an aggregate credential, and reducing one to a partial disclosure (@4trv8p9d, @4wyvymuw).

heti has verified aggregates since `189ade0` and could not issue one (tick ``76zz``), so
bakobo/schema published a `sedi-age` nothing in the estate could mint and arf-interop stood one up
by hand in its own fixtures. These rows close the produce side.

Two properties @u75gb3uv pins govern the shape and are asserted rather than assumed. The fork's
``SerderACDC.iseaid`` reads ``sad["A"][1]["i"]`` and nothing else, so the issuee block goes at
element 1 or the credential is untargeted to every keripy reader. And a WITHHELD issuee block is
indistinguishable from no issuee at all — tick ``4gnp`` — which is why
:func:`heti.anchored.produce.disclose` never withholds element 1, and why a targeted aggregate's
schema is expected to require it.
"""

import json

import pytest
from keri.acdc.regeventing import vet
from keri import kering
from keri.core import Counter, Noncer, scheming, serdering
from keri.core.mapping import Aggor
from keri.kering import Kinds, Version

from heti.anchored import produce
from heti.anchored.produce import errors

NONE = dict(witnesses=(), toad=0)

GENUS = bytes(Counter.makeGVC(version=Version))

BLOCKS = ({"ageOver18": True}, {"ageOver21": True}, {"ageOver65": False})
"""Three threshold claims, the sedi-age shape: booleans a holder reveals one of."""


def _raw(*, demand_issuee: bool) -> bytes:
    """A schema over the aggregate form.

    ``demand_issuee`` writes the requirement @4trv8p9d puts on a TARGETED aggregate's schema: a
    disclosure that withholds element 1 must fail validation before targeting is ever considered,
    because ``iseaid`` cannot tell a withheld issuee from an absent one. Expressed with
    ``prefixItems``, which is how draft 2020-12 says "the second element, specifically".
    """
    block = {"type": "object", "required": ["d", "u", "i"],
             "properties": {"d": {"type": "string"}, "u": {"type": "string"},
                            "i": {"type": "string"}}}
    aggregate = {"type": "array", "minItems": 2}
    if demand_issuee:
        aggregate["prefixItems"] = [{"type": "string"}, block]
    return scheming.Schemer(sed={
        "$id": "",
        "title": "What the aggregate suite issues about",
        "type": "object",
        "properties": {"A": aggregate},
        "required": ["A"],
    }).raw


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as opened:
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


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=_raw(demand_issuee=False))


def _sad(acdc: bytes):
    return serdering.SerderACDC(raw=acdc[len(GENUS):]).sad


def _serder(acdc: bytes):
    return serdering.SerderACDC(raw=acdc[len(GENUS):])


def _events(pinned: bytes) -> list[bytes]:
    rest, found = pinned[len(GENUS):], []
    while rest:
        serder = serdering.SerderACDC(raw=rest)
        found.append(rest[:serder.size])
        rest = rest[serder.size:]
    return found


# --- issuance: the shape, and what choosing acm over acg bought ---


async def test_an_aggregate_issues_as_an_acm_that_vets_to_issued(box, issuer, registry, holder,
                                                                 schema):
    """@4trv8p9d's shape, end to end. ``acm`` rather than ``acg`` so ``rd`` is present and the
    credential rides a registry; the issuee block at element 1 so the fork can read it."""
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    serder = _serder(issuance.acdc)
    assert serder.ilk == "acm" and serder.kind == "JSON"
    assert serder.sad["rd"] == registry.regid
    assert "a" not in serder.sad, "a and A are an alternate pair; an aggregate has no attributes"
    assert serder.iseaid == holder.aid, "the fork resolves the issuee, positionally at A[1]"
    assert serder.sad["A"][1]["i"] == holder.aid

    rip, upd = _events(issuance.chain)
    record = vet(rip, [upd], db=box._hby.db, acdc=issuance.acdc[len(GENUS):])
    assert record.state == "issued" and record.acdc == serder.said


async def test_every_block_is_nonced_whatever_the_schema_says(box, registry, holder, schema):
    """Unconditional, unlike the attribute section's slot-directed rule (@8znj834r). In an
    aggregate the nonce is structure rather than defence: a withheld block travels as a bare
    SAID, so an unnonced aggregate is a selective disclosure that discloses everything."""
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    blocks = _sad(issuance.acdc)["A"][1:]
    assert len(blocks) == 1 + len(BLOCKS), "the issuee block plus one per claim"
    for block in blocks:
        assert Noncer(qb64=block["u"]).qb64 == block["u"]
    assert len({block["u"] for block in blocks}) == len(blocks), "one nonce per block, not one"
    assert issuance.nonced == ("A",)


async def test_a_caller_supplied_block_nonce_is_honoured(box, registry, holder, schema):
    mine = Noncer().qb64

    issuance = await registry.issue(schema=schema, issuee=holder.aid,
                                    aggregate=({"u": mine, "ageOver18": True},))

    assert _sad(issuance.acdc)["A"][2]["u"] == mine


async def test_an_issued_aggregate_can_be_revoked(box, registry, holder, schema):
    """The row that pays for choosing ``acm`` over ``acg``. An aggregate anchored directly has no
    registry and can never be revoked, which left arf-interop with expiry as its only control
    (@o2rwvtrb); this one rides a TEL like every other heti credential."""
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    revocation = await registry.revoke(said=_serder(issuance.acdc).said)

    rip, issued, revoked = _events(revocation.chain)
    record = vet(rip, [issued, revoked], db=box._hby.db)
    assert record.state == "revoked"


# --- issuance: the refusals ---


async def test_attributes_and_aggregate_are_an_alternate_pair(box, registry, schema):
    """Mirrors ``acdcmap``'s own rule rather than inventing a second one: exactly one."""
    with pytest.raises(TypeError):
        await registry.issue(schema=schema, attributes={"name": "Zork"}, aggregate=BLOCKS)
    with pytest.raises(TypeError):
        await registry.issue(schema=schema)


async def test_nonce_false_with_an_aggregate_is_refused_by_name(box, registry, holder, schema):
    """Suppression is available for the attribute section and meaningless here, so it refuses
    rather than quietly producing a credential whose selective disclosure is not selective."""
    with pytest.raises(TypeError):
        await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid, nonce=False)


async def test_an_untargeted_aggregate_may_not_smuggle_an_issuee(box, registry, schema):
    """An aggregate naming no issuee is an affidavit and is allowed. What is refused is a caller
    block carrying ``i`` with no ``issuee=``: it would land at an element the fork does not read
    as the issuee, producing a credential that names a party and is untargeted to every reader —
    tick ``4gnp``'s second caution, closed at the only place heti controls it."""
    untargeted = await registry.issue(schema=schema, aggregate=BLOCKS)
    assert _serder(untargeted.acdc).iseaid is None

    with pytest.raises(TypeError):
        await registry.issue(schema=schema, aggregate=({"i": "EAAA", "ageOver18": True},))


async def test_aggregate_must_be_a_sequence_of_mappings(box, registry, schema):
    for bad in ("blocks", ({"ok": True}, "not a block"), ()):
        with pytest.raises(TypeError):
            await registry.issue(schema=schema, aggregate=bad)


# --- disclosure: the holder's own act on bytes it already holds (@4wyvymuw) ---


async def test_disclose_withholds_what_it_was_not_asked_for(box, registry, holder, schema):
    """The SAID is unchanged, because an ACDC's SAID commits to its most compact form and the
    aggregate section *is* the agid there. Withheld blocks travel as bare SAIDs."""
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)
    full = _serder(issuance.acdc)

    reduced = produce.disclose(acdc=issuance.acdc, reveal=(2,))

    assert reduced.startswith(GENUS)
    part = _serder(reduced)
    assert part.said == full.said, "the SAID survives the reduction"
    assert part.sad["A"][0] == full.sad["A"][0], "and so does the agid it presents"
    assert part.sad["A"][2] == full.sad["A"][2], "the block asked for, in full"
    assert isinstance(part.sad["A"][3], str), "the rest, as bare SAIDs"
    assert len(reduced) < len(issuance.acdc)


async def test_disclose_always_reveals_the_issuee_block(box, registry, holder, schema):
    """heti's half of tick ``4gnp``. ``iseaid`` returns None for a withheld issuee block exactly
    as it does for an absent one, so a verb that could withhold element 1 would hand a holder a
    way to turn its own targeted credential into an affidavit — and hand a stranger the same."""
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    reduced = produce.disclose(acdc=issuance.acdc, reveal=(2,))

    assert _serder(reduced).iseaid == holder.aid


async def test_a_disclosure_that_withholds_the_issuee_fails_a_schema_that_demands_it(
        box, issuer, holder):
    """@4trv8p9d's other half, proved as evidence for bakobo/schema rather than as heti
    behaviour: a schema CAN express "element 1 is an object with an ``i``", and a hand-built
    disclosure that withholds it is refused by the schema before targeting is considered."""
    schema = box.learn_schema(raw=_raw(demand_issuee=True))
    registry = await issuer.create_registry()
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    full = _serder(issuance.acdc)
    aggor = Aggor(ael=json.loads(json.dumps(full.sad["A"])), kind=Kinds.json)
    stripped, _ = aggor.disclose(indices=[2])
    withheld = serdering.SerderACDC(sad=dict(full.sad, A=stripped), makify=True)

    schemer = box._schema(schema)
    schemer.verify(raw=_serder(issuance.acdc).raw), "the control: the full credential fits"
    with pytest.raises(kering.ValidationError) as caught:
        schemer.verify(raw=withheld.raw)
    assert "prefixItems" in str(caught.value) or "not of type 'object'" in str(caught.value), \
        "refused for withholding element 1, not for some unrelated malformation"


async def test_a_withheld_block_is_not_guessable(box, registry, holder, schema):
    """What the per-block nonce buys, as an attack rather than a claim. A withheld block travels
    as its SAID; an observer who knows the claim's shape reconstructs a candidate and compares.
    Measured 2026-09-13 and kept here so the next change to the aggregate path cannot quietly
    drop the nonces and still pass."""
    issuance = await registry.issue(schema=schema, aggregate=({"ageOver21": True},),
                                    issuee=holder.aid)
    withheld = _sad(produce.disclose(acdc=issuance.acdc, reveal=()))["A"][2]
    assert isinstance(withheld, str), "the block under attack is the withheld one"

    def guessed(block):
        # `d` first, the order heti builds a block in: a field map is ordered, so a guess that
        # reconstructs the right content in the wrong order fails for the wrong reason.
        return Aggor(ael=["", {"d": "", **block}], makify=True, kind=Kinds.json).ael[1]["d"]

    bare = Aggor(ael=["", {"d": "", "i": holder.aid}, {"d": "", "ageOver21": True}],
                 makify=True, kind=Kinds.json)
    assert guessed({"ageOver21": True}) == bare.ael[2]["d"], \
        "the control: without a nonce the withheld block's SAID falls to a guess"

    for guess in (True, False):
        assert guessed({"ageOver21": guess}) != withheld, "and the nonce is what stops it"


async def test_a_partial_disclosure_binds_its_presenter_end_to_end(box, issuer, holder, schema):
    """The acceptance oracle bakobo/schema asked for: mint, open a registry, issue an aggregate,
    disclose a subset, convey it over IPEX, and have the verifier re-derive the AGID to the value
    the credential presents while binding the presenter it was issued to."""
    registry = await issuer.create_registry()
    verifier = await box.mint(**NONE)
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    reduced = produce.disclose(acdc=issuance.acdc, reveal=(2,))
    wire = holder.grant(acdc=reduced, tel=issuance.chain, recipient=verifier.aid)

    result = await verifier.admit(grant=wire, recency=60)

    assert result.presenter == holder.aid
    assert result.verdict.state == "issued"
    assert isinstance(_sad(result.acdc)["A"][3], str), "and the withheld block stayed withheld"


async def test_a_stranger_cannot_present_a_partial_disclosure(box, issuer, holder, schema,
                                                              raises_code):
    """I5's row over a reduced aggregate. The reduction must not be a laundering step."""
    registry = await issuer.create_registry()
    verifier = await box.mint(**NONE)
    stranger = await box.mint(**NONE)
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    reduced = produce.disclose(acdc=issuance.acdc, reveal=(2,))
    wire = stranger.grant(acdc=reduced, tel=issuance.chain, recipient=verifier.aid)

    with raises_code(errors.STRANGER_PRESENTER):
        await verifier.admit(grant=wire, recency=60)


async def test_disclose_refuses_what_it_cannot_reduce(box, registry, holder, schema):
    """An attributive ACDC has no aggregate to reduce, and saying so by name beats returning the
    bytes unchanged — a caller who asked for a disclosure and got the whole credential back would
    have no way to tell."""
    attributive = box.learn_schema(raw=scheming.Schemer(sed={
        "$id": "", "title": "attributive", "type": "object",
        "properties": {"a": {"type": "object"}}, "required": ["a"]}).raw)
    issuance = await registry.issue(schema=attributive, attributes={"name": "Zork"})

    with pytest.raises(TypeError):
        produce.disclose(acdc=issuance.acdc, reveal=(1,))
    with pytest.raises(TypeError):
        produce.disclose(acdc=b"not an acdc", reveal=())
    with pytest.raises(TypeError):
        produce.disclose(acdc="not bytes at all", reveal=())
    for bad in (3, "12", {1: 2}):
        with pytest.raises(TypeError):
            produce.disclose(acdc=issuance.acdc, reveal=bad)
    with pytest.raises(TypeError):
        # a bool is an int in Python and names no position; the index check says so by name
        produce.disclose(acdc=issuance.acdc, reveal=(True,))


async def test_an_aggregate_takes_a_top_level_nonce_from_its_schema_too(box, issuer, holder):
    """The top-level ``u`` is schema-directed for both sections (@8znj834r); only the per-block
    nonces are unconditional. A schema offering the slot gets one here as well."""
    raw = json.loads(_raw(demand_issuee=False))
    raw["properties"]["u"] = {"type": "string"}
    schema = box.learn_schema(raw=scheming.Schemer(sed=dict(raw, **{"$id": ""})).raw)
    registry = await issuer.create_registry()

    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    assert Noncer(qb64=_sad(issuance.acdc)["u"])
    assert issuance.nonced == ("u", "A"), "both slots named, not just the blocks"


async def test_disclose_refuses_bytes_that_trail_the_credential(box, registry, holder, schema):
    """Copilot review on PR #9. A parse that reads the first ACDC and ignores what follows would
    accept `credential + anything` and return a disclosure of something other than what it was
    handed. `verifying._acdc` already refuses a trailing remainder by name (verifying.py:182);
    a second door into the same bytes owes the same check, or the set of doors is not complete.
    """
    issuance = await registry.issue(schema=schema, aggregate=BLOCKS, issuee=holder.aid)

    with pytest.raises(TypeError) as caught:
        produce.disclose(acdc=issuance.acdc + b"trailing", reveal=(2,))
    assert "trail" in str(caught.value)
