"""Nonce minting at issuance: the schema says where one goes, heti fills every slot (@8znj834r).

The node this suite proves separates two privacy properties `registries.py:127` had conflated.
@895yr58n deferred *registry state* blinding and still does, on tick ``7vhf``; what is decided
here is the credential's own nonce, and the public-registry ruling is what makes it load-bearing
rather than decorative — a public ``upd`` publishes the ACDC's SAID as ``td``, so an observer who
knows issuer, registry, schema and issuee confirms a guessed attribute by recomputing that SAID.
`test_a_public_td_no_longer_confirms_a_guessed_attribute` is that attack, kept as a row rather
than as a session's throwaway probe.

The rule is schema-directed and so is non-breaking by construction: a schema declaring no ``u``
gets no ``u``, which is why the rest of the produce suite did not move when this landed.
"""

import json

import pytest
from keri.acdc import messaging
from keri.core import Noncer, scheming, serdering

from heti.anchored import produce
from heti.anchored.produce import errors, registries

from .witnesses import DROP, PASS, Pool

NONE = dict(witnesses=(), toad=0)

ATTRS = {"name": "Zork"}


def _raw(*, top_u: bool, block_u: str | None, extra=None) -> bytes:
    """A schema over this suite's one attribute, varying only where it offers a ``u`` slot.

    ``block_u`` is ``None`` for a block that declares none, ``"declared"`` for one that permits a
    nonce, and ``"required"`` for one that demands it — the posture five of bakobo/schema's live
    schemas take, and the reason issuance could not reach them before this node.
    """
    block = {
        "type": "object",
        "properties": {"d": {"type": "string"}, "i": {"type": "string"},
                       "name": {"type": "string"}},
        "required": ["name"],
    }
    if block_u is not None:
        block["properties"]["u"] = {"type": "string"}
        if block_u == "required":
            block["required"] = ["name", "u"]
    sed = {
        "$id": "",
        "title": "What the nonce suite issues about",
        "type": "object",
        "properties": {"a": {"oneOf": [{"type": "string"}, block]}},
        "required": ["a"],
    }
    if top_u:
        sed["properties"]["u"] = {"type": "string"}
    sed.update(extra or {})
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


def _sad(issuance):
    from keri.core import Counter
    from keri.kering import Version
    genus = bytes(Counter.makeGVC(version=Version))
    return serdering.SerderACDC(raw=issuance.acdc[len(genus):]).sad


# --- the slots the schema offers, and only those ---


async def test_a_schema_that_declares_a_top_level_u_gets_one(box, registry):
    """The top-level nonce: minted because the schema said there is a place for it."""
    schema = box.learn_schema(raw=_raw(top_u=True, block_u=None))

    issuance = await registry.issue(schema=schema, attributes=ATTRS)

    sad = _sad(issuance)
    assert Noncer(qb64=sad["u"]).qb64 == sad["u"], "a real qb64 nonce, not a filler string"
    assert issuance.nonced == ("u",), "the Issuance names the slot it filled"


async def test_a_schema_that_declares_an_attribute_block_u_gets_one(box, registry):
    """The attribute-block nonce, found through the same ``oneOf`` walk the TUI uses (@29fgxphv)."""
    schema = box.learn_schema(raw=_raw(top_u=False, block_u="declared"))

    issuance = await registry.issue(schema=schema, attributes=ATTRS)

    sad = _sad(issuance)
    assert "u" not in sad, "the top level offered no slot"
    assert Noncer(qb64=sad["a"]["u"]).qb64 == sad["a"]["u"]
    assert issuance.nonced == ("a.u",)


async def test_a_schema_that_offers_no_slot_gets_no_nonce(box, registry):
    """Non-breaking by construction: this is the shape the rest of the produce suite issues."""
    schema = box.learn_schema(raw=_raw(top_u=False, block_u=None))

    issuance = await registry.issue(schema=schema, attributes=ATTRS)

    sad = _sad(issuance)
    assert "u" not in sad and "u" not in sad["a"]
    assert issuance.nonced == (), "an empty tuple is heti saying it minted nothing"


async def test_a_schema_that_requires_an_attribute_u_becomes_issuable(box, registry):
    """The row that makes this node worth building rather than merely right.

    `face-to-face`, `proof-of-control-1.1.0`, `sedi-guardian`, `sedi-id` and
    `sedi-present-age-portrait` all put ``u`` in their attribute block's ``required`` list, and
    ``Registry.issue`` had no parameter that could put one there — so heti refused its own
    corpus at `registries.py:146`, before anything anchored. The nonce is the missing parameter,
    not a privacy nicety.
    """
    schema = box.learn_schema(raw=_raw(top_u=False, block_u="required"))

    issuance = await registry.issue(schema=schema, attributes=ATTRS)

    assert Noncer(qb64=_sad(issuance)["a"]["u"])


async def test_two_issuances_do_not_share_a_nonce(box, registry):
    """Entropy is real. A constant would satisfy every other row in this file."""
    schema = box.learn_schema(raw=_raw(top_u=True, block_u="declared"))

    first = _sad(await registry.issue(schema=schema, attributes=ATTRS))
    second = _sad(await registry.issue(schema=schema, attributes=ATTRS))

    assert first["u"] != second["u"] and first["a"]["u"] != second["a"]["u"]


# --- the caller's overrides ---


async def test_a_caller_supplied_attribute_nonce_is_honoured(box, registry):
    """The caller's own blinding rides the mapping it already passes, and heti does not overwrite
    it — a holder-negotiated nonce is the caller's to choose."""
    schema = box.learn_schema(raw=_raw(top_u=False, block_u="declared"))
    mine = Noncer().qb64

    issuance = await registry.issue(schema=schema, attributes=dict(ATTRS, u=mine))

    assert _sad(issuance)["a"]["u"] == mine
    assert issuance.nonced == (), "heti filled no slot; the caller did"


async def test_nonce_pins_the_top_level_value(box, registry):
    """``nonce=`` names the top-level value, exactly as ``create_registry(nonce=)`` does."""
    schema = box.learn_schema(raw=_raw(top_u=True, block_u=None))
    mine = Noncer().qb64

    issuance = await registry.issue(schema=schema, attributes=ATTRS, nonce=mine)

    assert _sad(issuance)["u"] == mine


async def test_nonce_false_suppresses_every_slot(box, registry):
    """The override @8znj834r promises: a caller who wants no nonces says so once."""
    schema = box.learn_schema(raw=_raw(top_u=True, block_u="declared"))

    issuance = await registry.issue(schema=schema, attributes=ATTRS, nonce=False)

    sad = _sad(issuance)
    assert "u" not in sad and "u" not in sad["a"]
    assert issuance.nonced == ()


async def test_nonce_false_against_a_schema_that_demands_one_still_refuses_by_name(
        box, registry, raises_code):
    """Suppression does not smuggle an invalid credential past validation: the schema still
    judges, and the refusal is the one Y7 already names rather than a new failure mode."""
    schema = box.learn_schema(raw=_raw(top_u=False, block_u="required"))

    with raises_code(errors.SCHEMA_MISMATCH):
        await registry.issue(schema=schema, attributes=ATTRS, nonce=False)


async def test_nonce_must_be_a_string_or_false(box, registry):
    """``True`` is refused alongside the nonsense, deliberately: minting where the schema offers a
    slot is what saying nothing already means, and two spellings for one behaviour is how a knob
    starts meaning something different to each caller."""
    schema = box.learn_schema(raw=_raw(top_u=True, block_u=None))

    for bad in (42, True, b"nonce"):
        with pytest.raises(TypeError):
            await registry.issue(schema=schema, attributes=ATTRS, nonce=bad)


# --- what the nonce actually buys, as an attack rather than as a claim ---


async def test_a_public_td_no_longer_confirms_a_guessed_attribute(box, facet, registry):
    """@895yr58n makes registry state public, so the ``upd`` publishes this credential's SAID in
    the clear. Without a nonce that SAID is a confirmation oracle: an observer who knows issuer,
    registry, schema and issuee reconstructs a candidate ACDC from a guess and compares.

    Measured 2026-09-13 and kept here because a probe run in a session and thrown away leaves the
    next change unprotected. The unnonced half is asserted too — the attack has to be real for the
    defence to mean anything.
    """
    holder = await box.mint(**NONE)
    bare = box.learn_schema(raw=_raw(top_u=False, block_u=None))
    salted = box.learn_schema(raw=_raw(top_u=True, block_u=None))

    def guess(schema_said, said):
        # Built through `_minted`, exactly as heti builds it, because the attacker is assumed to
        # have read heti's source and an under-powered probe would make the row pass for the
        # wrong reason. This matters since @9qlhzd30: heti now fills the block's `d`, and a probe
        # that omitted the slot would stop matching and look like the attack had been defeated.
        # It has not been. `d` is a deterministic function of the block's contents, so an
        # attacker derives it from the same guess — the nonce is still the only defence here, and
        # claiming otherwise would be claiming a privacy property heti does not deliver.
        schemer = box._schema(schema_said)
        _, attrs, _ = registries._minted(schemer, dict(ATTRS), None, None, holder.aid)
        probe = messaging.acdcmap(israid=facet.aid, regid=registry.regid, schema=schema_said,
                                  attribute=attrs, iseaid=holder.aid)
        return probe.said == said

    unnonced = await registry.issue(schema=bare, attributes=ATTRS, issuee=holder.aid)
    assert guess(bare, _sad(unnonced)["d"]), "the attack works, which is why the nonce is needed"

    nonced = await registry.issue(schema=salted, attributes=ATTRS, issuee=holder.aid)
    assert not guess(salted, _sad(nonced)["d"]), "and the nonce breaks it"


# --- the resume path, which the nonce is in a position to break ---


async def test_a_nonced_issuance_short_of_toad_is_still_resumed_by_the_retry(box, pool):
    """Y4's row, with a schema that offers a nonce slot.

    The settle-then-stop contract (@0jqunqv7) recognises a resume by rebuilding the ACDC and
    comparing its SAID with the ``td`` the settled ``upd`` committed to. That comparison was
    sound only while the ACDC was a pure function of the caller's arguments — a freshly minted
    nonce makes the retry's SAID differ from the one already anchored, so the resume would be
    read as somebody else's work and refused with PRIOR_SETTLED.
    """
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    schema = box.learn_schema(raw=_raw(top_u=True, block_u="declared"))
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await registry.issue(schema=schema, attributes=ATTRS, timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    written = box._hab(facet.aid).kever.sner.num

    pool.set(witnesses[1], PASS)
    issuance = await registry.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    assert box._hab(facet.aid).kever.sner.num == written, "the retry wrote no second event"
    assert Noncer(qb64=_sad(issuance)["u"]), "and it came back with the credential, not a refusal"


async def test_a_retry_asking_for_different_content_still_refuses_by_name(
        box, pool, raises_code):
    """The other half of the resume fix, and the reason it lifts only the NONCES off the prior
    credential rather than returning the prior credential itself. Everything else comes from this
    call's own arguments, so a retry that asks for something different builds something different
    and is refused exactly as it was before nonces existed.
    """
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    schema = box.learn_schema(raw=_raw(top_u=True, block_u="declared"))
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await registry.issue(schema=schema, attributes={"name": "Zork"}, timeout=4.0)

    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await registry.issue(schema=schema, attributes={"name": "Grue"}, timeout=8.0)


async def test_a_resume_whose_kept_copy_is_gone_refuses_rather_than_guessing(
        box, pool, raises_code):
    """The nonces live in the issuer's own retained copy, so a facet that forgot the credential
    between the timeout and the retry cannot rebuild it. Refusing by name is the honest answer —
    the alternative is minting fresh nonces and reporting a credential nobody ever anchored.
    """
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    schema = box.learn_schema(raw=_raw(top_u=True, block_u="declared"))
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError):
        await registry.issue(schema=schema, attributes=ATTRS, timeout=4.0)
    kept = facet.credentials()
    assert len(kept) == 1, "the issuer kept its copy before it anchored, which is the point"
    facet.forget(said=kept[0].said)

    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await registry.issue(schema=schema, attributes=ATTRS, timeout=8.0)
