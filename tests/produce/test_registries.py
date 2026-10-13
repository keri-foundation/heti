"""The produce half's registry lifecycle (plan group `Y`, tick `2ett`, `this.i` @7wd9j4m4).

A registry is a rip/upd chain a facet anchors into its own key history, and the group's standing
oracle is the fork's own verifier: everything the produce half issues must verify through
``keri.acdc.regeventing.vet()`` — the T2 core, itself proven against the spec text's vectors — so
"verifies" below always means "through the fork's verifier" and never through produce-side
bookkeeping.

Two disciplines carry over from the rest of the produce suite. Settling completes at toad off
receipt counts, with real witnesses behind relays wherever settling matters (Y1, Y4). And every
mutator obeys settle-then-stop (@0jqunqv7): a prior act short of toad is resumed, never doubled —
which for a verb that returns an artifact means the retry gets the artifact the settled act had
already committed to, and an act that settles somebody else's prior work refuses by name rather
than quietly doing two things in one call.
"""

import asyncio
import dataclasses
import json
from types import SimpleNamespace

import pytest
from keri.acdc.regeventing import vet
from keri.core import Counter, scheming, serdering
from keri.kering import Version

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, resolve_key_state
from heti.anchored.produce import errors, witnessing

from .witnesses import DROP, PASS, Pool

NONE = dict(witnesses=(), toad=0)

GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin every artifact heti emits must open with (@4ixjgb)."""

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed SAID that names nothing in any registry, for the cross-verb cases."""

ATTRS = {"name": "Zork"}


def _schema_raw() -> bytes:
    """A self-addressing schema over the whole ACDC shape, built with keripy's own Schemer."""
    sed = {
        "$id": "",
        "title": "What this suite issues about",
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
        },
        "required": ["a"],
    }
    return scheming.Schemer(sed=sed).raw


SCHEMA_RAW = _schema_raw()


def _events(pinned: bytes) -> list[bytes]:
    """Split a genus-pinned stream of ACDC events into one raw serialization per event."""
    assert pinned.startswith(GENUS), "an artifact heti emits opens with the genus pin"
    rest, found = pinned[len(GENUS):], []
    while rest:
        serder = serdering.SerderACDC(raw=rest)
        found.append(rest[:serder.size])
        rest = rest[serder.size:]
    return found


def _acdc_raw(issuance) -> bytes:
    assert issuance.acdc.startswith(GENUS)
    return issuance.acdc[len(GENUS):]


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def facet(box):
    return await box.mint(**NONE)


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=SCHEMA_RAW)


async def _witnessed(box, pool):
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    return await box.mint(witnesses=witnesses, toad=2), witnesses


# --- Y1: create_registry builds, anchors and settles a rip ---


async def test_y1_create_registry_anchors_a_rip_and_settles_it_at_toad(box, pool):
    """Y1. A rip built and anchored — the ``{s, d}`` couple through ``anchor(seals=…)`` —
    settled at toad, and a ``Registry`` whose ``regid`` is the rip's SAID."""
    facet, _ = await _witnessed(box, pool)

    registry = await facet.create_registry(timeout=8.0)

    assert isinstance(registry, produce.Registry)
    assert witnessing.receipts(box._hab(facet.aid)) >= 2, "the anchoring event settled at toad"

    sealed = box._hab(facet.aid).kever.serder.ked["a"]
    assert sealed == [{"s": "0", "d": registry.regid}], "the v2 registry couple, order and all"

    events = _events(registry.chain())
    assert len(events) == 1
    rip = serdering.SerderACDC(raw=events[0])
    assert rip.said == registry.regid

    record = vet(events[0], db=box._hby.db)
    assert record.regid == registry.regid
    assert record.issuer == facet.aid
    assert record.sn == 0 and record.ilk == "rip"


# --- Y2, Y3: issue and revoke, vetted through the fork's verifier ---


async def test_y2_issue_returns_genus_pinned_artifacts_that_vet_to_issued(box, facet, schema):
    """Y2. An acm/JSON ACDC (``rd`` present, most-compact SAID) plus an anchored upd(issued);
    the returned artifacts are genus-pinned bytes; the whole package vets to *issued*."""
    holder = await box.mint(**NONE)
    registry = await facet.create_registry()

    issuance = await registry.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)

    assert dataclasses.is_dataclass(issuance) and issuance.__dataclass_params__.frozen
    for part in (issuance.acdc, issuance.chain, issuance.kel):
        assert isinstance(part, bytes) and part.startswith(GENUS)

    acdc = serdering.SerderACDC(raw=_acdc_raw(issuance))
    assert isinstance(issuance.said, str) and issuance.said == acdc.said
    assert acdc.ilk == "acm" and acdc.kind == "JSON"
    assert acdc.sad["rd"] == registry.regid, "heti-issued ACDCs always carry rd (@89kk7cft)"
    assert acdc.sad["s"] == schema
    assert acdc.sad["a"]["name"] == "Zork" and acdc.sad["a"]["i"] == holder.aid
    assert "u" not in acdc.sad, "this schema declares no u slot, so heti mints none (@8znj834r)"

    rip, upd = _events(issuance.chain)
    record = vet(rip, [upd], db=box._hby.db, acdc=_acdc_raw(issuance))
    assert record.state == "issued" and record.sn == 1
    assert record.acdc == acdc.said
    assert record.binding == "mutual", "td == acdc.d and acdc.rd == rip.d both hold"


async def test_concurrent_issue_returns_the_chain_for_its_own_credential(
        box, facet, schema, monkeypatch):
    """A later issue may land during the first one's witness await."""
    from heti.anchored.produce import facets

    registry = await facet.create_registry()
    written = asyncio.Event()
    resume = asyncio.Event()
    original = facets.OwnFacet._demand_witnessed
    calls = 0

    async def pause_first(self, timeout):
        nonlocal calls
        calls += 1
        if calls == 1:
            written.set()
            await resume.wait()
        else:
            await original(self, timeout)

    monkeypatch.setattr(facets.OwnFacet, "_demand_witnessed", pause_first)
    first = asyncio.create_task(registry.issue(schema=schema, attributes={"name": "first"}))
    await written.wait()
    second = await registry.issue(schema=schema, attributes={"name": "second"})
    resume.set()
    issued = await first
    assert issued.said != second.said
    assert serdering.SerderACDC(raw=_events(issued.chain)[-1]).sad["td"] == issued.said
    assert serdering.SerderACDC(raw=_events(second.chain)[-1]).sad["td"] == second.said


async def test_retention_refuses_a_missing_or_different_accepted_update(
        facet, raises_code):
    """The returned chain must end in the precise accepted update named by the issue."""
    registry = await facet.create_registry()
    for sequence in ("1", "0"):
        unattested = SimpleNamespace(sad={"n": sequence}, said=A_DIGEST)
        with raises_code(errors.UNANCHORED):
            registry._retained(b"", A_DIGEST, facet, update=unattested)


async def test_issuance_retention_reads_hex_sequence_numbers(box, facet, schema):
    """The tenth update has n=a; its retained chain must still reach that update."""
    registry = await facet.create_registry()
    for index in range(10):
        issuance = await registry.issue(schema=schema, attributes={"name": str(index)})
    assert serdering.SerderACDC(raw=_events(issuance.chain)[-1]).sad["n"] == "a"
    assert len(_events(issuance.chain)) == 11
    assert issuance.said in {entry.said for entry in facet.credentials(role="issued")}


async def test_y3_revoke_anchors_an_update_that_vets_to_revoked_at_the_new_head(
        box, facet, schema):
    """Y3. An anchored upd(revoked); ``vet()`` reports *revoked* at the new head."""
    registry = await facet.create_registry()
    issuance = await registry.issue(schema=schema, attributes=ATTRS)
    said = serdering.SerderACDC(raw=_acdc_raw(issuance)).said

    revocation = await registry.revoke(said=said)

    assert dataclasses.is_dataclass(revocation) and revocation.__dataclass_params__.frozen
    assert isinstance(revocation.chain, bytes) and isinstance(revocation.kel, bytes)

    rip, *updates = _events(revocation.chain)
    record = vet(rip, updates, db=box._hby.db)
    assert record.state == "revoked" and record.sn == 2
    assert record.acdc == said


# --- Y4: settle-then-stop, the registry's version of the M-group discipline ---


async def test_y4_a_creation_short_of_toad_is_resumed_by_the_retry(box, pool):
    """Y4. The mutator resumes receipting for the prior act and creates nothing new: the retry
    finishes the same registry rather than incepting a second one (@0jqunqv7)."""
    facet, witnesses = await _witnessed(box, pool)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await facet.create_registry(timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    assert box._hab(facet.aid).kever.sner.num == 1, "the anchoring event is in the local KEL"

    pending = facet.registries()
    assert len(pending) == 1, "the registry exists, as a facet short of toad exists"
    assert pending[0].chain() == GENUS, "and its chain holds nothing settled yet"

    pool.set(witnesses[1], PASS)
    registry = await facet.create_registry(timeout=8.0)

    assert registry.regid == pending[0].regid, "the retry resumed the same registry"
    assert box._hab(facet.aid).kever.sner.num == 1, "no second event was written"
    assert witnessing.receipts(box._hab(facet.aid)) >= 2
    assert len(facet.registries()) == 1
    record = vet(_events(registry.chain())[0], db=box._hby.db)
    assert record.regid == registry.regid


async def test_y4_an_issuance_short_of_toad_is_resumed_by_the_retry(box, pool, schema):
    """Y4 for issue: the settled upd is the one the retry hands back, never a sibling at n+1."""
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await registry.issue(schema=schema, attributes=ATTRS, timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    written = box._hab(facet.aid).kever.sner.num

    pool.set(witnesses[1], PASS)
    issuance = await registry.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    assert box._hab(facet.aid).kever.sner.num == written, "the retry wrote no second event"
    rip, *updates = _events(issuance.chain)
    assert len(updates) == 1, "one upd, not a doubled issuance"
    record = vet(rip, updates, db=box._hby.db, acdc=_acdc_raw(issuance))
    assert isinstance(issuance.said, str) and issuance.said == record.acdc
    assert record.state == "issued" and record.sn == 1 and record.binding == "mutual"


async def test_y4_a_revocation_short_of_toad_is_resumed_by_the_retry(box, pool, schema):
    """Y4 for revoke: same rule, third verb."""
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    issuance = await registry.issue(schema=schema, attributes=ATTRS, timeout=8.0)
    said = serdering.SerderACDC(raw=_acdc_raw(issuance)).said
    pool.set(witnesses[1], DROP)

    with pytest.raises(errors.BakoboError) as caught:
        await registry.revoke(said=said, timeout=4.0)
    assert caught.value.code == errors.PENDING_WITNESS.code
    written = box._hab(facet.aid).kever.sner.num

    pool.set(witnesses[1], PASS)
    revocation = await registry.revoke(said=said, timeout=8.0)

    assert box._hab(facet.aid).kever.sner.num == written
    rip, *updates = _events(revocation.chain)
    assert len(updates) == 2, "issued then revoked, nothing doubled"
    record = vet(rip, updates, db=box._hby.db)
    assert record.state == "revoked" and record.sn == 2


async def test_y4_settling_somebody_elses_prior_act_refuses_by_name(box, pool, schema,
                                                                    raises_code):
    """Y4's other edge. A registry verb that finds a *different* act pending settles it and then
    refuses by name, because doing the settled work and the asked-for work in one call is the
    stacking @0jqunqv7 forbids — and a verb that returns an artifact has no key state to hand
    back instead. The refusal is retryable, and the retry is clean.
    """
    facet, witnesses = await _witnessed(box, pool)
    registry = await facet.create_registry(timeout=8.0)
    issuance = await registry.issue(schema=schema, attributes=ATTRS, timeout=8.0)
    said = serdering.SerderACDC(raw=_acdc_raw(issuance)).said

    # a rotation left short of toad, then create_registry: not an anchoring act at all
    pool.set(witnesses[1], DROP)
    with pytest.raises(errors.BakoboError):
        await facet.rotate(timeout=4.0)
    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await facet.create_registry(timeout=8.0)
    assert len(facet.registries()) == 1, "nothing new was created"
    assert witnessing.receipts(box._hab(facet.aid)) >= 2, "and the rotation was settled"

    # an anchor of an unrelated digest left short of toad, then issue: sealed, but no registry act
    pool.set(witnesses[1], DROP)
    with pytest.raises(errors.BakoboError):
        await facet.anchor(seals=({"d": A_DIGEST},), timeout=4.0)
    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await registry.issue(schema=schema, attributes=ATTRS, timeout=8.0)

    # a registry seal with no digest field at all, then revoke: the rd shape has no `d` to match
    pool.set(witnesses[1], DROP)
    with pytest.raises(errors.BakoboError):
        await facet.anchor(seals=({"rd": A_DIGEST},), timeout=4.0)
    pool.set(witnesses[1], PASS)
    with raises_code(errors.PRIOR_SETTLED):
        await registry.revoke(said=said, timeout=8.0)


# --- Y5: the registry outlives the lockbox handle ---


async def test_y5_a_registry_survives_the_lockbox_closing_and_reopening(home, passcode, recovery):
    """Y5. The registry, its chain, and its settle state live in the lockbox's environment —
    RegBaser on disk, tels/heads the settle state — not in any object heti handed out."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    registry = await facet.create_registry(alias="ledger")
    issuance = await registry.issue(schema=schema, attributes=ATTRS)
    regid, chain = registry.regid, registry.chain()
    said = serdering.SerderACDC(raw=_acdc_raw(issuance)).said
    box.close()

    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        survivor = reopened.facet(aid=facet.aid).registries()
        assert [held.regid for held in survivor] == [regid]
        assert survivor[0].chain() == chain
        assert survivor[0].alias == "ledger"

        revocation = await survivor[0].revoke(said=said)
        rip, *updates = _events(revocation.chain)
        record = vet(rip, updates, db=reopened._hby.db)
        assert record.state == "revoked" and record.sn == 2


# --- Y6: facet isolation extends to registries ---


async def test_y6_registries_are_enumerable_per_facet_only(box):
    """Y6. Two registries on one facet, one on another: each facet lists its own and only its
    own — an enumeration that crossed facets would be the correlation handle @3v6pr7st denies."""
    first = await box.mint(**NONE)
    second = await box.mint(**NONE)
    mine = {(await first.create_registry()).regid, (await first.create_registry()).regid}
    other = (await second.create_registry()).regid

    assert {held.regid for held in first.registries()} == mine
    assert {held.regid for held in second.registries()} == {other}
    assert other in repr(second.registries()[0]), "a handle says which registry it is"


def test_registry_verbs_sit_on_own_facets_only():
    """Y6's structural half: a registry is issued into a key history, so the verbs live where the
    keys are — absent from the base and from other people's facets at the type level."""
    assert hasattr(produce.OwnFacet, "create_registry")
    assert hasattr(produce.OwnFacet, "registries")
    for klass in (produce.Facet, produce.OtherFacet):
        assert not hasattr(klass, "create_registry")
        assert not hasattr(klass, "registries")


# --- Y7, Y8: the named refusals ---


async def test_y7_issuing_against_an_unknown_schema_is_refused_before_anything_anchors(
        facet, box, raises_code):
    """Y7. An issuer that cannot validate its own ACDC must not commit it."""
    registry = await facet.create_registry()
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.UNKNOWN_SCHEMA):
        await registry.issue(schema=A_DIGEST, attributes=ATTRS)

    assert box._hab(facet.aid).kever.sner.num == before, "nothing anchored"
    assert len(_events(registry.chain())) == 1, "and the chain still holds only the rip"


async def test_y8_revoking_an_already_revoked_credential_gains_the_chain_nothing(
        box, facet, schema, raises_code):
    """Y8."""
    registry = await facet.create_registry()
    issuance = await registry.issue(schema=schema, attributes=ATTRS)
    said = serdering.SerderACDC(raw=_acdc_raw(issuance)).said
    await registry.revoke(said=said)
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.ALREADY_REVOKED):
        await registry.revoke(said=said)

    assert box._hab(facet.aid).kever.sner.num == before
    assert len(_events(registry.chain())) == 3, "rip, issue, revoke — and nothing more"


async def test_the_older_of_two_credentials_in_one_registry_can_be_revoked(
        box, facet, schema, raises_code):
    """One registry commits many credentials on one chain, so its head names only the latest act.

    Every other row here issues one credential per registry, which is how asking the head whether
    a credential is issued survived: the older of two was refused ``NOT_ISSUED`` although the chain
    plainly issued it and never revoked it. Its state is the last update naming it.
    """
    registry = await facet.create_registry()
    older = await registry.issue(schema=schema, attributes={"name": "older"})
    newer = await registry.issue(schema=schema, attributes={"name": "newer"})

    revocation = await registry.revoke(said=older.said)

    rip, *updates = _events(revocation.chain)
    record = vet(rip, updates, db=box._hby.db)
    assert record.state == "revoked" and record.sn == 3 and record.acdc == older.said
    with raises_code(errors.ALREADY_REVOKED):
        await registry.revoke(said=older.said)
    later = await registry.revoke(said=newer.said)
    rip, *updates = _events(later.chain)
    assert vet(rip, updates, db=box._hby.db).acdc == newer.said


async def test_revoking_what_this_registry_never_attested_is_refused(facet, schema, raises_code):
    """The other unhappy revocation: a chain-valid revocation of a credential the registry never
    issued would attest a state nothing established, so it is refused before it exists."""
    registry = await facet.create_registry()
    with raises_code(errors.NOT_ISSUED):
        await registry.revoke(said=A_DIGEST)

    await registry.issue(schema=schema, attributes=ATTRS)
    with raises_code(errors.NOT_ISSUED):
        await registry.revoke(said=A_DIGEST)


# --- Y9: the artifacts stand alone ---


async def test_y9_the_artifact_bytes_stand_alone_for_a_fresh_consumer(box, facet, schema):
    """Y9. A fresh consumer establishes issuer KEL, chain, and state from the bytes alone — the
    caller-carries-the-bytes shape (@8vhr5458). Nothing below touches the issuing lockbox."""
    registry = await facet.create_registry()
    issuance = await registry.issue(schema=schema, attributes=ATTRS)

    # the KEL evidence alone establishes the issuer, through the consume half's own replay
    verdict = resolve_key_state(
        aid=facet.aid,
        evidence=Evidence(parts=(Segment(stream=issuance.kel, source=None),)),
    )
    assert verdict.key_state.aid == facet.aid

    # and a fresh keripy database built from those same bytes carries the anchors vet() needs
    from keri.core import eventing, parsing
    from keri.db import basing

    fresh = basing.Baser(name="fresh-consumer", temp=True, reopen=True)
    try:
        kevery = eventing.Kevery(db=fresh, lax=True, local=False)
        parsing.Parser(framed=True, kvy=kevery).parse(ims=bytearray(issuance.kel))

        rip, *updates = _events(issuance.chain)
        record = vet(rip, updates, db=fresh, acdc=_acdc_raw(issuance))
        assert record.state == "issued" and record.binding == "mutual"
        assert record.issuer == facet.aid
    finally:
        fresh.close(clear=True)


# --- Y10: the K3 rule reaches registries ---


async def test_y10_create_registry_on_an_unapproved_delegated_facet_is_refused(box, raises_code):
    """Y10. Nothing a validator could accept may be emitted under an unapproved delegated AID,
    and a registry inception is exactly such an emission (@8vhr5458)."""
    delegator = await box.mint(**NONE)
    delegated = await box.mint(delegator=delegator.aid, **NONE)
    assert not delegated.approved

    with raises_code(errors.PENDING_APPROVAL):
        await delegated.create_registry()

    assert delegated.registries() == ()
    assert box._hab(delegated.aid).kever.sner.num == 0, "no anchoring event was written"


# --- the schema tier: immutable, SAID-keyed, refused when it does not self-address ---


def test_learning_a_schema_returns_its_said_and_is_idempotent(box):
    said = box.learn_schema(raw=SCHEMA_RAW)
    assert said == scheming.Schemer(raw=SCHEMA_RAW).said
    assert box.learn_schema(raw=SCHEMA_RAW) == said, "content-addressed, so learning twice is one"


def test_a_schema_that_does_not_self_address_is_refused(box, raises_code):
    tampered = dict(json.loads(SCHEMA_RAW), title="Not what the SAID was computed over")
    for bad in (b'{"type": "object"}', json.dumps(tampered).encode()):
        with raises_code(errors.MALFORMED_SCHEMA):
            box.learn_schema(raw=bad)


def test_learn_schema_takes_bytes_and_nothing_else(box):
    with pytest.raises(TypeError):
        box.learn_schema(raw='{"type": "object"}')


async def test_attributes_that_do_not_fit_the_schema_issue_nothing(box, facet, schema,
                                                                   raises_code):
    """The issuer validates its own ACDC before committing to it, and a misfit is the caller's
    input, refused before anything anchors."""
    registry = await facet.create_registry()
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.SCHEMA_MISMATCH):
        await registry.issue(schema=schema, attributes={"name": 314})

    assert box._hab(facet.aid).kever.sner.num == before
    assert len(_events(registry.chain())) == 1


async def test_the_programmer_errors_are_type_errors(box, facet, schema):
    """Wrong Python types are the calling programmer's mistake, not conditions to code."""
    registry = await facet.create_registry()
    with pytest.raises(TypeError):
        await facet.create_registry(alias=42)
    with pytest.raises(TypeError):
        await registry.issue(schema=42, attributes=ATTRS)
    with pytest.raises(TypeError):
        await registry.issue(schema=schema, attributes=[("name", "Zork")])
    with pytest.raises(TypeError):
        await registry.issue(schema=schema, attributes=ATTRS, rules=[("usage", "binding")])
    with pytest.raises(TypeError):
        await registry.revoke(said=42)


# --- a registry is not a facet, and its alias never makes it one ---


async def test_a_registry_alias_is_local_and_never_an_address_book_entry(box, facet, raises_code):
    """An alias on a registry is the owner's nickname for it, and the registry's SAID must never
    surface as a contact: a facet is mine or theirs, and a registry is neither."""
    registry = await facet.create_registry(alias="ledger")
    unnamed = await facet.create_registry()

    assert registry.alias == "ledger"
    assert unnamed.alias is None

    assert all(entry.aid != registry.regid for entry in box.facets())
    with raises_code(errors.NO_SUCH_FACET):
        box.facet(aid=registry.regid)


# --- the refusals every mutator shares ---


async def test_registry_verbs_on_a_closed_lockbox_raise(home, passcode, raises_code, recovery):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    registry = await facet.create_registry()
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        await facet.create_registry()
    with raises_code(errors.LOCKBOX_CLOSED):
        facet.registries()
    with raises_code(errors.LOCKBOX_CLOSED):
        await registry.issue(schema=schema, attributes=ATTRS)
    with raises_code(errors.LOCKBOX_CLOSED):
        await registry.revoke(said=A_DIGEST)
    with raises_code(errors.LOCKBOX_CLOSED):
        registry.chain()
    with raises_code(errors.LOCKBOX_CLOSED):
        registry.alias


async def test_create_registry_on_an_establishment_only_facet_names_the_trait(box, raises_code):
    """The EO trait forbids interaction events, and a registry cannot be anchored without one."""
    facet = await box.mint(establishment_only=True, **NONE)
    with raises_code(errors.TRAIT_FORBIDS):
        await facet.create_registry()
    assert facet.registries() == (), "nothing was ingested on the way to the refusal"


async def test_create_registry_on_an_abandoned_facet_is_refused(box, raises_code):
    facet = await box.mint(**NONE)
    await facet.abandon()
    with raises_code(errors.ABANDONED):
        await facet.create_registry()
