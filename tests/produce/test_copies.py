"""A holder presents from a set of copies, each belonging to at most one context (@6ffesq9d).

Bulk issuance gives a holder several copies of one credential, each issued to its own holder AID,
so that two verifiers shown different copies share no identifier to join on. These rows pin the
rule heti enforces over that set: a context — the recipient's AID by default, ``ONE_TIME``, or a
caller's label — owns at most one copy, a copy belongs to at most one context, and when a new
context finds no fresh copy heti refuses by name rather than reusing one. The copies are issued
directly to several holder AIDs; heti's own bulk issuance stays deferred (tick 6zxo).
"""

import pytest
from keri.core import serdering
from keri.core.coring import Diger

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_ipex import NONE, _parsed
from .test_registries import ATTRS, SCHEMA_RAW


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=SCHEMA_RAW)


@pytest.fixture
async def issuer(box):
    return await box.mint(**NONE)


@pytest.fixture
async def verifiers(box):
    return [await box.mint(**NONE) for _ in range(3)]


async def _copies(box, issuer, schema, count):
    """``count`` holder AIDs, each holding its own copy of one credential, issued directly."""
    held = []
    for _ in range(count):
        copy = await box.mint(**NONE)
        issued = await issuer.issue(schema=schema, attributes=ATTRS, issuee=copy.aid)
        await copy.admit(grant=issuer.grant(issuance=issued, recipient=copy.aid), recency=60)
        held.append(copy)
    return held


def _claims(facet) -> int:
    """How many digest-only seals the facet's KEL anchors: the shape a claim is recorded as."""
    sealed = 0
    for event in facet.kel().split(b'{"v":"KERI')[1:]:
        sad = serdering.SerderKERI(raw=b'{"v":"KERI' + event).sad
        if sad["t"] == "ixn":
            sealed += sum(1 for seal in sad["a"] if set(seal) == {"d"})
    return sealed


async def _admitted(verifier, presentation):
    """What the verifier learns: the holder AID, the credential SAID and the grant SAID."""
    result = await verifier.admit(grant=presentation.grant, recency=60)
    assert result.verdict.said == presentation.credential
    serder = serdering.SerderACDC(raw=_acdc_body(result.acdc))
    return {serder.iseaid, serder.said, _parsed(presentation.grant).serder.said}


def _acdc_body(raw: bytes) -> bytes:
    start = raw.find(b'{"v":"ACDC')
    return raw[start:] if start >= 0 else raw


async def test_two_verifiers_receive_disjoint_copies_and_a_returning_one_its_own(
        box, issuer, schema, verifiers, monkeypatch):
    copies = await _copies(box, issuer, schema, 3)
    aids = [copy.aid for copy in copies]
    first, second, _ = verifiers

    to_first = await box.present(copies=aids, schema=schema, recipient=first.aid)
    to_second = await box.present(copies=aids, schema=schema, recipient=second.aid)
    seen_first = await _admitted(first, to_first)
    seen_second = await _admitted(second, to_second)

    # The headline: the two verifiers share no holder AID, credential SAID or grant SAID.
    assert seen_first.isdisjoint(seen_second)
    assert to_first.copy in seen_first and to_second.copy in seen_second
    assert to_first.bound and to_second.bound

    # First contact anchors one claim in the copy's KEL, naming the grant and nothing else.
    by_aid = {copy.aid: copy for copy in copies}
    assert _claims(by_aid[to_first.copy]) == 1
    assert _parsed(to_first.grant).serder.said.encode() in by_aid[to_first.copy].kel()

    # A returning verifier is shown the same copy, with no event written and no network needed.
    async def offline(*args, **kwargs):
        raise AssertionError("re-presenting to a bound context reached the network")

    monkeypatch.setattr(produce.OwnFacet, "anchor", offline)
    again = await box.present(copies=aids, schema=schema, recipient=first.aid)
    assert (again.copy, again.credential, again.bound) == (to_first.copy, to_first.credential,
                                                           False)
    assert _claims(by_aid[to_first.copy]) == 1


async def test_a_new_context_never_reuses_a_bound_copy_and_refuses_when_none_is_fresh(
        box, issuer, schema, verifiers, raises_code):
    copies = await _copies(box, issuer, schema, 2)
    aids = [copy.aid for copy in copies]
    first, second, third = verifiers
    shown = {(await box.present(copies=aids, schema=schema, recipient=verifier.aid)).copy
             for verifier in (first, second)}
    assert shown == set(aids)

    kels = [copy.kel() for copy in copies]
    with raises_code(errors.NO_FRESH_COPY):
        await box.present(copies=aids, schema=schema, recipient=third.aid)
    assert [copy.kel() for copy in copies] == kels


async def test_one_time_burns_a_copy_that_no_context_is_shown_again(
        box, issuer, schema, verifiers, raises_code):
    copies = await _copies(box, issuer, schema, 3)
    aids = [copy.aid for copy in copies]
    first, second, _ = verifiers

    once = await box.present(copies=aids, schema=schema, recipient=first.aid,
                             context=produce.ONE_TIME)
    twice = await box.present(copies=aids, schema=schema, recipient=first.aid,
                              context=produce.ONE_TIME)
    assert once.copy != twice.copy and once.bound and twice.bound
    # The first verifier's own context gets the one copy left, not a burned one.
    own = await box.present(copies=aids, schema=schema, recipient=first.aid)
    assert own.copy not in {once.copy, twice.copy}
    with raises_code(errors.NO_FRESH_COPY):
        await box.present(copies=aids, schema=schema, recipient=second.aid)
    with raises_code(errors.NO_FRESH_COPY):
        await box.present(copies=aids, schema=schema, recipient=second.aid,
                          context=produce.ONE_TIME)


async def test_a_label_groups_verifier_aids_into_one_context(box, issuer, schema, verifiers):
    copies = await _copies(box, issuer, schema, 2)
    aids = [copy.aid for copy in copies]
    first, second, _ = verifiers
    one = await box.present(copies=aids, schema=schema, recipient=first.aid, context="acme")
    other = await box.present(copies=aids, schema=schema, recipient=second.aid, context="acme")
    assert one.copy == other.copy and one.bound and not other.bound
    assert (await _admitted(second, other)) & {one.copy}
    # The label owns its copy, so the first verifier's own context is given the other one.
    assert (await box.present(copies=aids, schema=schema, recipient=first.aid)).copy != one.copy


async def test_a_claimed_copy_the_lockbox_has_no_binding_for_is_never_reassigned(
        box, issuer, schema, verifiers, raises_code):
    copies = await _copies(box, issuer, schema, 2)
    stranded, fresh = copies
    # What an older backup restored looks like: the KEL shows the claim, the lockbox forgot it.
    await stranded.anchor(seals=({"d": Diger(ser=b"an earlier grant").qb64},))
    first, second, _ = verifiers
    aids = [stranded.aid, fresh.aid]
    assert (await box.present(copies=aids, schema=schema, recipient=first.aid)).copy == fresh.aid
    with raises_code(errors.NO_FRESH_COPY):
        await box.present(copies=aids, schema=schema, recipient=second.aid)


async def test_a_context_whose_copy_is_not_offered_refuses_rather_than_binding_another(
        box, issuer, schema, verifiers, raises_code):
    bound, spare = await _copies(box, issuer, schema, 2)
    first = verifiers[0]
    assert (await box.present(copies=[bound.aid], schema=schema, recipient=first.aid)).copy \
        == bound.aid
    before = spare.kel()
    with raises_code(errors.CONTEXT_COPY_NOT_OFFERED):
        await box.present(copies=[spare.aid], schema=schema, recipient=first.aid)
    assert spare.kel() == before


async def test_bindings_survive_closing_and_reopening_the_lockbox(
        home, passcode, recovery, schema, box, issuer, verifiers):
    copies = await _copies(box, issuer, schema, 2)
    aids = [copy.aid for copy in copies]
    first = verifiers[0]
    shown = await box.present(copies=aids, schema=schema, recipient=first.aid)
    box.close()
    with produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0) as reopened:
        again = await reopened.present(copies=aids, schema=schema, recipient=first.aid)
    assert (again.copy, again.bound) == (shown.copy, False)


async def test_a_copy_holding_two_credentials_of_the_schema_is_refused_as_ambiguous(
        box, issuer, schema, verifiers, raises_code):
    (copy,) = await _copies(box, issuer, schema, 1)
    extra = await issuer.issue(schema=schema, attributes=ATTRS, issuee=copy.aid)
    await copy.admit(grant=issuer.grant(issuance=extra, recipient=copy.aid), recency=60)
    with raises_code(errors.AMBIGUOUS_COPY):
        await box.present(copies=[copy.aid], schema=schema, recipient=verifiers[0].aid)


async def test_a_facet_holding_no_credential_of_the_schema_is_not_a_copy(
        box, issuer, schema, verifiers, raises_code):
    empty = await box.mint(**NONE)
    with raises_code(errors.NO_FRESH_COPY):
        await box.present(copies=[empty.aid], schema=schema, recipient=verifiers[0].aid)


@pytest.mark.parametrize("bad", [
    dict(copies=[]),
    dict(copies="E" * 44),
    dict(copies=[42]),
    dict(context=""),
    dict(context=42),
    dict(context="x" * 257),
    dict(recipient=""),
    dict(schema=42),
    dict(context="\ud800"),
    dict(copies=["E" + "A" * 43] * 257),
])
async def test_present_refuses_malformed_arguments_before_acting(box, issuer, schema,
                                                                 verifiers, bad):
    (copy,) = await _copies(box, issuer, schema, 1)
    call = dict(copies=[copy.aid], schema=schema, recipient=verifiers[0].aid)
    call.update(bad)
    before = copy.kel()
    with pytest.raises(TypeError):
        await box.present(**call)
    assert copy.kel() == before


async def test_present_refuses_an_aid_that_is_not_one_of_the_lockboxs_own(
        box, issuer, schema, verifiers):
    with pytest.raises(TypeError, match="own"):
        await box.present(copies=["E" + "A" * 43], schema=schema, recipient=verifiers[0].aid)


def test_one_time_names_itself():
    assert repr(produce.ONE_TIME) == "ONE_TIME"


async def test_a_context_whose_copy_was_forgotten_refuses_rather_than_binding_another(
        box, issuer, schema, verifiers, raises_code):
    copies = await _copies(box, issuer, schema, 2)
    aids = [copy.aid for copy in copies]
    first = verifiers[0]
    shown = await box.present(copies=aids, schema=schema, recipient=first.aid)
    owner = next(copy for copy in copies if copy.aid == shown.copy)
    owner.forget(said=shown.credential)
    with raises_code(errors.CONTEXT_COPY_LACKS_SCHEMA):
        await box.present(copies=aids, schema=schema, recipient=first.aid)


async def test_present_refuses_a_group_as_a_copy(box, issuer, schema, verifiers, monkeypatch):
    from heti.anchored.produce import grouping

    (copy,) = await _copies(box, issuer, schema, 1)
    monkeypatch.setattr(grouping, "own_facet",
                        lambda **kwargs: grouping.GroupFacet.__new__(grouping.GroupFacet))
    with pytest.raises(TypeError, match="group"):
        await box.present(copies=[copy.aid], schema=schema, recipient=verifiers[0].aid)


async def test_an_anchor_that_only_settled_an_earlier_event_is_tried_once_more(
        box, issuer, schema, verifiers, monkeypatch):
    (copy,) = await _copies(box, issuer, schema, 1)
    real = produce.OwnFacet.anchor
    calls = []

    async def settles_first(self, **kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return self.key_state
        return await real(self, **kwargs)

    monkeypatch.setattr(produce.OwnFacet, "anchor", settles_first)
    shown = await box.present(copies=[copy.aid], schema=schema, recipient=verifiers[0].aid)
    assert len(calls) == 2 and shown.bound and _claims(copy) == 1


async def test_a_claim_that_never_lands_returns_no_grant_and_leaves_the_copy_fresh(
        box, issuer, schema, verifiers, monkeypatch, raises_code):
    (copy,) = await _copies(box, issuer, schema, 1)
    real = produce.OwnFacet.anchor

    async def never(self, **kwargs):
        return self.key_state

    monkeypatch.setattr(produce.OwnFacet, "anchor", never)
    with raises_code(errors.COPY_CLAIM_PENDING):
        await box.present(copies=[copy.aid], schema=schema, recipient=verifiers[0].aid)
    monkeypatch.setattr(produce.OwnFacet, "anchor", real)
    # Nothing claimed it, so another context may still have it.
    assert (await box.present(copies=[copy.aid], schema=schema,
                              recipient=verifiers[1].aid)).bound


async def test_a_seal_that_landed_before_its_witnesses_failed_still_binds_the_context(
        box, issuer, schema, verifiers, monkeypatch, raises_code):
    copies = await _copies(box, issuer, schema, 2)
    aids = [copy.aid for copy in copies]
    real = produce.OwnFacet.anchor

    async def written_then_timed_out(self, **kwargs):
        await real(self, **kwargs)
        raise errors.PENDING_WITNESS(aid=self.aid)

    monkeypatch.setattr(produce.OwnFacet, "anchor", written_then_timed_out)
    with pytest.raises(errors.BakoboError):
        await box.present(copies=aids, schema=schema, recipient=verifiers[0].aid)
    monkeypatch.setattr(produce.OwnFacet, "anchor", real)
    again = await box.present(copies=aids, schema=schema, recipient=verifiers[0].aid)
    assert again.copy == aids[0] and not again.bound


async def test_a_returning_context_is_refused_while_its_copys_claim_is_unwitnessed(
        box, issuer, schema, verifiers, monkeypatch, raises_code):
    (copy,) = await _copies(box, issuer, schema, 1)
    first = verifiers[0]
    await box.present(copies=[copy.aid], schema=schema, recipient=first.aid)

    async def unwitnessed(self, timeout):
        raise errors.PENDING_WITNESS(aid=self.aid)

    monkeypatch.setattr(produce.OwnFacet, "_settle_prior", unwitnessed)
    granted = []
    monkeypatch.setattr(produce.OwnFacet, "grant", lambda self, **kw: granted.append(kw))
    with raises_code(errors.PENDING_WITNESS):
        await box.present(copies=[copy.aid], schema=schema, recipient=first.aid)
    assert granted == []


async def test_present_conveys_the_disclosures_the_copy_retained(
        box, issuer, schema, verifiers, monkeypatch):
    (copy,) = await _copies(box, issuer, schema, 1)
    (entry,) = copy.credentials(role="held")
    real = produce.OwnFacet.grant
    seen = []

    def spy(self, **kwargs):
        seen.append(kwargs["blinders"])
        return real(self, **kwargs)

    monkeypatch.setattr(produce.OwnFacet, "grant", spy)
    for _ in range(2):
        await box.present(copies=[copy.aid], schema=schema, recipient=verifiers[0].aid)
    assert seen == [entry.blinders, entry.blinders]


async def _slow_anchor(monkeypatch):
    """An anchor that yields to the loop first, so two presentations are in flight at once."""
    import asyncio

    real = produce.OwnFacet.anchor

    async def slow(self, **kwargs):
        await asyncio.sleep(0.05)
        return await real(self, **kwargs)

    monkeypatch.setattr(produce.OwnFacet, "anchor", slow)


async def test_two_contexts_in_flight_at_once_never_claim_the_same_copy(
        box, issuer, schema, verifiers, monkeypatch):
    import asyncio

    copies = await _copies(box, issuer, schema, 2)
    aids = [copy.aid for copy in copies]
    await _slow_anchor(monkeypatch)
    one, two = await asyncio.gather(
        box.present(copies=aids, schema=schema, recipient=verifiers[0].aid),
        box.present(copies=aids, schema=schema, recipient=verifiers[1].aid))
    assert {one.copy, two.copy} == set(aids)


async def test_one_context_in_flight_twice_is_refused_rather_than_bound_two_copies(
        box, issuer, schema, verifiers, monkeypatch, raises_code):
    import asyncio

    copies = await _copies(box, issuer, schema, 2)
    aids = [copy.aid for copy in copies]
    await _slow_anchor(monkeypatch)
    first, second = await asyncio.gather(
        box.present(copies=aids, schema=schema, recipient=verifiers[0].aid),
        box.present(copies=aids, schema=schema, recipient=verifiers[0].aid),
        return_exceptions=True)
    assert isinstance(first, produce.Presentation) and first.bound
    assert isinstance(second, errors.BakoboError)
    assert second.code == errors.COPY_CLAIM_PENDING.code
    # Once the claim lands, the retry returns to the context's one copy.
    again = await box.present(copies=aids, schema=schema, recipient=verifiers[0].aid)
    assert (again.copy, again.bound) == (first.copy, False)


async def test_present_refuses_a_copy_named_twice(box, issuer, schema, verifiers):
    (copy,) = await _copies(box, issuer, schema, 1)
    with pytest.raises(TypeError, match="once"):
        await box.present(copies=[copy.aid, copy.aid], schema=schema, recipient=verifiers[0].aid)


async def test_the_grant_said_elsewhere_in_the_kel_is_not_a_claim(
        box, issuer, schema, verifiers, monkeypatch, raises_code):
    """A claim is a digest-only seal of the grant, never the grant's SAID turning up in other
    bytes: an anchor that wrote an event seal carrying it must not pass for one."""
    (copy,) = await _copies(box, issuer, schema, 1)
    real = produce.OwnFacet.anchor

    async def wrong_shape(self, *, seals, **kwargs):
        (seal,) = seals
        return await real(self, seals=({"i": self.aid, "s": "0", "d": seal["d"]},), **kwargs)

    monkeypatch.setattr(produce.OwnFacet, "anchor", wrong_shape)
    with raises_code(errors.COPY_CLAIM_PENDING):
        await box.present(copies=[copy.aid], schema=schema, recipient=verifiers[0].aid)


async def test_a_copy_an_external_signer_holds_is_presented_and_returned_to(
        box, issuer, verifiers):
    """present grants through grant_async, so a copy whose keys an external signer holds can be
    shown, first contact and return alike (heti#67, where #66 met @57vqcqh6)."""
    from keri.core import scheming

    from heti.anchored.produce.signers import SoftwareSigner

    schema = box.learn_schema(raw=scheming.Schemer(sed={
        "$id": "", "type": "object", "additionalProperties": False,
        "properties": {name: {} for name in ("v", "t", "d", "i", "s", "a")},
        "required": ["v", "t", "d", "i", "s", "a"],
    }).raw)
    copy = await box.mint(**NONE, signer=SoftwareSigner())
    # Direct, because an external issuee cannot yet open a registry's sealed salt (@57vqcqh6).
    issued = await issuer.issue_direct(schema=schema, attributes=ATTRS, issuee=copy.aid)
    await copy.admit(grant=issuer.grant(issuance=issued, recipient=copy.aid), recency=60)
    verifier = verifiers[0]

    first = await box.present(copies=[copy.aid], schema=schema, recipient=verifier.aid)
    again = await box.present(copies=[copy.aid], schema=schema, recipient=verifier.aid)

    assert first.bound and not again.bound and first.copy == again.copy == copy.aid
    assert copy.aid in await _admitted(verifier, first)
    assert copy.aid in await _admitted(verifier, again)


async def test_a_copy_another_act_claims_while_the_claim_is_in_flight_is_not_returned(
        box, issuer, schema, verifiers, monkeypatch, raises_code):
    """~3xgs: freshness is judged before the claim's anchor is awaited, so another digest seal
    can reach the copy's KEL first; that copy is spent, and present must not return it."""
    first, second = await _copies(box, issuer, schema, 2)
    real = produce.OwnFacet.anchor
    raced = []

    async def overtaken(self, **kwargs):
        if not raced:
            raced.append(self.aid)
            # Another act anchors a digest-only seal in the same copy while the claim waits.
            await real(self, seals=({"d": Diger(ser=b"another act").qb64},))
        return await real(self, **kwargs)

    monkeypatch.setattr(produce.OwnFacet, "anchor", overtaken)
    with raises_code(errors.COPY_CLAIM_RACED):
        await box.present(copies=[first.aid, second.aid], schema=schema,
                          recipient=verifiers[0].aid)
    monkeypatch.setattr(produce.OwnFacet, "anchor", real)

    assert box._bindings.by_context.get(keys=(Diger(ser=verifiers[0].aid.encode()).qb64,)) is None
    # The next attempt takes the other copy, which nothing claimed.
    again = await box.present(copies=[first.aid, second.aid], schema=schema,
                              recipient=verifiers[0].aid)
    assert again.bound and again.copy == second.aid and raced == [first.aid]
