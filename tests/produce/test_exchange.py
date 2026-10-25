"""OwnFacet.exchange: an arbitrary signed exn, for imbu's Overture agent (`this.i` @27crntey).

imbu holds no keripy import, so the receipts and status reports it sends as the State's Overture
agent are built and signed here. Every row that produces a message hands it to keripy's own
``Parser``, ``Kevery`` and ``Exchanger`` in a database that has never seen the sender, with the
sender's KEL as the only other input: the proof that heti's output is a message keripy accepts is
keripy accepting it, not heti re-reading its own bytes.
"""

import pytest
from keri import Vrsn_2_0
from keri.app import habbing
from keri.core import Counter, Kevery, Parser, Salter, serdering
from keri.core.counting import Codens
from keri.peer import exchanging as keripy_exchanging

from heti.anchored import produce
from heti.anchored.produce import errors, exchanging

from .test_registries import ATTRS, GENUS, SCHEMA_RAW, _acdc_raw

NONE = dict(witnesses=(), toad=0)
STAMP = "2026-10-20T12:00:00.000000+00:00"
ROUTE = "/overture/receipt"


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def agent(box):
    return await box.mint(**NONE)


@pytest.fixture
async def requester(box):
    return await box.mint(**NONE)


def _receipts(said="EAbc"):
    return {"version": "1.0",
            "receipts": [{"meaning": "admitted", "said": said,
                          "keptUntil": "2026-11-15T00:00:00.000000+00:00"}]}


def _keripy(kel: bytes, wire: bytes):
    """What a stranger running stock keripy makes of ``wire``: the stored exn, or None.

    A database that has never seen the sender learns its key state from ``kel`` through Kevery,
    then parses ``wire`` with an Exchanger that has no route handlers, so nothing but keripy's
    generic signature check stands between the message and its store.
    """
    with habbing.openHby(name="stranger", temp=True, salt=Salter(raw=b"0123456789abcdef").qb64) as hby:
        kevery = Kevery(db=hby.db, lax=False, local=False)
        exchanger = keripy_exchanging.Exchanger(hby=hby, handlers=[])
        Parser(kvy=kevery).parse(ims=bytearray(kel))
        Parser(kvy=kevery, exc=exchanger, version=Vrsn_2_0).parse(ims=bytearray(wire))
        return {keys[0]: dict(serder.sad) for keys, serder in hby.db.exns.getTopItemIter()}


def _parsed(wire: bytes):
    body = wire[len(GENUS):] if wire.startswith(GENUS) else wire
    doms = Parser(version=Vrsn_2_0).parse(ims=bytearray(body), framed=True, processive=False)
    assert doms is not None and len(doms) == 1
    return doms[0]


# --- X1: what the verb builds, and that keripy accepts it ---


async def test_x1_exchange_builds_a_signed_v2_exn_that_stock_keripy_accepts(agent, requester):
    built = agent.exchange(route=ROUTE, recipient=requester.aid, attributes=_receipts(),
                           stamp=STAMP)

    assert isinstance(built, produce.Exchange)
    accepted = _keripy(agent.kel(), built.wire)
    assert list(accepted) == [built.said], "keripy verified the signature and stored the exn"
    sad = accepted[built.said]
    assert sad["t"] == "exn" and sad["v"].startswith("KERICAA") and "JSON" in sad["v"]
    assert sad["i"] == agent.aid and sad["ri"] == requester.aid
    assert sad["r"] == ROUTE and sad["dt"] == STAMP
    assert sad["a"] == _receipts()
    assert sad["x"] == "" and sad["p"] == "" and sad["q"] == {}


async def test_x1_the_wire_is_one_message_plus_attachments_group_with_a_json_body(
        agent, requester):
    """Overture spec 4.3: a -B group enclosing a JSON body in a -H group, then attachments,
    genus-pinned the way every heti artifact opens."""
    wire = agent.exchange(route=ROUTE, recipient=requester.aid, attributes=_receipts()).wire

    assert wire.startswith(GENUS)
    group = Counter(qb64b=wire[len(GENUS):], version=Vrsn_2_0)
    assert group.name in (Codens.BodyWithAttachmentGroup, Codens.BigBodyWithAttachmentGroup)
    assert len(wire) - len(GENUS) == group.byteSize() + group.byteCount()
    body = Counter(qb64b=wire[len(GENUS) + group.byteSize():], version=Vrsn_2_0)
    assert body.name in (Codens.NonNativeBodyGroup, Codens.BigNonNativeBodyGroup)


async def test_x1_dt_defaults_to_now_and_the_said_is_the_body_s(agent, requester):
    built = agent.exchange(route=ROUTE, recipient=requester.aid, attributes={"version": "1.0"})
    dom = _parsed(built.wire)
    assert dom.serder.said == built.said
    assert dom.serder.sad["dt"].startswith("20")
    assert len(dom.tsgs) == 1
    prefixer, number, diger, sigers = dom.tsgs[0]
    assert prefixer.qb64 == agent.aid and len(sigers) == 1
    assert diger.qb64 == agent._lockbox._hby.kevers[agent.aid].lastEst.d


# --- X2: keripy really checks the signature, so X1 proves something ---


async def test_x2_a_signature_over_other_bytes_is_refused_by_stock_keripy(agent, requester):
    wire = agent.exchange(route=ROUTE, recipient=requester.aid, attributes=_receipts(),
                          stamp=STAMP).wire
    siger = _parsed(wire).tsgs[0][3][0].qb64b
    other = agent.sign(data=b"some other message")
    assert len(other) == len(siger) and other != siger
    tampered = wire.replace(siger, other)
    assert tampered != wire
    assert _keripy(agent.kel(), tampered) == {}


# --- X3: prior= is the exn's p, and nothing else ---


async def test_x3_prior_becomes_p_exactly(agent, requester):
    batch = agent.exchange(route="/overture/batch", recipient=requester.aid,
                           attributes={"version": "1.0"})
    answer = agent.exchange(route=ROUTE, recipient=requester.aid, attributes=_receipts(),
                            prior=batch.said)
    accepted = _keripy(agent.kel(), answer.wire)
    assert accepted[answer.said]["p"] == batch.said


@pytest.mark.parametrize("prior", ["", "not-a-said", 7, b"E" * 44])
async def test_x3_a_prior_that_is_not_a_said_is_refused_before_signing(
        agent, requester, prior, monkeypatch):
    def must_not_sign(*args, **kwargs):
        raise AssertionError("a bad prior reached the signer")

    monkeypatch.setattr(type(agent._lockbox._hab(agent.aid)), "sign", must_not_sign)
    with pytest.raises(TypeError, match="prior must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, prior=prior)


# --- X4: nests ride the way the grant carries its chain ---


async def test_x4_nests_ride_as_groups_and_keripy_still_accepts_the_carrier(
        box, agent, requester):
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await agent.issue(schema=schema, attributes=ATTRS, issuee=requester.aid)
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid,
                               attributes={"version": "1.0"})
    acdc = serdering.SerderACDC(raw=_acdc_raw(issuance))

    outer = agent.exchange(route="/overture/status", recipient=requester.aid,
                           attributes={"version": "1.0", "statuses": [
                               {"said": inner.said, "status": "completed",
                                "results": [{"said": acdc.said}]}]},
                           nests=[inner.wire, issuance.acdc])

    dom = _parsed(outer.wire)
    assert [nest.serder.said for nest in dom.nests] == [inner.said, acdc.said]
    assert len(dom.nests[0].tsgs) == 1, "the nested message keeps its own signatures"
    assert list(_keripy(agent.kel(), outer.wire)) == [outer.said]


async def test_x4_a_nest_that_is_not_a_message_is_refused_by_name(
        agent, requester, raises_code):
    with raises_code(errors.MALFORMED_NEST):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[b"junk"])
    with pytest.raises(TypeError, match="nests"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=["str"])
    with pytest.raises(TypeError, match="nests"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=b"bytes")


# --- X5: the caller's fields are checked, and bounded before anything is parsed or signed ---


@pytest.mark.parametrize("route", [None, "", "overture/receipt", "/ipex/grant", "/ipex"])
async def test_x5_a_route_must_be_a_path_outside_ipex(agent, requester, route):
    with pytest.raises(TypeError, match="route"):
        agent.exchange(route=route, recipient=requester.aid, attributes={})


@pytest.mark.parametrize("recipient", [None, ""])
async def test_x5_a_recipient_is_a_non_empty_aid(agent, recipient):
    with pytest.raises(TypeError, match="recipient"):
        agent.exchange(route=ROUTE, recipient=recipient, attributes={})


async def test_x5_attributes_are_a_mapping_and_a_stamp_is_iso8601(agent, requester):
    with pytest.raises(TypeError, match="attributes"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes=["a"])
    for stamp in (7, "yesterday"):
        with pytest.raises(TypeError, match="stamp"):
            agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, stamp=stamp)


async def test_x5_nests_past_the_envelope_are_refused_before_parsing(
        agent, requester, monkeypatch, raises_code):
    """Each nest is parsed as it is read (~4hlx), but never the one that crosses the envelope."""
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    monkeypatch.setattr(exchanging, "_BYTES_LIMIT", len(inner.wire) + 40)
    real, parsed = exchanging.ipexing._normalizeNestedStream, []

    def watching(stream):
        assert len(stream) < 41 or bytes(stream) != b"x" * 41, "an oversized nest was parsed"
        parsed.append(bytes(stream))
        return real(stream)

    monkeypatch.setattr(exchanging.ipexing, "_normalizeNestedStream", watching)
    with raises_code(errors.EXCHANGE_OVERSIZE):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={},
                       nests=[inner.wire, b"x" * 41])
    assert len(parsed) == 1
    parsed.clear()
    monkeypatch.setattr(exchanging, "_BYTES_LIMIT", 40)
    with raises_code(errors.EXCHANGE_OVERSIZE):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[b"x" * 41])
    assert parsed == []


async def test_x5_the_signed_wire_is_bounded_again(agent, requester, monkeypatch, raises_code):
    """Each nest within the envelope can still add up past it with the body around them."""
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    monkeypatch.setattr(exchanging, "_BYTES_LIMIT", len(inner.wire) + 10)
    with raises_code(errors.EXCHANGE_OVERSIZE):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[inner.wire])


async def test_x5_a_body_one_keri_message_cannot_carry_is_refused_before_signing(
        agent, requester, monkeypatch, raises_code):
    def must_not_sign(*args, **kwargs):
        raise AssertionError("an oversized body reached the signer")

    monkeypatch.setattr(type(agent._lockbox._hab(agent.aid)), "sign", must_not_sign)
    with raises_code(errors.EXCHANGE_BODY_OVERSIZE):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={"m": "x" * (64 ** 4)})
    with raises_code(errors.EXCHANGE_BODY_OVERSIZE):
        agent.exchange(route="/" + "r" * (64 ** 4), recipient=requester.aid, attributes={})


# --- X6: who may sign ---


async def test_x6_an_unapproved_delegated_facet_signs_nothing(box, requester, raises_code):
    delegator = await box.mint(**NONE)
    delegated = await box.mint(delegator=delegator.aid, **NONE)
    with raises_code(errors.PENDING_APPROVAL):
        delegated.exchange(route=ROUTE, recipient=requester.aid, attributes={})


async def test_x6_an_abandoned_facet_signs_nothing(agent, requester, raises_code):
    await agent.abandon()
    with raises_code(errors.ABANDONED):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={})


async def test_x6_a_closed_lockbox_signs_nothing(box, agent, requester, raises_code):
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={})


def test_the_exchange_ceiling_is_the_grant_s():
    from heti.anchored.produce import ipex

    assert exchanging._BYTES_LIMIT == ipex._GRANT_BYTES_LIMIT
    assert exchanging._BODY_LIMIT == ipex._EXN_BODY_LIMIT


# --- X7: the hostile pass on #62 ---


async def test_x7_nests_given_as_a_generator_are_all_carried(agent, requester):
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    outer = agent.exchange(route=ROUTE, recipient=requester.aid, attributes={},
                           nests=(nest for nest in [inner.wire]))
    assert [nest.serder.said for nest in _parsed(outer.wire).nests] == [inner.said]


async def test_x7_a_framed_group_holding_no_message_is_refused_by_name(
        agent, requester, raises_code):
    from keri.core import Counter as Count

    hollow = bytes(Count.enclose(qb64=b"junk", code=Codens.BodyWithAttachmentGroup,
                                 version=Vrsn_2_0))
    with raises_code(errors.MALFORMED_NEST):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[hollow])


async def test_x7_a_prior_with_trailing_text_is_refused(agent, requester):
    said = agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}).said
    with pytest.raises(TypeError, match="prior must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, prior=said + "junk")


@pytest.mark.parametrize("attributes", [{"x": object()}, {"x": "\ud800"}])
async def test_x7_attributes_json_cannot_carry_are_refused_as_the_callers(
        agent, requester, attributes):
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes=attributes)


@pytest.mark.parametrize("recipient", ["not-an-AID", "E" * 3])
async def test_x7_a_recipient_that_is_not_one_qb64_aid_is_refused(agent, requester, recipient):
    with pytest.raises(TypeError, match="recipient"):
        agent.exchange(route=ROUTE, recipient=recipient, attributes={})
    with pytest.raises(TypeError, match="recipient"):
        agent.exchange(route=ROUTE, recipient=requester.aid + "x", attributes={})


# --- X8: the fix-diff pass on #62 ---


async def test_x8_a_truncated_or_trailing_framed_nest_is_refused(agent, requester, raises_code):
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    framed = inner.wire[len(GENUS):]
    # The last three begin a second frame, or carry stray bytes, after a whole one: a streaming
    # parser could park those as a partial rather than refuse, so they are pinned here.
    for nest in (framed[:-8], framed + b"junk", framed + framed,
                 framed + framed[:len(framed) // 2], framed + framed[:4], framed + bytes([255])):
        with raises_code(errors.MALFORMED_NEST):
            agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[nest])


def _then_explode(*items):
    yield from items
    raise RuntimeError("the generator was read past the item that should have refused")


async def test_x8_a_nest_generator_stops_at_the_first_refusal(
        agent, requester, monkeypatch, raises_code):
    with pytest.raises(TypeError, match="nests"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={},
                       nests=_then_explode(object()))
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    monkeypatch.setattr(exchanging, "_BYTES_LIMIT", len(inner.wire) + 40)
    with raises_code(errors.EXCHANGE_OVERSIZE):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={},
                       nests=_then_explode(inner.wire, b"x" * 41))
    # A malformed nest stops the read too, so tiny nests are never buffered by the million (~4hlx).
    with raises_code(errors.MALFORMED_NEST) as caught:
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={},
                       nests=_then_explode(b"x", b"x"))
    assert "Nested message 0" in str(caught.value)


# --- X9: the hostile pass on #64, deferred to main (~3o65, ~5kue, ~3x6z, ~353e) ---


@pytest.mark.parametrize("attributes", [
    {1: "first", "1": "second"}, {"x": {1: "a"}}, {"x": [{None: "a"}]},
], ids=["colliding", "nested", "in-a-list"])
async def test_x9_attribute_keys_that_are_not_str_are_refused_before_signing(
        agent, requester, attributes, monkeypatch):
    """JSON keys are strings, so json.dumps turns 1 into "1" and a body holding both is one a
    peer cannot parse (~3o65)."""
    def must_not_sign(*args, **kwargs):
        raise AssertionError("a body a peer cannot parse reached the signer")

    monkeypatch.setattr(type(agent._lockbox._hab(agent.aid)), "sign", must_not_sign)
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes=attributes)


class _Key(str):
    """A str subclass that is its own dict key, which json.dumps still writes as the plain string
    it holds: equal to nothing but itself, so a dict keeps it beside an equal str."""

    __hash__ = object.__hash__

    def __eq__(self, other):
        return self is other


async def test_x9_a_str_subclass_key_is_refused_like_any_other_non_str(agent, requester):
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid,
                       attributes={"x": "first", _Key("x"): "second"})


async def test_x9_circular_attributes_are_refused_rather_than_walked_forever(agent, requester):
    looped = {}
    looped["self"] = looped
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={"a": looped})


async def test_x9_an_unframed_nest_is_carried_when_it_is_one_message(agent, requester):
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    raw = bytes(_parsed(inner.wire).serder.raw)
    outer = agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[raw])
    assert [nest.serder.said for nest in _parsed(outer.wire).nests] == [inner.said]


async def test_x9_an_unframed_nest_with_anything_after_its_message_is_refused(
        agent, requester, raises_code):
    """An unframed nest's tail is taken as its attachments, which must be whole CESR groups:
    stray bytes or a second message would ride inside the frame unread (~5kue)."""
    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    raw = bytes(_parsed(inner.wire).serder.raw)
    framed = inner.wire[len(GENUS):]
    group = Counter(qb64b=framed, version=Vrsn_2_0)
    body = Counter(qb64b=framed[group.byteSize():], version=Vrsn_2_0)
    attachments = framed[group.byteSize() + body.byteSize() + body.byteCount():]
    assert attachments, "the inner exchange carries its signature group"
    for nest in (raw + b"junk", raw + raw, raw + attachments + b"junk",
                 raw + attachments[:-4], raw + attachments + raw,
                 # A genus counter's count is not a size, so it cannot vouch for what follows.
                 raw + b"-_AAACAA" + b"x" * 32768):
        with raises_code(errors.MALFORMED_NEST):
            agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[nest])


async def test_x9_the_stamp_counts_toward_the_body_limit(
        agent, requester, monkeypatch, raises_code):
    """A long fractional second is still ISO 8601, and it is signed into the body (~3x6z)."""
    monkeypatch.setattr(exchanging, "_BODY_LIMIT", exchanging._EXN_FIXED_FIELDS + 300)
    agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, stamp=STAMP)
    with raises_code(errors.EXCHANGE_BODY_OVERSIZE):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={},
                       stamp="2026-10-20T12:00:00." + "0" * 1000 + "+00:00")


async def test_x9_an_empty_nest_is_refused_as_it_is_read(agent, requester, raises_code):
    """Empty nests add nothing to the byte bound, so a stream of them was read without end before
    any was checked (~353e)."""
    with raises_code(errors.MALFORMED_NEST) as caught:
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={},
                       nests=_then_explode(b"", b""))
    assert "Nested message 0" in str(caught.value)


async def test_x9_attributes_nested_past_the_encoder_s_depth_are_refused_as_the_callers(
        agent, requester, monkeypatch):
    """json.dumps raises RecursionError on a value nested deep enough, whatever its keys (#65).

    Raised by a stand-in rather than a real deep value: how deep the encoder gets before it
    refuses depends on the C stack the interpreter was given, and a 100,000-level value took a
    GitHub runner down part way through the suite where it passed here in seconds.
    """
    def too_deep(*args, **kwargs):
        raise RecursionError("Stack overflow while encoding a JSON object")

    monkeypatch.setattr(exchanging.json, "dumps", too_deep)
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={"x": [[]]})


def _nested(levels):
    """attributes nested ``levels`` deep, counting the attributes mapping itself as one."""
    value = []
    for _ in range(levels - 2):
        value = [value]
    return {"x": value}


async def test_x9_attributes_are_carried_up_to_the_depth_limit(agent, requester):
    built = agent.exchange(route=ROUTE, recipient=requester.aid,
                           attributes=_nested(64))
    assert list(_keripy(agent.kel(), built.wire)) == [built.said]


@pytest.mark.parametrize("levels", [65, 500])
async def test_x9_attributes_past_the_depth_limit_are_refused_before_keripy_recurses(
        agent, requester, levels):
    """json.dumps takes 500 levels, and keripy's builder then fails uncoded (#65)."""
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes=_nested(levels))


class _Hiding(dict):
    """A dict whose iteration hides its entries, which json.dumps writes from the dict itself."""

    def __iter__(self):
        return iter(())

    def values(self):
        return []


class _HidingList(list):
    """A list whose iteration hides its items, which json.dumps writes from the list itself."""

    def __iter__(self):
        return iter(())


async def test_x9_a_mapping_subclass_cannot_hide_a_key_from_the_check(agent, requester):
    hidden = _Hiding()
    dict.__setitem__(hidden, 1, "first")
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid,
                       attributes={"x": {"1": "second"}, "y": hidden})


async def test_x9_a_list_subclass_cannot_hide_depth_from_the_check(agent, requester):
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid,
                       attributes={"x": _HidingList([_nested(500)["x"]])})


@pytest.mark.parametrize("number", [float("nan"), float("inf"), float("-inf")])
async def test_x9_a_number_json_has_no_spelling_for_is_refused(agent, requester, number):
    """json.dumps writes NaN and Infinity, which no strict JSON parser reads (#65)."""
    with pytest.raises(TypeError, match="attributes must be"):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={"a": [number]})


# --- X10: a nest is carried as what keripy read, re-emitted (@3ml9qhpc, ~6h6z) ---


def _hiding(carrier_raw: bytes, hidden_wire: bytes) -> bytes:
    """A message body, an empty signature group, then a -C group holding a whole second message,
    which keripy's parser flushes unread as an attachment group 'invalid here'."""
    from keri.core import Counter as Count

    hidden = bytes(Count.enclose(qb64=hidden_wire[len(GENUS):], code=Codens.AttachmentGroup,
                                 version=Vrsn_2_0))
    return carrier_raw + b"-KAA" + hidden


@pytest.mark.parametrize("framing", ["unframed", "framed"])
async def test_x10_a_message_hidden_in_an_attachment_group_is_not_carried(
        agent, requester, framing):
    from keri.acdc import ipexing

    carrier = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    hidden = requester.exchange(route="/overture/hidden", recipient=agent.aid,
                                attributes={"version": "1.0"})
    nest = _hiding(bytes(_parsed(carrier.wire).serder.raw), hidden.wire)
    if framing == "framed":
        nest = GENUS + bytes(ipexing._normalizeNestedStream(nest))

    outer = agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[nest])

    assert [dom.serder.said for dom in _parsed(outer.wire).nests] == [carrier.said]
    assert hidden.wire[len(GENUS):] in nest, "the nest given does carry the hidden message"
    assert hidden.wire[len(GENUS):] not in outer.wire, "the unread message did not travel"
    assert list(_keripy(agent.kel(), outer.wire)) == [outer.said]


def _carried(outer_wire: bytes, index: int = 0) -> bytes:
    """The bytes heti carried for one nest, found in the wire rather than rebuilt by heti."""
    from keri.core import eventing

    dom = _parsed(outer_wire).nests[index]
    rebuilt = bytes(eventing.messagize(serder=dom.serder, tsgs=dom.tsgs or None,
                                       nests=None, nested=True, gvrsn=Vrsn_2_0))
    assert rebuilt in outer_wire
    return rebuilt


async def test_x10_a_heti_grant_round_trips_with_its_signature_and_said(
        box, agent, requester):
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await agent.issue(schema=schema, attributes=ATTRS, issuee=requester.aid)
    grant = agent.grant(issuance=issuance, recipient=requester.aid)
    given = _parsed(grant)

    outer = agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[grant])

    carried = _parsed(outer.wire).nests[0]
    assert carried.serder.said == given.serder.said
    assert [nest.serder.said for nest in carried.nests] == [n.serder.said for n in given.nests]
    (prefixer, _, _, sigers), = carried.tsgs
    verfer = agent._lockbox._hby.kevers[agent.aid].verfers[0]
    assert prefixer.qb64 == agent.aid
    assert verfer.verify(sig=sigers[0].raw, ser=carried.serder.raw)
    assert list(_keripy(agent.kel(), outer.wire)) == [outer.said]


def _refused_kinds():
    from keri.core import Dater, Diger, Labeler, Noncer, Number, Prefixer, Texter, Verser

    digest, nonce = Diger(ser=b"x").qb64b, Noncer().qb64b
    state = Labeler(text="issued").qb64b
    aid = Prefixer(qb64="EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z").qb64b
    return {
        "frcs": (Codens.FirstSeenReplayCouples, Number(num=1).qb64b + Dater().qb64b),
        "sscs": (Codens.SealSourceCouples, Number(num=1).qb64b + digest),
        "ssts": (Codens.SealSourceTriples, aid + Number(num=1).qb64b + digest),
        "tdcs": (Codens.TypedDigestSealCouples, Verser().qb64b + nonce),
        "bsqs": (Codens.BlindedStateQuadruples, digest + nonce + nonce + state),
        "bsss": (Codens.BoundStateSextuples,
                 digest + nonce + nonce + state + Number(num=1).qb64b + nonce),
        "tmqs": (Codens.TypedMediaQuadruples,
                 digest + nonce + Labeler(text="json").qb64b + Texter(text="{}").qb64b),
        "essrs": (Codens.ESSRPayloadGroup, Texter(text="sealed").qb64b),
        "ptds": (Codens.PathedMaterialCouples, Texter(text="x").qb64b),
    }


@pytest.mark.parametrize("kind", sorted(_refused_kinds()))
async def test_x10_an_attachment_kind_heti_cannot_re_emit_is_refused_by_name(
        agent, requester, raises_code, kind):
    """Re-emitting such a nest without that part would change what it says (@3ml9qhpc)."""
    from keri.core import Counter as Count

    code, items = _refused_kinds()[kind]
    carrier = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    group = bytes(Count.enclose(qb64=items, code=code, version=Vrsn_2_0))
    nest = bytes(_parsed(carrier.wire).serder.raw) + group
    assert getattr(Parser(version=Vrsn_2_0).parse(
        ims=bytearray(exchanging.ipexing._normalizeNestedStream(nest)), framed=True,
        processive=False)[0], kind), "keripy reads the group as that kind"

    with raises_code(errors.MALFORMED_NEST) as caught:
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[nest])
    assert kind in str(caught.value)


async def test_x10_a_nest_too_deep_for_the_parser_is_refused_not_raised(
        agent, requester, monkeypatch, raises_code):
    class Recursing:
        def __init__(self, **kwargs):
            pass

        def parse(self, **kwargs):
            raise RecursionError("maximum recursion depth exceeded")

    inner = requester.exchange(route="/overture/batch", recipient=agent.aid, attributes={})
    monkeypatch.setattr(exchanging, "Parser", Recursing)
    with raises_code(errors.MALFORMED_NEST):
        agent.exchange(route=ROUTE, recipient=requester.aid, attributes={}, nests=[inner.wire])
