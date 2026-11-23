"""heti's replacement for keripy's Kever.locallyContributedIndices (tick 6ftf, the node beneath
@7z63w6ld). The removal rows in test_membership.py are what it exists for; these pin the
replacement's own properties and the guard that says when it can go.
"""

from keri.core import coring, eventing
from keri.core.signing import Signer

from heti.anchored.produce import keripatch

from .test_grouping import first  # noqa: F401
from .test_membership import _pair


def _verfer(seed: bytes) -> coring.Verfer:
    return Signer(raw=seed.ljust(32, b"\0")[:32], transferable=True).verfer


async def test_keripys_own_method_still_raises_for_a_member_not_in_the_list(first):
    """THE GUARD. While this passes, keripy still crashes on a removed member and the
    replacement is needed; when it fails, keripy has been fixed — delete keripatch."""
    _, _, membership = await _pair(first)
    kever = first._hby.kevers[membership.group.aid]
    try:
        keripatch.ORIGINAL(kever, [_verfer(b"a stranger")])
    except ValueError:
        return
    raise AssertionError("keripy no longer raises here: remove heti.anchored.produce.keripatch")


async def test_the_replacement_is_installed():
    assert eventing.Kever.locallyContributedIndices is keripatch.contributed


async def test_a_member_absent_from_the_list_contributed_nothing(first):
    _, _, membership = await _pair(first)
    kever = first._hby.kevers[membership.group.aid]
    assert kever.locallyContributedIndices([_verfer(b"a stranger")]) == []


async def test_every_key_the_member_ever_had_is_found_not_only_its_current_one(first):
    """Where keripy's version is looser: after the member rotates its own identifier, the key
    it contributed to the group's event is no longer its current one, and keripy would miss it."""
    alice, _, membership = await _pair(first)
    kever = first._hby.kevers[membership.group.aid]
    contributed = list(kever.verfers)
    cached = first._hby.habs[membership.group.aid].mhab
    old = cached.kever.verfers[0].qb64
    await first.facet(aid=cached.pre).rotate()
    assert cached.kever.verfers[0].qb64 != old, "the member's current key has moved"
    index = [verfer.qb64 for verfer in contributed].index(old)
    assert index in kever.locallyContributedIndices(contributed)


# --- @3hdhgz66: fetchWitnessState answered from key state ---


async def test_the_witness_state_replacement_is_installed():
    assert eventing.Kevery.fetchWitnessState is keripatch.witness_state


async def test_the_witness_state_replacement_agrees_with_keripys_walk_at_every_event(
        home, passcode, recovery):
    """Same answer at every sequence number, across rotations that change the witness set, and
    for a prefix the Kevery has never seen."""
    from heti.anchored import produce
    from .witnesses import Pool

    pool = await Pool(count=3).start()
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                    recovery=recovery) as box:
            first, second, third = [await box.learn_witness(oobi=pool.oobi(aid))
                                    for aid in pool.aids]
            facet = await box.mint(witnesses=(first, second), toad=1)
            await facet.anchor(seals=({"d": _digest("one")},))
            await facet.rotate(adds=[third], toad=2)
            await facet.anchor(seals=({"d": _digest("two")},))
            await facet.rotate(cuts=[first])
            await facet.anchor(seals=({"d": _digest("three")},))

            kevery = box._hab(facet.aid).kvy
            for sn in range(facet.key_state.sn + 2):
                ours = [prefixer.qb64 for prefixer in kevery.fetchWitnessState(facet.aid, sn)]
                theirs = [prefixer.qb64 for prefixer in
                          keripatch.ORIGINAL_WITNESS_STATE(kevery, facet.aid, sn)]
                assert ours == theirs, f"the answers differ at sn {sn}"
            assert kevery.fetchWitnessState("Eunknown", 0) == []
    finally:
        await pool.stop()


def _digest(label: str) -> str:
    return coring.Diger(ser=label.encode()).qb64


# --- @6nwugfvw: a witness serves a key history from a first-seen ordinal ---


async def _served_kel(home, passcode, recovery, events, ask):
    """Stand one witness up, anchor ``events`` times through it, and run ``ask(url, aid, db)``."""
    from heti.anchored import produce
    from .witnesses import Pool, settle

    pool = await Pool(count=1).start()
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                    recovery=recovery) as box:
            witness = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
            facet = await box.mint(witnesses=(witness,), toad=1)
            for label in range(events):
                await facet.anchor(seals=({"d": _digest(f"e{label}")},))
            await settle()
            await ask(pool.relays[witness].url, facet.aid, pool._closers[0].db)
    finally:
        await pool.stop()


async def _get(url, **params):
    import httpx

    async with httpx.AsyncClient(timeout=8.0) as client:
        return await client.get(f"{url}query", params=params)


async def test_the_query_replacement_is_installed():
    from keri.app import indirecting

    assert indirecting.QueryEnd.on_get is keripatch.query


async def test_keripys_own_query_end_still_ignores_fn(home, passcode, recovery, monkeypatch):
    """THE GUARD. While this passes, keripy's /query serves the whole key history whatever fn
    says, and heti's replacement is needed; when it fails, keripy honours fn — delete it."""
    from keri.app import indirecting

    monkeypatch.setattr(indirecting.QueryEnd, "on_get", keripatch.ORIGINAL_QUERY)

    async def ask(url, aid, db):
        whole = await _get(url, typ="kel", pre=aid)
        later = await _get(url, typ="kel", pre=aid, fn=2)
        assert whole.status_code == later.status_code == 200
        if later.content != whole.content:
            raise AssertionError("keripy now honours fn: remove keripatch.query")

    await _served_kel(home, passcode, recovery, 3, ask)


async def test_fn_serves_the_history_from_that_first_seen_ordinal(home, passcode, recovery):
    """Byte for byte what keripy's own first-seen replay gives from that ordinal, at every
    ordinal, and from nought exactly what the endpoint served before."""
    async def ask(url, aid, db):
        whole = await _get(url, typ="kel", pre=aid)
        for fn in range(6):
            answer = await _get(url, typ="kel", pre=aid, fn=fn)
            assert answer.status_code == 200
            assert answer.headers["content-type"] == "application/cesr"
            assert answer.content == b"".join(bytes(m) for m in db.clonePreIter(pre=aid, fn=fn))
            if fn == 0:
                assert answer.content == whole.content
        assert (await _get(url, typ="kel", pre=aid, fn=4)).content != b""

    await _served_kel(home, passcode, recovery, 4, ask)


async def test_fn_past_the_end_and_an_unknown_identifier_are_empty_answers(
        home, passcode, recovery):
    async def ask(url, aid, db):
        past = await _get(url, typ="kel", pre=aid, fn=50)
        unknown = await _get(url, typ="kel", pre="E" + "x" * 43, fn=0)
        assert (past.status_code, past.content) == (200, b"")
        assert (unknown.status_code, unknown.content) == (200, b"")

    await _served_kel(home, passcode, recovery, 1, ask)


async def test_fn_that_is_not_a_non_negative_integer_is_refused(home, passcode, recovery):
    async def ask(url, aid, db):
        for bad in ("-1", "x", "1.5"):
            assert (await _get(url, typ="kel", pre=aid, fn=bad)).status_code == 400, bad

    await _served_kel(home, passcode, recovery, 1, ask)


async def test_fn_with_sn_or_without_pre_is_refused(home, passcode, recovery):
    """sn names a sequence number and fn a first-seen ordinal, and an answer cannot start at
    both, so naming both is refused rather than one silently winning."""
    async def ask(url, aid, db):
        assert (await _get(url, typ="kel", pre=aid, fn=0, sn=0)).status_code == 400
        assert (await _get(url, typ="kel", fn=0)).status_code == 400

    await _served_kel(home, passcode, recovery, 1, ask)


async def test_without_fn_or_for_another_type_keripys_own_endpoint_answers(
        home, passcode, recovery):
    async def ask(url, aid, db):
        assert (await _get(url, typ="kel", pre=aid, sn=1)).status_code == 200
        assert (await _get(url, fn=0)).status_code == 400  # keripy's own: typ is required
        assert (await _get(url, typ="nonsense", fn=0)).status_code == 400

    await _served_kel(home, passcode, recovery, 1, ask)
