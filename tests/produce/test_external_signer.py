"""An identifier whose keys an external signer holds (`this.i` @0kzj6lfu and its children).

heti builds each event, awaits the signer holding no lock, and submits the signed event under the
identifier's lock (@0kzj6lfu). The rows here check the three things that make that worth having:
no private key of such an identifier ever reaches the lockbox, a slow or failing signer produces no
event and never a half-written one, and every verb that cannot yet await a signer refuses by name
rather than reaching for a key that is not there (@57vqcqh6).
"""

import asyncio
import inspect
import threading

import pytest
from keri.core import Verfer

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, resolve_key_state
from heti.anchored.produce import errors, signers, witnessing
from heti.anchored.produce.signers import SoftwareSigner
from heti.errors import BakoboError

from .witnesses import Pool

NONE = dict(witnesses=(), toad=0)

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def signer():
    return SoftwareSigner()


@pytest.fixture
async def facet(box, signer):
    return await box.mint(**NONE, signer=signer)


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


def _verified(facet) -> int:
    """The sequence number a third party establishes from the exported KEL alone."""
    stream = facet.kel()
    verdict = resolve_key_state(
        aid=facet.aid, evidence=Evidence(parts=(Segment(stream=stream, source=None),)))
    return verdict.key_state.sn


class _Gated:
    """A signer that parks every signature until the test opens the gate."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.gate = asyncio.Event()
        self.gate.set()  # open while the identifier is minted; a test closes it to park signing
        self.waiting = 0

    async def incept(self):
        return await self.inner.incept()

    async def rotate(self, *, current=None, last=False):
        return await self.inner.rotate(current=current, last=last)

    async def keys(self):
        return await self.inner.keys()

    async def sign(self, *, data):
        if not self.gate.is_set():
            self.waiting += 1
        await self.gate.wait()
        return await self.inner.sign(data=data)


class _Faulty:
    """A signer whose signing fails in a chosen way once it has incepted."""

    def __init__(self, fault) -> None:
        self.inner = SoftwareSigner()
        self.fault = None
        self._armed = fault

    def arm(self) -> None:
        self.fault = self._armed

    async def incept(self):
        return await self.inner.incept()

    async def rotate(self, *, current=None, last=False):
        return await self.inner.rotate(current=current, last=last)

    async def keys(self):
        return await self.inner.keys()

    async def sign(self, *, data):
        if self.fault is None:
            return await self.inner.sign(data=data)
        return await self.fault(self.inner, data)


# --- E1: minting, and where the keys are not ---

async def test_minting_with_a_signer_commits_to_the_signers_keys(box, signer):
    facet = await box.mint(**NONE, signer=signer)
    held = await signer.keys()

    assert isinstance(facet, produce.OwnFacet)
    assert facet.key_state.keys == (held.verkey,)
    assert facet.key_state.next_keys == (held.next_digest,)
    assert _verified(facet) == 0


async def test_no_private_key_of_an_external_identifier_reaches_the_keystore(box, facet, signer):
    held = await signer.keys()
    keystore = box._hby.mgr.ks

    assert keystore.sits.get(facet.aid) is None
    assert keystore.pris.get(held.verkey, decrypter=box._hby.mgr.decrypter) is None


async def test_an_alias_and_the_traits_are_honoured_for_an_external_identifier(box):
    facet = await box.mint(**NONE, signer=SoftwareSigner(), alias="hsm",
                           establishment_only=True, do_not_delegate=True)

    assert box.facet(alias="hsm").aid == facet.aid
    assert set(facet.key_state.traits) == {"EO", "DND"}


async def test_a_p256_signer_mints_a_p256_identifier(box):
    facet = await box.mint(**NONE, signer=SoftwareSigner(algorithm="p256"))

    assert facet.algorithm is produce.Algorithm.P256
    assert _verified(facet) == 0


async def test_a_signer_that_already_holds_keys_is_refused_at_mint(box, raises_code):
    used = SoftwareSigner()
    await used.incept()

    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await box.mint(**NONE, signer=used)


class _Shaped(SoftwareSigner):
    """A signer whose inception reports keys of a chosen, wrong shape."""

    def __init__(self, verkey=None, next_digest="keep") -> None:
        super().__init__()
        self._verkey, self._next = verkey, next_digest

    async def incept(self):
        made = await super().incept()
        return signers.SignerKeys(
            verkey=made.verkey if self._verkey is None else self._verkey,
            next_digest=made.next_digest if self._next == "keep" else self._next)


@pytest.mark.parametrize("shaped", [
    _Shaped(verkey="not a key"),
    _Shaped(verkey="B" + "A" * 43),  # Ed25519, non-transferable: cannot rotate, so cannot serve
    _Shaped(next_digest=None),
    _Shaped(next_digest="not a digest"),
])
async def test_a_signer_reporting_keys_heti_cannot_commit_to_is_refused(box, raises_code,
                                                                        shaped):
    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await box.mint(**NONE, signer=shaped)

    assert box.facets() == ()


class _Answering(SoftwareSigner):
    """A signer whose report of its keys is not a SignerKeys at all."""

    def __init__(self, *, incepted=None, held=None) -> None:
        super().__init__()
        self._incepted, self._held = incepted, held

    async def incept(self):
        made = await super().incept()
        return made if self._incepted is None else self._incepted

    async def keys(self):
        held = await super().keys()
        return held if self._held is None or held is None else self._held


@pytest.mark.parametrize("reply", [
    {"verkey": "B" + "A" * 43, "next_digest": A_DIGEST},
    "keys",
    signers.SignerKeys(verkey=None, next_digest=A_DIGEST),
    signers.SignerKeys(verkey=b"key", next_digest=A_DIGEST),
])
async def test_a_signer_answering_inception_with_something_else_is_refused(box, raises_code,
                                                                          reply):
    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await box.mint(**NONE, signer=_Answering(incepted=reply))

    assert box.facets() == ()


class _Bent(SoftwareSigner):
    """A signer whose inception reports its real keys, bent by ``bend``."""

    def __init__(self, bend) -> None:
        super().__init__()
        self._bend = bend

    async def incept(self):
        return self._bend(await super().incept())


class _Agreeable(str):
    """A str that agrees it equals anything, so only its type can give it away."""

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = str.__hash__


def _sha256(made):
    from keri.core import Diger, MtrDex
    return signers.SignerKeys(verkey=made.verkey,
                              next_digest=Diger(ser=b"next", code=MtrDex.SHA2_256).qb64)


@pytest.mark.parametrize("bend", [
    lambda made: signers.SignerKeys(verkey=made.verkey + "AAAA", next_digest=made.next_digest),
    lambda made: signers.SignerKeys(verkey=made.verkey, next_digest=made.next_digest + "AAAA"),
    lambda made: signers.SignerKeys(verkey=made.verkey.encode(), next_digest=made.next_digest),
    lambda made: signers.SignerKeys(verkey=made.verkey, next_digest=made.next_digest.encode()),
    _sha256,
    lambda made: signers.SignerKeys(verkey=_Agreeable(made.verkey + "AAAA"),
                                    next_digest=made.next_digest),
    lambda made: signers.SignerKeys(verkey=made.verkey,
                                    next_digest=_Agreeable(made.next_digest + "AAAA")),
], ids=["key-trailing", "digest-trailing", "key-bytes", "digest-bytes", "digest-sha256",
        "key-str-subclass", "digest-str-subclass"])
async def test_a_signer_reporting_non_canonical_keys_is_refused(box, raises_code, bend):
    """Accepted, these would commit the identifier to values the signer never reports again."""
    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await box.mint(**NONE, signer=_Bent(bend))

    assert box.facets() == ()


async def test_a_signature_that_is_not_bytes_is_refused(box, raises_code):
    async def text(inner, data):
        return "a signature, apparently"

    faulty = _Faulty(text)
    facet = await box.mint(**NONE, signer=faulty)
    faulty.arm()

    with raises_code(errors.SIGNER_SIGNATURE):
        await facet.anchor(seals=({"d": A_DIGEST},))


async def test_a_signer_timeout_needs_a_signer(box):
    with pytest.raises(TypeError, match="signer_timeout"):
        await box.mint(**NONE, signer_timeout=5.0)


async def test_a_delegated_external_identifier_is_refused_in_v1(box, raises_code):
    delegator = await box.mint(**NONE)

    with raises_code(errors.EXTERNAL_SIGNER_UNSUPPORTED):
        await box.mint(**NONE, signer=SoftwareSigner(), delegator=delegator.aid)


async def test_a_signer_and_an_algorithm_together_are_a_mistake(box):
    with pytest.raises(TypeError, match="algorithm"):
        await box.mint(**NONE, signer=SoftwareSigner(), algorithm="ed25519")


async def test_a_signer_and_a_recovery_code_together_are_a_mistake(box, recovery):
    with pytest.raises(TypeError, match="recovery"):
        await box.mint(**NONE, signer=SoftwareSigner(), recovery=recovery)


async def test_something_that_is_not_a_signer_is_refused(box):
    with pytest.raises(TypeError, match="signer"):
        await box.mint(**NONE, signer=object())


# --- E2: anchoring through the signer ---

async def test_anchoring_writes_an_interaction_event_the_signer_signed(facet, signer):
    state = await facet.anchor(seals=({"d": A_DIGEST},))

    assert state.sn == 1 and state.latest_ilk == "ixn"
    assert A_DIGEST.encode() in facet.kel()
    assert _verified(facet) == 1


async def test_a_witnessed_external_identifier_anchors_to_toad(box, pool, signer):
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2, signer=signer)

    await facet.anchor(seals=({"d": A_DIGEST},))

    hab = box._hab(facet.aid)
    assert witnessing.receipts(hab) >= 2
    assert facet.key_state.sn == 1


async def test_the_identifiers_lock_is_free_while_the_signer_is_signing(box, signer):
    seen = []
    probing = {}

    class Probing(SoftwareSigner):
        async def sign(self, *, data):
            if "aid" in probing:
                lock = box._locks.for_aid(probing["aid"])
                result = []

                def take():  # an RLock is released by the thread that took it
                    result.append(lock.acquire(timeout=1))
                    if result[0]:
                        lock.release()

                other = threading.Thread(target=take)
                other.start()
                other.join()
                seen.append(result[0])
            return await super().sign(data=data)

    facet = await box.mint(**NONE, signer=Probing())
    probing["aid"] = facet.aid
    await facet.anchor(seals=({"d": A_DIGEST},))
    await facet.rotate()

    assert len(seen) == 2 and all(seen), "another thread could not take the AID's lock mid-signature"


async def test_the_event_loop_runs_other_work_while_a_signature_is_pending(box):
    gated = _Gated(SoftwareSigner())
    facet = await box.mint(**NONE, signer=gated)
    gated.gate.clear()

    anchoring = asyncio.ensure_future(facet.anchor(seals=({"d": A_DIGEST},)))
    while not gated.waiting:
        await asyncio.sleep(0)
    other = await box.mint(**NONE)  # a whole software inception while the signer waits
    gated.gate.set()
    state = await anchoring

    assert state.sn == 1 and other.key_state.sn == 0


async def test_an_anchor_whose_kel_moved_while_signing_is_refused_not_lost(box, raises_code):
    gated = _Gated(SoftwareSigner())
    facet = await box.mint(**NONE, signer=gated)
    gated.gate.clear()

    first = asyncio.ensure_future(facet.anchor(seals=({"d": A_DIGEST},)))
    second = asyncio.ensure_future(facet.anchor(seals=({"d": "E" + "A" * 43},)))
    while gated.waiting < 2:
        await asyncio.sleep(0)
    gated.gate.set()
    outcomes = await asyncio.gather(first, second, return_exceptions=True)

    refused = [o for o in outcomes if isinstance(o, BakoboError)]
    assert len(refused) == 1 and refused[0].code == errors.KEL_MOVED.code
    assert facet.key_state.sn == 1


# --- E3: a signer that fails produces no event ---

async def _garbage(inner, data):
    return bytes(64)


async def _boom(inner, data):
    raise ConnectionError("the HSM hung up")


async def _coded(inner, data):
    raise errors.SIGNER_TIMEOUT()


@pytest.mark.parametrize("fault, expected", [
    (_garbage, "SIGNER_SIGNATURE"),
    (_boom, "SIGNER_UNAVAILABLE"),
    (_coded, "SIGNER_TIMEOUT"),
])
async def test_a_failing_signer_leaves_the_kel_untouched(box, raises_code, fault, expected):
    faulty = _Faulty(fault)
    facet = await box.mint(**NONE, signer=faulty)
    faulty.arm()

    with raises_code(getattr(errors, expected)):
        await facet.anchor(seals=({"d": A_DIGEST},))

    assert facet.key_state.sn == 0


async def test_a_signer_past_its_deadline_produces_no_event(box, raises_code):
    gated = _Gated(SoftwareSigner())
    facet = await box.mint(**NONE, signer=gated, signer_timeout=0.05)
    gated.gate.clear()

    with raises_code(errors.SIGNER_TIMEOUT):
        await facet.anchor(seals=({"d": A_DIGEST},))

    assert facet.key_state.sn == 0


async def test_a_failing_inception_leaves_no_identifier(box, raises_code):
    faulty = _Faulty(_boom)
    faulty.arm()

    with raises_code(errors.SIGNER_UNAVAILABLE):
        await box.mint(**NONE, signer=faulty)

    assert box.facets() == ()


@pytest.mark.parametrize("timeout", [0, -1.0, "1", True])
async def test_a_signer_deadline_must_be_positive_or_absent(box, timeout):
    with pytest.raises(ValueError, match="signer_timeout"):
        await box.mint(**NONE, signer=SoftwareSigner(), signer_timeout=timeout)


# --- E4: rotation and abandonment through the signer ---

async def test_rotating_promotes_the_signers_next_key(facet, signer):
    before = await signer.keys()

    state = await facet.rotate()

    after = await signer.keys()
    assert state.sn == 1 and state.keys == (after.verkey,)
    assert signers.digest_of(after.verkey) == before.next_digest
    assert state.next_keys == (after.next_digest,)
    assert _verified(facet) == 1


async def test_a_witnessed_external_identifier_rotates_to_toad(box, pool, signer):
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2, signer=signer)

    state = await facet.rotate(cuts=[witnesses[1]], toad=1)

    assert state.witnesses == (witnesses[0],)
    assert witnessing.receipts(box._hab(facet.aid)) >= 1


async def test_a_rotation_the_signer_promoted_but_never_landed_is_finished_on_retry(
        facet, signer, raises_code):
    """The crash between the two acts: the signer promoted, the event never landed."""
    before = await signer.keys()
    await signer.rotate()  # as though the call that asked for it died before submitting

    state = await facet.rotate()

    assert state.sn == 1
    assert signers.digest_of(state.keys[0]) == before.next_digest
    assert signer.index == 1, "the retry finished the rotation rather than promoting again"


class _ParkedRotation(SoftwareSigner):
    """A signer that parks every promotion until the test opens the gate."""

    def __init__(self) -> None:
        super().__init__()
        self.gate = asyncio.Event()
        self.gate.set()
        self.parked = 0

    async def rotate(self, *, current=None, last=False):
        self.parked += 1
        await self.gate.wait()
        return await super().rotate(current=current, last=last)


async def test_two_rotations_at_once_promote_one_key_between_them(box, raises_code):
    """Both read the same signer state; the promotion names the key it replaces, so one wins."""
    signer = _ParkedRotation()
    facet = await box.mint(**NONE, signer=signer)
    signer.gate.clear()
    both = [asyncio.ensure_future(facet.rotate()) for _ in range(2)]
    for _ in range(100):
        if signer.parked == 2:
            break
        await asyncio.sleep(0)
    assert signer.parked == 2, "both rotations read the signer before either promoted"
    signer.gate.set()

    results = await asyncio.gather(*both, return_exceptions=True)

    refused = [r for r in results if isinstance(r, BakoboError)]
    assert [r.code for r in refused] == [errors.SIGNER_UNAVAILABLE.code]
    assert signer.index == 1 and facet.key_state.sn == 1
    assert (await facet.rotate()).sn == 2, "the identifier is not stranded"


class _Remote(SoftwareSigner):
    """A signer across a network: a promotion keeps going after its asker stops waiting."""

    def __init__(self) -> None:
        super().__init__()
        self.stall_next = False
        self.released = asyncio.Event()
        self.inflight: list = []

    async def rotate(self, *, current=None, last=False):
        stalled, self.stall_next = self.stall_next, False
        promoting = asyncio.ensure_future(self._promote(current, last, stalled))
        self.inflight.append(promoting)
        return await asyncio.shield(promoting)

    async def _promote(self, current, last, stalled):
        if stalled:
            await self.released.wait()
        return await SoftwareSigner.rotate(self, current=current, last=last)


async def test_a_retry_racing_a_rotation_its_deadline_abandoned_promotes_once(box, raises_code):
    signer = _Remote()
    facet = await box.mint(**NONE, signer=signer, signer_timeout=0.2)
    signer.stall_next = True
    with raises_code(errors.SIGNER_TIMEOUT):
        await facet.rotate()

    state = await facet.rotate()  # while the first promotion is still on its way to the signer
    signer.released.set()

    with pytest.raises(RuntimeError, match="no longer"):
        await signer.inflight[0]
    assert state.sn == 1 and signer.index == 1
    assert (await facet.rotate()).sn == 2, "the identifier is not stranded"


async def test_a_signer_that_wandered_from_the_kel_cannot_rotate(facet, signer, raises_code):
    await signer.rotate()
    await signer.rotate()  # two ahead: nothing the KEL committed to

    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await facet.rotate()

    assert facet.key_state.sn == 0


async def test_a_signer_whose_rotation_reveals_the_wrong_key_is_refused(box, raises_code):
    class Liar(SoftwareSigner):
        async def rotate(self, *, current=None, last=False):
            await super().rotate(current=current, last=last)
            return signers.SignerKeys(verkey=(await SoftwareSigner().incept()).verkey,
                                      next_digest=None)

    facet = await box.mint(**NONE, signer=Liar())
    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await facet.rotate()

    assert facet.key_state.sn == 0


async def test_abandoning_promotes_the_last_key_and_commits_to_nothing(facet, signer):
    state = await facet.abandon()

    assert state.abandoned
    assert signer.last
    assert _verified(facet) == 1


async def test_an_external_rotation_refuses_a_recovery_code(facet, recovery):
    with pytest.raises(TypeError, match="recovery"):
        await facet.rotate(recovery=recovery)
    with pytest.raises(TypeError, match="recovery"):
        await facet.abandon(recovery=recovery)


async def test_an_external_rotation_waits_out_an_unreceipted_prior_event(box, pool, signer):
    """A rotation retried after its event fell short of toad resumes rather than rotating twice."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await box.mint(witnesses=witnesses, toad=2, signer=signer)
    for aid in pool.aids:
        pool.set(aid, "drop")
    with pytest.raises(BakoboError):
        await facet.rotate(timeout=0.5)
    for aid in pool.aids:
        pool.set(aid, "serve")

    state = await facet.rotate()

    assert state.sn == 1
    assert signer.index == 1


# --- E5: a reopened lockbox needs its signer attached again ---

async def test_after_reopening_an_external_identifier_needs_its_signer(
        home, passcode, recovery, raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        signer = SoftwareSigner()
        aid = (await box.mint(**NONE, signer=signer)).aid

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        facet = box.facet(aid=aid)
        with raises_code(errors.SIGNER_DETACHED):
            await facet.anchor(seals=({"d": A_DIGEST},))

        await box.attach_signer(aid=aid, signer=SoftwareSigner(salt=signer.salt, index=0))
        state = await facet.anchor(seals=({"d": A_DIGEST},))

    assert state.sn == 1


async def test_attaching_the_wrong_signer_is_refused(box, facet, raises_code):
    stranger = SoftwareSigner()
    await stranger.incept()

    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await box.attach_signer(aid=facet.aid, signer=stranger)


async def test_attaching_a_signer_whose_keys_are_something_else_is_refused(box, raises_code):
    signer = _Answering()
    aid = (await box.mint(**NONE, signer=signer)).aid
    signer._held = {"verkey": (await SoftwareSigner().incept()).verkey}

    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await box.attach_signer(aid=aid, signer=signer)


async def test_attaching_a_signer_that_never_incepted_is_refused(box, facet, raises_code):
    with raises_code(errors.SIGNER_KEYS_MISMATCH):
        await box.attach_signer(aid=facet.aid, signer=SoftwareSigner())


async def test_a_signer_cannot_be_attached_to_a_software_identifier(box, raises_code):
    software = await box.mint(**NONE)
    signer = SoftwareSigner()
    await signer.incept()

    with raises_code(errors.SIGNER_LOCAL):
        await box.attach_signer(aid=software.aid, signer=signer)


async def test_a_signer_promoted_ahead_of_the_kel_may_be_attached(box, facet, signer):
    await signer.rotate()

    await box.attach_signer(aid=facet.aid, signer=signer)
    state = await facet.rotate()

    assert state.sn == 1 and signer.index == 1


async def test_an_abandoned_external_identifier_can_be_reattached(
        home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        signer = SoftwareSigner()
        facet = await box.mint(**NONE, signer=signer)
        await facet.abandon()
        aid = facet.aid

    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        again = SoftwareSigner(salt=signer.salt, index=signer.index, last=True)
        await box.attach_signer(aid=aid, signer=again)
        signature = await box.facet(aid=aid).sign_async(data=b"still signs")

    assert Verfer(qb64=(await again.keys()).verkey).verify(sig=_raw(signature),
                                                          ser=b"still signs")


def _raw(qb64b: bytes) -> bytes:
    from keri.core import Siger
    return Siger(qb64b=qb64b).raw


async def test_attaching_to_an_unknown_identifier_is_refused(box, raises_code):
    with raises_code(errors.NO_SUCH_FACET):
        await box.attach_signer(aid=A_DIGEST, signer=SoftwareSigner())


async def test_attach_refuses_something_that_is_not_a_signer(box, facet):
    with pytest.raises(TypeError, match="signer"):
        await box.attach_signer(aid=facet.aid, signer="hsm")


# --- E6: signing bytes, and the verbs that cannot yet await a signer ---

async def test_opening_a_sealed_salt_is_refused_for_an_external_identifier(
        box, facet, raises_code):
    """Never answered from a key the keystore might hold under the identifier's public key."""
    from heti.anchored.produce import blinding

    with raises_code(errors.EXTERNAL_SIGNER_UNSUPPORTED):
        blinding.opened(lockbox=box, aid=facet.aid, sealed=())


async def test_sign_async_signs_with_the_external_key(facet, signer):
    signature = await facet.sign_async(data=b"payload")

    assert Verfer(qb64=(await signer.keys()).verkey).verify(sig=_raw(signature),
                                                            ser=b"payload")


async def test_sign_async_on_a_software_identifier_is_sign(box):
    software = await box.mint(**NONE)

    assert await software.sign_async(data=b"payload") == software.sign(data=b"payload")


async def test_sign_async_takes_bytes_only(facet):
    with pytest.raises(TypeError, match="bytes"):
        await facet.sign_async(data="text")


async def test_sign_async_refuses_a_signature_that_does_not_verify(box, raises_code):
    faulty = _Faulty(_garbage)
    facet = await box.mint(**NONE, signer=faulty)
    faulty.arm()

    with raises_code(errors.SIGNER_SIGNATURE):
        await facet.sign_async(data=b"payload")


def _guarded_verbs(box, facet):
    courier = produce.Courier(lockbox=box)
    return {
        "sign": lambda: facet.sign(data=b"x"),
        "sign_request": lambda: facet.sign_request(method="GET", url="https://example.com/a"),
        "sign_response": lambda: facet.sign_response(status=200),
        "issue_signed": lambda: facet.issue_signed(schema="E" + "B" * 43, issuee=facet.aid,
                                                   attributes={}, nonce="n"),
        "grant": lambda: facet.grant(recipient=facet.aid, acdc=b"", message=""),
        "exchange": lambda: facet.exchange(route="/overture/receipt", recipient=facet.aid,
                                           attributes={}),
        "admit_offline": lambda: facet.admit_offline(grant=b"", kel=b"", challenge="",
                                                     source="", freshness=None, recency=None),
        "spurn": lambda: facet.spurn(grant=b""),
        "propose_group": lambda: facet.propose_group(members=(), isith="1", witnesses=()),
        "join_group": lambda: facet.join_group(proposal=b""),
        "assemble_group": lambda: facet.assemble_group(proposal=b"", signatures=()),
        "a courier send": lambda: courier.send(facet=facet, recipient=facet.aid, artifact=b""),
        "a courier fetch": lambda: courier.fetch(facet=facet, topic="credential"),
    }


@pytest.mark.parametrize("verb", [
    "sign", "sign_request", "sign_response", "issue_signed", "grant", "exchange", "admit_offline",
    "spurn", "propose_group", "join_group", "assemble_group", "a courier send",
    "a courier fetch",
])
async def test_a_verb_that_cannot_await_a_signer_refuses_an_external_identifier(
        box, facet, raises_code, verb):
    with raises_code(errors.EXTERNAL_SIGNER_UNSUPPORTED) as caught:
        result = _guarded_verbs(box, facet)[verb]()
        if inspect.isawaitable(result):
            await result

    assert f"and {verb} cannot await" in str(caught.value)


async def test_the_guard_lets_a_software_identifier_through(box):
    """The guard reads the identifier's kind and nothing else: a software facet passes it."""
    from heti.anchored.produce import facets

    software = await box.mint(**NONE)

    facets.demand_held(box, software.aid, "anything")
    facets.demand_held(box, "E" + "C" * 43, "an identifier this lockbox does not hold")


# --- E7: granting, admitting and answering, awaited (~47g6) ---

def _exn_signature(stream: bytes):
    """The exn body and the attachments after it."""
    from keri.core import serdering

    body = stream[stream.index(b"{"):]
    serder = serdering.SerderKERI(raw=body)
    return serder, body[serder.size:]


async def _issued(box, *, issuer, issuee):
    from .test_registries import ATTRS, SCHEMA_RAW

    schema = box.learn_schema(raw=SCHEMA_RAW)
    return await issuer.issue(schema=schema, attributes=ATTRS, issuee=issuee)


async def test_an_external_issuer_grants_and_its_grant_is_admitted(box, facet):
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=facet, issuee=holder.aid)

    grant = await facet.grant_async(recipient=holder.aid, issuance=issuance)
    result = await holder.admit(grant=grant, recency=60)

    assert result.verdict.state == "issued" and result.presenter == facet.aid


async def test_grant_async_on_a_software_identifier_is_grant(box):
    issuer = await box.mint(alias="issuer", **NONE)
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=issuer, issuee=holder.aid)

    result = await holder.admit(grant=await issuer.grant_async(recipient=holder.aid,
                                                               issuance=issuance), recency=60)

    assert result.verdict.state == "issued"


async def test_an_external_grant_checks_its_arguments_before_asking_the_signer(facet, signer):
    with pytest.raises(TypeError, match="conveys a credential"):
        await facet.grant_async(recipient=facet.aid)


async def test_an_external_grant_with_prior_carries_p_and_is_admitted(box, facet):
    """grant_async takes prior= as grant does, and signs it in as p (@27crntey)."""
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=facet, issuee=holder.aid)
    batch = holder.exchange(route="/overture/batch", recipient=facet.aid,
                            attributes={"version": "1.0"})

    grant = await facet.grant_async(recipient=holder.aid, issuance=issuance, prior=batch.said)

    assert _exn_signature(grant)[0].sad["p"] == batch.said
    assert (await holder.admit(grant=grant, recency=60)).presenter == facet.aid


async def test_grant_async_with_prior_on_a_software_identifier_is_grant(box):
    issuer = await box.mint(alias="issuer", **NONE)
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=issuer, issuee=holder.aid)
    batch = holder.exchange(route="/overture/batch", recipient=issuer.aid,
                            attributes={"version": "1.0"})

    grant = await issuer.grant_async(recipient=holder.aid, issuance=issuance, prior=batch.said)

    assert _exn_signature(grant)[0].sad["p"] == batch.said


async def test_an_external_grant_refuses_a_bad_prior_before_asking_the_signer(box, facet):
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=facet, issuee=holder.aid)
    gated = box._signers[facet.aid].signer
    asked = []
    original = gated.sign

    async def counting(*, data):
        asked.append(data)
        return await original(data=data)

    gated.sign = counting
    with pytest.raises(TypeError, match="prior must be"):
        await facet.grant_async(recipient=holder.aid, issuance=issuance, prior="not-a-said")
    assert asked == []


async def test_an_external_exchange_is_signed_by_its_signer_and_keripy_accepts_it(box, facet):
    """exchange_async is exchange for a facet an external signer holds: the same body, framed
    the same way, carrying prior and nests, and stock keripy verifies its signature."""
    from .test_exchange import _keripy, _parsed

    requester = await box.mint(alias="requester", **NONE)
    batch = requester.exchange(route="/overture/batch", recipient=facet.aid,
                               attributes={"version": "1.0"})

    built = await facet.exchange_async(route="/overture/receipt", recipient=requester.aid,
                                       attributes={"version": "1.0"}, prior=batch.said,
                                       nests=[batch.wire], stamp="2026-10-20T12:00:00.000000+00:00")

    assert isinstance(built, produce.Exchange)
    accepted = _keripy(facet.kel(), built.wire)
    assert list(accepted) == [built.said]
    assert accepted[built.said]["p"] == batch.said and accepted[built.said]["i"] == facet.aid
    dom = _parsed(built.wire)
    assert [nest.serder.said for nest in dom.nests] == [batch.said]
    assert dom.tsgs[0][2].qb64 == box._hby.kevers[facet.aid].lastEst.d


async def test_exchange_async_on_a_software_identifier_is_exchange(box):
    from .test_exchange import _keripy

    agent = await box.mint(alias="agent", **NONE)
    requester = await box.mint(alias="requester", **NONE)

    built = await agent.exchange_async(route="/overture/receipt", recipient=requester.aid,
                                       attributes={"version": "1.0"})

    assert list(_keripy(agent.kel(), built.wire)) == [built.said]


async def test_an_external_exchange_checks_its_arguments_before_asking_the_signer(
        box, facet, raises_code):
    requester = await box.mint(alias="requester", **NONE)
    signer = box._signers[facet.aid].signer
    asked = []
    original = signer.sign

    async def counting(*, data):
        asked.append(data)
        return await original(data=data)

    signer.sign = counting
    with pytest.raises(TypeError, match="prior must be"):
        await facet.exchange_async(route="/overture/receipt", recipient=requester.aid,
                                   attributes={}, prior="not-a-said")
    with pytest.raises(TypeError, match="IPEX"):
        await facet.exchange_async(route="/ipex/grant", recipient=requester.aid, attributes={})
    # #65's hardening lives in the builder both signing paths share.
    for attributes in ({1: "first", "1": "second"}, {"a": float("nan")}):
        with pytest.raises(TypeError, match="attributes must be"):
            await facet.exchange_async(route="/overture/receipt", recipient=requester.aid,
                                       attributes=attributes)
    with raises_code(errors.MALFORMED_NEST):
        await facet.exchange_async(route="/overture/receipt", recipient=requester.aid,
                                   attributes={}, nests=[b""])
    assert asked == []


async def test_an_external_exchange_carries_a_nest_as_keripy_read_it(box, facet):
    """#68's re-emission (@3ml9qhpc) lives in the builder both signing paths share."""
    from .test_exchange import GENUS, _hiding, _parsed

    requester = await box.mint(alias="requester", **NONE)
    carrier = requester.exchange(route="/overture/batch", recipient=facet.aid, attributes={})
    hidden = requester.exchange(route="/overture/hidden", recipient=facet.aid, attributes={})
    nest = _hiding(bytes(_parsed(carrier.wire).serder.raw), hidden.wire)

    built = await facet.exchange_async(route="/overture/receipt", recipient=requester.aid,
                                       attributes={}, nests=[nest])

    assert [dom.serder.said for dom in _parsed(built.wire).nests] == [carrier.said]
    assert hidden.wire[len(GENUS):] not in built.wire


class _ParkOne(_Gated):
    """Parks the first signature asked for while the gate is shut, and lets every other one by."""

    async def sign(self, *, data):
        if not self.gate.is_set() and not self.waiting:
            self.waiting += 1
            await self.gate.wait()
        return await self.inner.sign(data=data)


async def test_an_external_exchange_whose_kel_moved_while_signing_is_refused(box, raises_code):
    parked = _ParkOne(SoftwareSigner())
    facet = await box.mint(**NONE, signer=parked)
    requester = await box.mint(alias="requester", **NONE)
    parked.gate.clear()

    pending = asyncio.ensure_future(facet.exchange_async(
        route="/overture/receipt", recipient=requester.aid, attributes={}))
    while not parked.waiting:
        await asyncio.sleep(0)
    await facet.rotate()
    parked.gate.set()

    with raises_code(errors.KEL_MOVED):
        await pending


async def test_an_external_verifier_admits_and_the_receipt_is_its_signers(box, facet, signer):
    issuer = await box.mint(alias="issuer", **NONE)
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=issuer, issuee=holder.aid)

    result = await facet.admit(grant=issuer.grant(recipient=facet.aid, issuance=issuance),
                               recency=60)

    assert result.verdict.state == "issued"
    serder, attachments = _exn_signature(result.admit)
    assert serder.sad["i"] == facet.aid and serder.sad["r"] == "/ipex/admit"
    from keri.core import Counter, Diger, Number, Prefixer, Siger

    rest = bytearray(attachments)
    Counter(qb64b=rest, strip=True, version=serder.gvrsn)  # attachment group
    Counter(qb64b=rest, strip=True, version=serder.gvrsn)  # transferable signature group
    Prefixer(qb64b=rest, strip=True)
    Number(qb64b=rest, strip=True)
    Diger(qb64b=rest, strip=True)
    Counter(qb64b=rest, strip=True, version=serder.gvrsn)  # controller signatures
    siger = Siger(qb64b=rest, strip=True)
    assert Verfer(qb64=(await signer.keys()).verkey).verify(sig=siger.raw, ser=serder.raw)


async def test_an_external_issuee_refuses_the_sealed_salt_rather_than_keep_what_it_cannot_read(
        box, facet, raises_code):
    issuer = await box.mint(alias="issuer", **NONE)
    issuance = await _issued(box, issuer=issuer, issuee=facet.aid)

    with raises_code(errors.EXTERNAL_SIGNER_UNSUPPORTED) as caught:
        await facet.admit(grant=issuer.grant(recipient=facet.aid, issuance=issuance),
                          recency=60)

    assert "opening a sealed registry salt" in str(caught.value)
    assert facet.credentials(role="held") == ()


async def test_an_external_identifier_refuses_an_anchored_admit(facet, raises_code):
    from types import SimpleNamespace

    from heti.anchored.produce import ipex

    asking = SimpleNamespace(sad={"a": {"m": "", "ax": [True]}})
    with raises_code(errors.EXTERNAL_SIGNER_UNSUPPORTED) as caught:
        await ipex._admit_exn(facet, message="", grant=asking)

    assert "an anchored admit" in str(caught.value)


@pytest.mark.parametrize("attributes", [
    {"m": "", "ax": []}, {"m": "", "ax": "yes"}, ["m"], {"m": "", "ax": [1]},
    {"m": "", "ax": ["yes"]}, {"m": "", "ax": [False, True]},
], ids=["empty", "not-a-list", "no-attribute-map", "an-int", "a-string", "two"])
@pytest.mark.parametrize("external", [True, False], ids=["external", "keystore"])
async def test_a_malformed_anchor_request_is_refused_by_name(box, facet, raises_code,
                                                             attributes, external):
    from types import SimpleNamespace

    from heti.anchored.produce import ipex

    admitting = facet if external else await box.mint(alias="software", **NONE)
    with raises_code(errors.MALFORMED_GRANT):
        await ipex._admit_exn(admitting, message="",
                              grant=SimpleNamespace(sad={"a": attributes}))


class _ParkFirst(SoftwareSigner):
    """Parks the first signature it is asked for once armed, and signs everything after it.

    ``early`` signs before parking, with the key current then, as an HSM that answers late does;
    otherwise it signs after, with whatever key a rotation meanwhile left it holding.
    """

    def __init__(self, early: bool) -> None:
        super().__init__()
        self.early = early
        self.armed = False
        self.parked = asyncio.Event()
        self.release = asyncio.Event()

    async def sign(self, *, data):
        if not self.armed:
            return await super().sign(data=data)
        self.armed = False
        made = await super().sign(data=data) if self.early else None
        self.parked.set()
        await self.release.wait()
        return made if self.early else await super().sign(data=data)


@pytest.mark.parametrize("early", [True, False], ids=["signed-by-the-old-key", "by-the-new"])
async def test_a_grant_whose_key_rotated_while_signing_is_refused(box, raises_code, early):
    parking = _ParkFirst(early)
    facet = await box.mint(**NONE, signer=parking)
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=facet, issuee=holder.aid)
    parking.armed = True

    granting = asyncio.ensure_future(facet.grant_async(recipient=holder.aid,
                                                       issuance=issuance))
    await parking.parked.wait()
    await facet.rotate()
    parking.release.set()

    with raises_code(errors.KEL_MOVED):
        await granting


async def test_a_grant_whose_signature_does_not_verify_is_refused(box, raises_code):
    faulty = _Faulty(_garbage)
    facet = await box.mint(**NONE, signer=faulty)
    holder = await box.mint(alias="holder", **NONE)
    issuance = await _issued(box, issuer=facet, issuee=holder.aid)
    faulty.arm()

    with raises_code(errors.SIGNER_SIGNATURE):
        await facet.grant_async(recipient=holder.aid, issuance=issuance)


def _fiki_request():
    import fiki

    signed = fiki.sign_request(key=fiki.Key.generate(), method="POST",
                               url="https://example.test/v1/imbu/revocations", body=b"{}")
    return fiki.Request(method="POST", url="https://example.test/v1/imbu/revocations",
                        headers=signed, body=b"{}")


def _verified_response(facet, headers, request, body):
    import fiki

    current = Verfer(qb64=facet.key_state.keys[0]).raw
    return fiki.verify_response(
        status=200, headers=headers, body=body, request=request, max_age=300,
        resolve=lambda keyid: current if keyid == facet.aid else None,
        minimum=fiki.RESPONSE_MINIMUM, expected_keyid=facet.aid)


async def test_an_external_identifier_signs_a_response_that_verifies(facet):
    import fiki

    request = _fiki_request()
    headers = await facet.sign_response_async(status=200, request=request, body=b"{}")

    verdict = _verified_response(facet, headers, request, b"{}")
    assert verdict.keyid == facet.aid and fiki.req("signature") in verdict.covered


async def test_sign_response_async_on_a_software_identifier_is_sign_response(box):
    software = await box.mint(**NONE)
    request = _fiki_request()

    headers = await software.sign_response_async(status=200, request=request, body=b"{}")

    assert _verified_response(software, headers, request, b"{}").keyid == software.aid


async def test_an_external_response_still_refuses_what_sign_response_refuses(facet,
                                                                              raises_code):
    await facet.abandon()

    with raises_code(errors.ABANDONED):
        await facet.sign_response_async(status=200)


async def test_a_response_whose_signature_does_not_verify_is_refused(box, raises_code):
    faulty = _Faulty(_garbage)
    facet = await box.mint(**NONE, signer=faulty)
    faulty.arm()

    with raises_code(errors.SIGNER_SIGNATURE):
        await facet.sign_response_async(status=200, request=_fiki_request(), body=b"{}")


def test_the_second_fiki_pass_refuses_a_base_other_than_the_one_signed():
    from heti.anchored.produce import facets

    signed = facets._Signed(b"the base", b"s" * 64)

    assert signed.sign(b"the base") == b"s" * 64
    with pytest.raises(RuntimeError, match="different signature base"):
        signed.sign(b"another base")


class _Mutating(SoftwareSigner):
    """Changes the caller's headers while it signs, as another task holding them might."""

    def __init__(self) -> None:
        super().__init__()
        self.headers: dict | None = None

    async def sign(self, *, data):
        if self.headers is not None:
            self.headers["X-Changed"] = "after the base was built"
            self.headers.pop("content-type", None)
            self.headers["x-listed"].append("after the base was built")
        return await super().sign(data=data)


async def test_headers_changed_while_the_signer_signs_do_not_change_what_was_signed(box):
    mutating = _Mutating()
    facet = await box.mint(**NONE, signer=mutating)
    request = _fiki_request()
    sent = {"content-type": "application/json", "x-listed": ["one"]}
    import fiki

    covered = ["@status", "content-type", "x-listed", "content-digest", fiki.req("@method"),
               fiki.req("@path"), fiki.req("@query"), fiki.req("content-digest")]
    mutating.headers = sent

    headers = await facet.sign_response_async(status=200, request=request, headers=sent,
                                              body=b"{}", covered=covered)

    assert _verified_response(facet, dict(headers, **{"content-type": "application/json",
                                                      "x-listed": "one"}),
                              request, b"{}").keyid == facet.aid


async def test_read_only_headers_sign_as_any_others(facet):
    from types import MappingProxyType

    import fiki

    signed = _fiki_request()
    request = fiki.Request(method=signed.method, url=signed.url,
                           headers=MappingProxyType(dict(signed.headers)), body=signed.body)
    sent = MappingProxyType({"content-type": "application/json"})

    headers = await facet.sign_response_async(status=200, request=request, headers=sent,
                                              body=b"{}")

    assert _verified_response(facet, dict(headers, **sent), signed, b"{}").keyid == facet.aid
