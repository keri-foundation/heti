"""Establish key state by replaying evidence locally.

heti always verifies (``this.i`` @lg5q7y). Nothing here accepts an answer from anywhere: the bytes
are replayed into a scratch keripy database and the verdict reports what that replay established,
which is what makes a third party's re-verification the same computation rather than a re-derivation
of heti's opinion.

Two properties of keripy shape the code more than they look like they should. Its ``Parser``
absorbs faults rather than raising, so a failure is judged by what the evidence *established* and
never by what it survived — which is the fail-closed direction anyway. And ``Kevery.kevers`` is the
database's own key-state map, so every replay here gets its own scratch environment and shares
nothing with any other (@vpttan).
"""

from __future__ import annotations

import json

import datetime
from collections.abc import Iterable, Mapping
from dataclasses import replace

from keri.core import Kevery, Parser, coring, indexing, routing
from keri.core.counting import CtrDex_2_0, Counter
from keri.kering import Version, Vrsn_1_0, Vrsn_2_0

from heti.anchored import errors
from heti.ephemeral.dialect import read_signed_request, rebuild_signed_request

from .scratch import scratch
from .types import Agreement, AnchoredVerdict, Evidence, KeyState

Signature = str | bytes | bytearray | Iterable[str | bytes | bytearray]
"""One CESR-qualified indexed signature, or several — the members' signatures for a group."""


def resolve_key_state(*, aid: str, evidence: Evidence, as_of: int | str | None = None,
                      threshold: int | None = None) -> AnchoredVerdict:
    """Establish ``aid``'s key state from ``evidence``, or raise saying why it could not be.

    ``threshold`` is how many sources must independently establish the state before heti will
    report it. It governs confidence about duplicity and omission — never which state is current,
    which is decided by the evidence alone (@3j4skx).

    It defaults to **none required**, because the pure path exists for a caller replaying bytes it
    already holds — the third party re-verifying from public bytes that @wklziv keeps these
    functions public for, who has no watcher set and no provenance to offer. Requiring an
    attributable source by default would make that caller impossible to serve. Pooling defends
    omission, and a caller who wants that defence asks for it.
    """
    _reject_kel_less(aid)
    if not evidence.parts:
        raise errors.MISSING_EVIDENCE()
    _reject_time_addressing(as_of)

    with scratch() as db:
        faults = []
        kevery = _accumulate(db, (part.stream for part in evidence.parts), faults)
        if aid not in kevery.kevers:
            raise _why_nothing_was_established(db, aid, faults)
        current = read_key_state(kevery.kevers[aid].state())
        # The chain above the subject is part of what was verified, so it is walked here and
        # reported (@8zy2zrh3). A delegated AID that reached this point reached it *because* its
        # chain was present — keripy will not establish one without it.
        chain = _chain(kevery, current)
        # A fork anywhere in the chain destroys the subject's verifiability, so the search covers
        # every link rather than only the identifier the caller named.
        forks = {link.aid: found for link in (current, *chain) if (found := _forks(db, link.aid))}
        key_state = current if as_of is None else read_key_state(
            _rewind(db, aid, as_of, current.sn, faults,
                    chain=tuple(reversed([link.aid for link in chain]))),
        )

    # A duplicitous identifier has no key state heti can report, so this dominates everything
    # below it, threshold included (@d6gxvs, @3j4skx).
    if forks:
        reversed_forks = _forks_reversed(evidence)
        for forked_aid, found in forks.items():
            if unreconciled := found & reversed_forks.get(forked_aid, frozenset()):
                raise _duplicity(forked_aid, evidence, min(unreconciled), threshold)

    agreement = _agreement(aid, evidence, key_state, threshold)  # ~4vvc: wrong for an as_of below the head
    return AnchoredVerdict(
        aid=aid, key_state=key_state, evidence=evidence, agreement=agreement,
        delegation=chain,
    )


def _chain(kevery, state) -> tuple[KeyState, ...]:
    """The delegators above ``state``, immediate first, up to the root.

    Walked from the key states the replay already established rather than re-read from the stream:
    a delegated AID only enters ``kevers`` at all once its whole chain has been accepted, so every
    link is necessarily there and none of this can fail (@8zy2zrh3).
    """
    links, seen = [], {state.aid}
    while state.delegator and state.delegator not in seen:
        seen.add(state.delegator)
        state = read_key_state(kevery.kevers[state.delegator].state())
        links.append(state)
    return tuple(links)


GENUS_CODE_LENGTH = len(Counter.makeGVC(version=Version))
"""Width of the KERI/ACDC genus-version count code every segment must begin with."""

GENUS_CODE = CtrDex_2_0.KERIACDCGenusVersion.encode()
"""The count code a genus pin opens with, whatever version it names — keripy's, not a literal.

The same in the v1 and v2 tables, so it answers "does this stream state its genus" for either;
which genus it states is :func:`_check_genus`'s question, not this one's."""


def genus_stated(stream: bytes) -> bool:
    """Whether ``stream`` opens with a genus pin, leaving which one to :func:`_check_genus`."""
    return stream.startswith(GENUS_CODE)

SUPPORTED_GENERA = frozenset({(Vrsn_1_0.major, Vrsn_1_0.minor), (Vrsn_2_0.major, Vrsn_2_0.minor)})
"""The CESR genus versions this build has count-code tables for."""


def _check_genus(stream: bytes) -> None:
    """Require a segment to state which count-code table frames its attachments.

    Not pedantry. keripy's parser falls back to a default table when a stream says nothing, and the
    tables reassign code points across the v1/v2 boundary — so a wrong guess mis-frames attachments
    and drops controller signatures *silently* rather than rejecting (@4ixjgb).
    """
    try:
        counter = Counter(qb64b=bytes(stream[:GENUS_CODE_LENGTH]))
        stated = counter.name == "KERIACDCGenusVersion"
    except Exception:
        stated = False
    if not stated:
        raise errors.MISSING_GENUS()

    genus = Counter.b64ToVer(counter.countToB64(l=3))
    if (genus.major, genus.minor) not in SUPPORTED_GENERA:
        raise errors.UNSUPPORTED_GENUS(genus=f"{genus.major}.{genus.minor}")


SHORTAGE_KINDS = frozenset({"ShortageError"})
"""Fault kinds meaning the stream merely ended early, so more bytes are the remedy."""

REJECTED_KINDS = {
    "ValidationError": lambda: errors.EVENT_SIG_MISMATCH,
    "MisdigestError": lambda: errors.EVENT_CHAIN_BROKEN,
}
"""Fault kinds where keripy refused an event outright rather than holding it back.

An allow-list, not a deny-list, and the difference matters. keripy documents ``kind`` as unpinned
across releases, so a name heti does not recognise must fall through to the escrow reading it would
have got anyway — where a deny-list would promote it to a permanent refusal and turn a recoverable
log into an unrecoverable one. ``ValidationError`` is safe to name because it is the root of
keripy's validation family: ``faultKind`` reports the most derived class, so an escrowing condition
like ``MissingWitnessSignatureError`` never arrives under it.
"""


def _rejected(faults, aid):
    """The error for the first event keripy refused outright, if it refused one.

    Earliest first, because a refused event leaves every later one chaining from something never
    accepted — the refusal is the root and the disorder is its consequence, exactly as a witness
    shortfall is the root of the disorder it causes. Reporting the consequence would offer a retry
    that can never succeed.
    """
    for fault in faults or ():
        if fault.pre == aid and fault.kind in REJECTED_KINDS:
            return REJECTED_KINDS[fault.kind]()(sn=fault.sn)
    return None


def _accumulate(db, streams, faults=None) -> Kevery:
    """Walk streams into a database and return the Kevery that holds what they established.

    ``faults`` is keripy's opt-in fault sink, and ``None`` opts out. It records what the parse loop
    *did*, not what became
    of a message — a stream truncated after its inception faults on the tail and still establishes
    the inception — so heti judges by what was established and reads faults only to explain a
    failure it has already found.
    """
    kevery = _kevery(db)
    for stream in streams:
        _check_genus(stream)
        Parser(faults=faults).parse(ims=bytearray(stream), kvy=kevery, rvy=kevery.rvy, local=False)
    _settle(kevery)
    return kevery


def _kevery(db) -> Kevery:
    """A replay that can consume what a KERI server actually serves (@9ffgeyjj).

    An OOBI response is key events and signed endpoint replies in one stream, and a Kevery built
    without a Revery faults on every reply. Those faults carry the SUBJECT's prefix, and
    :func:`_rejected` maps a ``ValidationError`` to a controller-signature failure — so a healthy
    stream was reported as one that is not validly signed. Registering the routes makes the replies
    ordinary parsed messages instead.

    Key state is still derived from key events and from nothing else. heti reads ``kevers`` and has
    never read the key-state-notice store, so a notice stays what @lg5q7y says it is — a doorbell,
    not an answer — and ``lax=False`` refuses one from a source with no standing anyway.
    """
    router = routing.Router()
    revery = routing.Revery(db=db, rtr=router, lax=False, local=False)
    kevery = Kevery(db=db, lax=False, local=False, rvy=revery)
    kevery.registerReplyRoutes(router=router)
    return kevery


def _settle(kevery) -> None:
    """Drive escrows until a pass changes nothing (@3gx32zqn).

    One pass is not enough, measured. keripy's escrow processing promotes what its inputs allow on
    the pass it is running, so a delegated event whose own delegator was promoted *during* that pass
    has to wait for the next one — which for a two-deep delegation chain means the leaf stays
    escrowed forever. keripy never notices because it is driven by a Doer that calls this every
    tick; heti calls it from a pure function and does.

    Progress is measured as the established identifiers and their sequence numbers, rather than as
    the size of the escrows: an escrow also shrinks when an event is dropped, and what matters here
    is whether anything was *accepted*. Termination is the evidence's — every pass that continues
    has accepted at least one more event from a finite stream — so there is no counter to cap the
    delegation depth heti can verify.
    """
    settled = None
    while settled != (reached := {pre: kever.sner.num for pre, kever in kevery.kevers.items()}):
        settled = reached
        kevery.processEscrows()


def _replay(streams) -> dict:
    """Replay streams into one throwaway environment and return the key states they established."""
    with scratch() as db:
        kevery = _accumulate(db, streams)
        return {pre: kever.state() for pre, kever in kevery.kevers.items()}


def genusify(stream: bytes) -> bytes:
    """State the count-code table these bytes are framed by, when they do not state it themselves.

    keripy's own replay is not genus-pinned — ``messagize`` defaults ``genusify=False`` and no call
    site in the fork passes ``True`` — while heti requires every segment to say which table frames
    its attachments, precisely so a consumer rejects rather than mis-frames (@4ixjgb). heti states
    it because heti is the one that knows what it just asked for.

    Shared by the consume half's watcher and the produce half's corroboration, which fetch from the
    same servers over different paths and would otherwise each carry a copy of this rule.
    """
    return stream if genus_stated(stream) else bytes(Counter.makeGVC(version=Version)) + stream


def establishes(*, aid: str, stream: bytes) -> bool:
    """Whether these bytes, **on their own**, establish a key state for ``aid``.

    The question "did this source contribute anything about the identifier I asked about", which is
    what separates a witness that answered from one that answered with something else. It is the
    same test :func:`_agreement` applies per segment, named and made public because the produce
    half's corroboration asks it too (@7xvdw8yv) and two copies would drift.

    Alone is the operative word, and it is deliberate: a source is credited with what it supplied,
    never with what it supplied *plus* what somebody else did. It also means this answers False for
    a delegated AID whose delegator's KEL is elsewhere, which is correct here — that source did not
    supply enough — and is the same fact tick ``7oxg`` has to generalise.
    """
    try:
        return _replay((stream,)).get(aid) is not None
    except Exception:
        # Bytes that are not a stream heti can even begin to frame establish nothing, which is the
        # answer the caller needs; distinguishing how they were malformed is not this call's job.
        return False


def forked_at(*, db, aid) -> frozenset[int]:
    """Sequence numbers with an escrowed event absent from the accepted KEL (@79mnwny6).

    A recovery leaves the superseded event in ``kels`` at its original sequence number. If
    keripy escrows another delivery of that same SAID, it is a copy rather than a fork.
    """
    return frozenset(
        sn for _, sn, dig in db.ldes.getAllItemIter(keys=aid)
        if dig not in db.kels.get(keys=aid, on=sn)
    )


def _forks(db, aid) -> frozenset[int]:
    """Sequence numbers where keripy held back a conflicting version of this identifier's event.

    Read rather than inferred: keripy files an event it accepted nowhere but cannot dismiss into
    the duplicitous escrow, which is the record the spec treats as the evidence of a fork — a parse
    fault is explicitly not that (keripy's own ``Fault`` docstring).
    """
    return forked_at(db=db, aid=aid)


def _forks_reversed(evidence) -> dict:
    """The same question asked of the evidence in the opposite order.

    keripy's superseding rules reconcile a recovery rotation over an interaction only when the
    interaction is seen first, so a lawful recovery reads as a fork whenever the sources happened to
    answer the other way round. Asking twice makes the finding depend on the events rather than on
    who replied first, and keeps keripy the only interpreter of what supersedes what (@d6gxvs).
    """
    with scratch() as db:
        _accumulate(db, tuple(part.stream for part in reversed(evidence.parts)))
        aids = {pre for (pre,), _, _ in db.ldes.getAllItemIter()}
        # Keyed by AID, because the question is now asked of every link in a chain and a fork above
        # the subject invalidates it just as surely as one in its own KEL.
        return {pre: found for pre in aids if (found := forked_at(db=db, aid=pre))}


def _duplicity(aid, evidence, sn, threshold):
    """The refusal, carrying the agreement record that says who supplied which branch."""
    error = errors.DUPLICITY(aid=aid, sn=sn)
    error.agreement = Agreement(
        threshold=0 if threshold is None else threshold,
        agreed=(),
        lagging=(),
        duplicitous=_disagreeing(aid, evidence, sn),
        silent=evidence.silent,
    )
    return error


def _disagreeing(aid, evidence, sn) -> tuple[str, ...]:
    """The sources that supplied a version of the forked event, when they did not all supply one.

    A source that supplied both branches itself is named alone, which is the honest reading: it is
    the one holding a fork. A fork reaching heti only through unattributed bytes names nobody,
    because nothing establishes who supplied them (@4ixjgb, @hba6o7).
    """
    supplied: dict[str, list[str]] = {}
    for part in evidence.parts:
        if part.source is None or not part.source.first_hand:
            continue
        for said in _versions(part.stream, aid, sn):
            supplied.setdefault(said, []).append(part.source.aid)
    if len(supplied) < 2:
        return ()
    return tuple(sorted({name for names in supplied.values() for name in names}))


def _versions(stream, aid, sn) -> frozenset[str]:
    """Every event this one segment carries at ``sn``, accepted or held back as duplicitous."""
    with scratch() as db:
        _accumulate(db, (stream,))
        return frozenset(db.kels.get(keys=aid, on=sn)) | frozenset(db.ldes.get(keys=aid, on=sn))


def _reject_kel_less(aid: str) -> None:
    """Refuse an identifier that cannot have a key history, before any evidence is read.

    The mirror of the ephemeral bundle's refusal of transferable AIDs (@p3w5kq, @gg5s5j). A
    non-transferable AID's verifying key is recoverable from the AID itself and it can never
    rotate, so no evidence will ever establish a key state for it — and reporting that as a
    shortfall would offer a retry that can never succeed.

    The AID's own derivation code decides it, so this costs no replay. An AID heti cannot parse at
    all is the calling programmer handing heti the wrong thing, caught before any material is read
    and never crossing a wire, so it raises ValueError rather than a coded error (@cohnne).

    ~4onh — the derivation code is not the whole story. The spec expresses non-transferability as
    an empty next-key commitment rather than as a prefix code, so a self-addressing AID incepted
    with no next keys is non-transferable and passes this guard. That shape needs a different
    answer, not this one: it HAS a KEL, so it verifies at sn 0 and only a later `as_of` is
    unanswerable. keripy cannot currently produce it, which is why there is no test here.
    """
    try:
        transferable = coring.Prefixer(qb64=aid).transferable
    except Exception as ex:
        raise ValueError(
            f"{aid!r} is not a qualified KERI identifier, so there is nothing to verify about it."
        ) from ex
    if not transferable:
        raise errors.UNSUPPORTED_NONTRANS_AID(aid=aid)


def _reject_time_addressing(as_of) -> None:
    """Refuse a wall clock by name, in either spelling.

    A `str` is admitted for event SAIDs, and `Source.observed_at` teaches in this same module that
    ISO-8601 instants are strings — so without the second check the refusal would never fire for
    the spelling a caller reaches for first, and a permanent mistake would surface as a retryable
    error (@vky5rj).
    """
    if isinstance(as_of, datetime.datetime) or isinstance(as_of, datetime.date):
        raise errors.UNSUPPORTED_TIME_ADDRESSING(given=str(as_of))
    if isinstance(as_of, str):
        try:
            datetime.datetime.fromisoformat(as_of.replace("Z", "+00:00"))
        except ValueError:
            return
        raise errors.UNSUPPORTED_TIME_ADDRESSING(given=as_of)


def _rewind(db, aid, as_of, head, faults=None, chain=()):
    """Re-establish the state as it stood at a place in the identifier's own history.

    Feeds the authoritative event at each sequence number into a second environment, through the
    established head. A recovery may leave a displaced event in the first-seen log, so replaying
    that log until a requested sequence number would return the wrong state (@vky5rj).
    """
    with scratch() as rewound:
        kevery = _kevery(rewound)
        # The chain first and whole, root-first, because a delegated inception establishes nothing
        # without the seal that approves it — so without this the subject never enters kevers and
        # every as_of on a delegated AID would report a missing KEL (@8zy2zrh3).
        for ancestor in chain:
            for message in db.clonePreIter(pre=ancestor):
                Parser().parse(ims=bytearray(message), kvy=kevery, local=False)
        _settle(kevery)
        for sn in range(head + 1):
            # kels retains superseded digests at a sequence number; the last digest is
            # the one keripy accepted as authoritative after recovery. fons supplies its original
            # first-seen number for cloneEvtMsg's replay attachment.
            dig = db.kels.getLast(keys=aid, on=sn)
            fn = db.fons.get(keys=(aid, dig)).num
            message = db.cloneEvtMsg(pre=aid, fn=fn, dig=dig)
            Parser().parse(ims=bytearray(message), kvy=kevery, local=False)
            _settle(kevery)
            # The indexed event was accepted by the original replay and its predecessors here are
            # the authoritative chain, so the second replay establishes it too.
            kever = kevery.kevers[aid]
            if kever.sn == as_of or kever.serder.said == as_of:
                return kever.state()
    # The place asked for is past where the evidence reaches, which is ordinarily a matter of
    # gathering more. Where an event keripy refused outright is what stopped the log short, it is
    # not: no further evidence repairs a broken chain, so say so rather than offering a retry.
    raise _rejected(faults, aid) or errors.MISSING_KEL(aid=aid)


def _why_nothing_was_established(db, aid, faults):
    """Name the obstacle, by reading what keripy *held back* rather than what it logged.

    The parser absorbs faults, so the reason a stream established nothing does not survive the
    call. What does survive is state: keripy files an event it cannot accept into the escrow that
    names why. Reading that is robust in a way that reconstructing the parse would not be — it
    reports a fact about the database rather than a guess about control flow (@wrhnq3).

    Order matters. A log whose inception is not yet witnessed also has every later event out of
    order, so the witness shortfall is the root and the disorder is its consequence. An event
    keripy refused outright is a root of the same kind, and outranks both, because nothing that
    could still arrive would change it.
    """
    if rejected := _rejected(faults, aid):
        return rejected
    if missing := _missing_delegator(db, aid):
        # Told only that the subject has no key history, a caller goes and fetches more of the
        # subject — which is the material it already holds. The delegator is what is missing, and
        # keripy's partially-delegated escrow is where that is recorded rather than guessed
        # (@8zy2zrh3).
        return errors.MISSING_KEL(aid=missing)
    if _escrowed(db.pwes, aid):
        return errors.PENDING_WITNESS(aid=aid)
    if _escrowed(db.ooes, aid):
        return errors.PENDING_ESCROW(sn=_escrowed_sn(db.ooes, aid))

    # Nothing was held back, so the obstacle was in the bytes rather than in the log. Only the
    # parse knows which kind: a self-framing stream cut mid-primitive is indistinguishable from
    # one still arriving, and no amount of database inspection can tell those apart (@wrhnq3).
    # Escrows come first because they are keyed by identifier, while faults are stream-wide.
    # Discriminate on the disposition, which keripy documents as the stable axis: `flush` means
    # framing was lost and the rest of the stream was discarded, while `resume` is a message-level
    # fault the log-level checks above already speak for.
    lost_framing = [fault for fault in faults if fault.disp == "flush"]
    if lost_framing and any(fault.kind not in SHORTAGE_KINDS for fault in lost_framing):
        return errors.MALFORMED_EVIDENCE(expected="a stream I could keep framing")
    return errors.MISSING_KEL(aid=aid)


def _missing_delegator(db, aid) -> str | None:
    """The delegator this identifier is waiting on, if that is what it is waiting on.

    keripy escrows a delegated event it cannot approve into ``pdes`` and keeps the event body in
    ``evts``, so the ``di`` field is still readable — which is how the delegator is named without
    heti re-parsing the caller's stream to look for it.
    """
    for (pre,), _, said in db.pdes.getAllItemIter():
        if pre == aid:
            return db.evts.get(keys=(pre, said)).ked.get("di")
    return None


def _escrowed(sub, aid) -> bool:
    return any(item[0][0] == aid for item in sub.getAllItemIter())


def _escrowed_sn(sub, aid) -> int:
    """The earliest sequence number held in this escrow for the identifier."""
    return min(item[1] for item in sub.getAllItemIter() if item[0][0] == aid)


def read_key_state(record) -> KeyState:
    """Carry keripy's key-state record across the boundary as plain data (@tynop7).

    Named rather than private because the produce half needs the identical mapping for a facet it
    controls, and two copies of a field-by-field translation would drift the first time keripy's
    record grows a field. The one-way boundary permits produce to reach in here; the reverse stays
    forbidden (@r5w4np).

    **A weighted threshold is rendered as JSON, not with ``str``.** keripy hands a weight list
    across as a ``list``, and ``Tholder`` parses a threshold string with ``json.loads`` — so
    ``str(["1/2", "1/2"])`` produces single quotes that the very library which produced the field
    then refuses, as an uncoded ``JSONDecodeError`` escaping through ``verify``. Every weighted
    identifier failed that way, which is every real vLEI group: `@8se38kck` keeps flat weights
    precisely because a QVI group writes a two-of-two as ``["1/2", "1/2"]``, so heti could join one
    and then not verify it. Nothing exercised it until a departure, whose weight-0 member has no
    m-of-n spelling at all.
    """
    return KeyState(
        aid=record.i,
        sn=int(record.s, 16),
        said=record.d,
        keys=tuple(record.k),
        threshold=record.kt if isinstance(record.kt, str) else json.dumps(record.kt),
        next_keys=tuple(record.n),
        next_threshold=record.nt if isinstance(record.nt, str) else json.dumps(record.nt),
        witnesses=tuple(record.b),
        witness_threshold=int(record.bt, 16),
        traits=tuple(record.c),
        delegator=record.di or None,
        established_at=record.ee.d,
        latest_ilk=record.et,
    )


def _agreement(aid, evidence, key_state, threshold) -> Agreement:
    """Compare what each source established against the state the evidence as a whole reached.

    A source counts only when something establishes who it is: heti observed the delivery itself,
    or the segment carries an endorsement that verifies (@4ixjgb, @hba6o7). An unattributed segment
    still contributes its bytes — they are the same bytes — but supports no threshold. And a source
    counts ONCE: the threshold is how many sources independently establish the state, so two
    segments from one witness — two watchers configured for it, say — are still one witness's word.
    That source lands in one list only: if any of its segments established the state, it agreed,
    and naming it as lagging too would say it withheld what it supplied.
    """
    required = 0 if threshold is None else threshold
    agreed, lagging = [], []

    for part in evidence.parts:
        if part.source is None or not part.source.first_hand:
            continue  # nothing establishes who supplied this, so it counts for nobody
        reached = _replay([part.stream]).get(aid)
        found = agreed if reached is not None and reached.d == key_state.said else lagging
        if part.source.aid not in found:
            found.append(part.source.aid)

    lagging = [source for source in lagging if source not in agreed]
    if len(agreed) < required:
        raise errors.PENDING_AGREEMENT(count=len(agreed), threshold=required)

    return Agreement(
        threshold=required,
        agreed=tuple(agreed),
        lagging=tuple(lagging),
        duplicitous=(),
        silent=evidence.silent,
    )


def verify(*, aid: str, data: bytes, signature: Signature, evidence: Evidence,
           as_of: int | str | None = None, threshold: int | None = None) -> AnchoredVerdict:
    """Verify a signature over ``data`` against the key state at a place in ``aid``'s history.

    This is historical key-state resolution, which the ephemeral bundle cannot do at all. It is
    **not** retrograde immunity: the position is the one the caller poses, not one a seal fixes, so
    the verdict says the signature verifies under the keys authoritative there — never that the
    artifact dates from there (@vky5rj).
    """
    verdict = resolve_key_state(aid=aid, evidence=evidence, as_of=as_of, threshold=threshold)
    _check_signature(verdict.key_state, data, signature)
    return verdict


def satisfied_by(key_state, data, signature) -> list[int]:
    """Which of the key state's key positions actually signed this data, each at most once.

    Deduplicated and ordered, because the answer is a SET of positions: presenting one signature
    twice does not make two keys sign. See the comment at the return for why that is a security
    property and not a nicety.

    Split out of :func:`_check_signature` when ``admit`` learned to wait (@029hw48g). Two callers
    now need the difference between *nothing here verifies* and *not enough of it does*: a grant
    signed by nobody is a forgery and refuses, while a grant signed by one member of a group that
    takes two is the ordinary first half of a ceremony and waits. Collapsing both into one refusal
    is what made a group unable to present at all.

    A signature heti cannot even parse raises ``ValueError`` rather than a coded error: that is the
    calling programmer handing heti the wrong thing, caught before any judgment is made, and it
    never crosses a wire (@cohnne).
    """
    signatures = (signature,) if isinstance(signature, (bytes, bytearray, str)) else tuple(signature)
    satisfied = []
    for one in signatures:
        try:
            siger = indexing.Siger(qb64b=bytes(one) if not isinstance(one, str) else one.encode())
        except Exception as ex:
            raise ValueError(
                f"{one!r} is not a CESR-qualified indexed signature, so there is nothing to check."
            ) from ex
        if siger.index < len(key_state.keys) and coring.Verfer(
            qb64=key_state.keys[siger.index]
        ).verify(siger.raw, data):
            satisfied.append(siger.index)
    # A SET of positions, because that is the question this function answers — which keys signed,
    # not how many signatures arrived. Deduplicating is load-bearing rather than tidy: keripy's
    # numeric `Tholder.satisfy` decides on the list's LENGTH (measured, `Tholder('2').satisfy([0,0])`
    # is True), so a repeated list let a holder of ONE key in a numeric m-of-n satisfy the whole
    # threshold by presenting their own signature m times — reachable from `verify`, from
    # `session.verify`, and from `ipex.admit`. Weighted thresholds deduplicate inside keripy and
    # were never exposed, which is why the hole was invisible to every group that used one.
    # Found by the adversarial panel, 2026-09-15.
    return sorted(set(satisfied))


def meets_threshold(key_state, satisfied) -> bool:
    """Whether those key positions satisfy the identifier's own signing threshold."""
    return bool(coring.Tholder(sith=key_state.threshold).satisfy(list(satisfied)))


def _check_signature(key_state, data, signature) -> None:
    """Check one or more signatures against the key state, honouring its signing threshold."""
    if not meets_threshold(key_state, satisfied_by(key_state, data, signature)):
        raise errors.DATA_SIG_MISMATCH(aid=key_state.aid)


def _check_raw_signature(key_state, data, raw) -> None:
    """Check a raw signature whose index the wire did not carry, against every current key.

    The RFC-9421 header carries the signature but not which of a multi-signature identifier's keys
    made it, so satisfying the threshold means finding which keys it verifies under.
    """
    satisfied = [
        index for index, key in enumerate(key_state.keys)
        if coring.Verfer(qb64=key).verify(raw, data)
    ]
    if not coring.Tholder(sith=key_state.threshold).satisfy(satisfied):
        raise errors.DATA_SIG_MISMATCH(aid=key_state.aid)


def verify_request(*, method: str, path: str, headers: Mapping[str, str], evidence: Evidence,
                   as_of: int | str | None = None,
                   threshold: int | None = None) -> AnchoredVerdict:
    """Verify an HTTP request signed by a transferable identifier.

    Deliberately the same name and nearly the same signature as the ephemeral bundle's, because
    this is the call that one *refuses* when the signer is transferable — so the handoff should
    read as one call rather than two libraries (@p3w5kq, @wklziv). The wire parsing is literally
    the ephemeral bundle's, so the two cannot drift; what differs is whose key to check against,
    which here comes from replaying a key history rather than from the AID string.
    """
    found, siginput, signature, resource = read_signed_request(headers)
    ser, raw, covered = rebuild_signed_request(method, path, found, siginput, signature)

    verdict = resolve_key_state(
        aid=resource, evidence=evidence, as_of=as_of, threshold=threshold,
    )
    _check_raw_signature(verdict.key_state, ser, raw)
    return replace(verdict, covered=covered)
