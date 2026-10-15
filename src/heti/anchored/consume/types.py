"""What crosses the anchored-consume boundary: evidence in, one verdict out.

Every type here is a frozen dataclass of plain data — no keripy type escapes (``this.i`` @nh3txp).
The shapes are the contract, so each field's justification lives beside it.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Source:
    """Who supplied a segment, and on what basis heti believes that (@4ixjgb, @hba6o7).

    ``first_hand`` is true when heti observed the delivery itself — it opened the connection, it
    asked, it saw what came back — so attribution is heti's own observation and needs no signature
    to be trustworthy. A relayed segment gets a ``Source`` only when its endorsement verifies.
    **heti sets this; a caller must not.**
    """

    aid: str
    """The supplying AID: the endorser for a relayed segment, the peer heti queried otherwise."""

    first_hand: bool
    """Whether heti observed this delivery, rather than being told about it."""

    fn: int
    """keripy's first-seen ordinal, **local to this source**.

    The spec is explicit that different copies of one KEL may assign different ``fn`` to the same
    event, so this orders nothing across sources and must never be compared between them.
    """

    observed_at: str
    """When the source said it saw this, ISO-8601 — self-asserted, and not checked."""


@dataclass(frozen=True)
class Segment:
    """One source's self-contained CESR replay: individually parseable, genus-pinned (@4ixjgb).

    ``stream`` is key events with the controller's signatures and the witnesses' receipts
    attached — the object a key state notice only points at (@lg5q7y) — prefixed with the
    KERI/ACDC genus-version count code, so a consumer rejects a table it does not speak instead of
    mis-framing the attachments.

    ``source`` is ``None`` when nothing establishes who supplied the segment. Those bytes still
    verify; the segment simply counts toward no threshold.
    """

    stream: bytes
    source: Source | None

    age: float = 0.0
    """Seconds since the source last learned this history first-hand, as of heti receiving it.

    ``0.0`` for a witness's own answer, which is first-hand as it arrives. A watcher answers from
    what it polled earlier and says how long ago (@58m9nwx0), and heti adds its own round trip, so
    the age is never smaller than the truth."""

    attempt_age: float = 0.0
    """Seconds since the source last *tried* to learn it, successfully or not. Smaller than
    ``age`` means an attempt has failed since the last success, so the history may be missing
    something the source could not reach (@58m9nwx0 redrawing @79mnwny6)."""


@dataclass(frozen=True)
class Evidence:
    """Materials sufficient to establish key state locally, segmented by who supplied them.

    Segmenting is what makes omission answerable. CESR is self-framing with no delimiters, so the
    join between two sources' replays inside one concatenated blob is invisible by construction,
    and "which source failed to supply the rotation at sn 5" could not be asked at all (@4ixjgb).
    """

    parts: tuple[Segment, ...] = ()

    silent: tuple[str, ...] = ()
    """Sources that were asked and did not answer.

    Only a gather can know this — a caller handing over bytes it already held asked nobody — and it
    has to survive into the verdict, because silence is the omission tell (@oiuds2).
    """

    @property
    def stream(self) -> bytes:
        """The segments concatenated, for a caller that only wants to feed a parser."""
        return b"".join(part.stream for part in self.parts)


@dataclass(frozen=True)
class KeyState:
    """The key state heti established by replaying evidence.

    Mirrors keripy's ``KeyStateRecord`` rather than a signature-checking minimum: these are the
    fields a verifier acts on, heti computes every one of them while replaying, and withholding
    one would force a consumer to re-parse the CESR heti has already walked (@tynop7).
    """

    aid: str
    sn: int
    said: str
    """Digest of the latest event."""

    keys: tuple[str, ...]
    threshold: str
    """Signing threshold (``sith``), possibly fractional, so it is a string."""

    next_keys: tuple[str, ...]
    """The pre-rotation commitment. Empty means the identifier was **abandoned**."""

    next_threshold: str
    witnesses: tuple[str, ...]
    witness_threshold: int
    traits: tuple[str, ...]
    """Config traits, e.g. ``EO`` (establishment-only), ``DND`` (do-not-delegate)."""

    delegator: str | None
    """The delegator's AID, or ``None`` for a root identifier."""

    established_at: str
    """SAID of the latest establishment event."""

    latest_ilk: str
    """Type of the latest event of any kind: ``icp``, ``rot``, ``dip``, ``drt`` or ``ixn``.

    Carried because the same empty next-key list means two different things depending on it, and a
    verifier acts on only one of them (@gg5s5j). keripy's ``KeyStateRecord`` calls this ``et``, and
    measured 2026-08-12 it is the latest event's type and **not** the latest *establishment*
    event's: after an interaction it reads ``ixn``. The record carries no field that holds the
    establishment event's type, so nothing here can name one.
    """

    @property
    def abandoned(self) -> bool:
        """Whether the controller rotated to a null pre-rotation commitment.

        "When the Next, ``n`` field value in a Rotation ... is an empty list, then the associated
        AID MUST be deemed abandoned, and no more key events MUST be allowed in its KEL" (KERI
        spec). That is derived entirely from the KEL heti just replayed, so it is as evidentiary
        as the signature check — heti reports it and does not act on it (@tynop7, @3pszqp).

        The same sentence continues into the distinction this checks: an empty list in an
        *inception* means the AID is **non-transferable**, not abandoned. Both forbid further
        events; only one says a controller gave up a capability it had (@gg5s5j).

        Read off the latest event rather than the latest establishment event, which is all keripy's
        record offers — and enough, because an empty next-key list can only have been written by an
        inception or by a rotation, and both forbid anything after them. So whenever this question
        arises the latest event *is* the establishment event. Stated as "not an inception" rather
        than "is a rotation" so that a KEL which somehow carries a later event still reads as
        abandoned: fail closed, the way round that reports a lost capability rather than hiding one.
        """
        return not self.next_keys and self.latest_ilk not in ("icp", "dip")


@dataclass(frozen=True)
class KelEvent:
    """One key event as a display line: a read model over the KEL bytes, never an authority.

    Built by the produce half's ``events()`` listing from the same bytes its ``kel()``
    replay returns, one entry per event. Every field is read off the event's serder and
    none of them is judged — nothing here says the event verified, settled at its toad,
    or was approved by anybody. A caller that needs a fact a verifier acts on reads
    :class:`KeyState` or a verdict; this type exists so a screen can list a history
    without re-parsing CESR.

    The fields are the ones a listing can state without interpreting. A per-event witness
    count is deliberately absent: a rotation states witness *deltas* (``br``/``ba``), not
    the resulting set, so reporting a count per event would take a replay — and a replayed
    fact belongs on :class:`KeyState`, which already carries it.
    """

    sn: int
    ilk: str
    """The event's type as it names itself: ``icp``, ``rot``, ``dip``, ``drt`` or ``ixn``."""

    said: str
    """The event's digest — which names the event, never the party."""

    keys: int
    """How many signing keys the event lists. 0 for an interaction, which lists none."""

    threshold: str | None
    """The signing threshold exactly as the event states it (possibly fractional, so a
    string; a weighted list is joined with commas), or ``None`` when the event states
    none — an interaction carries no ``kt`` field at all."""

    seals: int
    """How many seals ride in the event's anchor field. What they seal is not read."""


@dataclass(frozen=True)
class Agreement:
    """How the sources compared. ``silent`` is the omission tell (@oiuds2).

    ``threshold`` governs confidence about duplicity and omission. It is **not** a vote on which
    key state is current: the verdict's state is the highest-sn state cryptographically valid on
    its own evidence, so one source carrying a valid rotation is never outvoted by laggards
    (@3j4skx). A KEL is not a ballot.

    A count is also not an assurance level. Three endpoints from one vendor are three sources and
    one observation, and heti cannot see whether sources are independent — that assumption is the
    caller's to make and is named here so it is not made silently.
    """

    threshold: int
    agreed: tuple[str, ...]
    lagging: tuple[str, ...]

    duplicitous: tuple[str, ...]
    """Sources that supplied a conflicting version of one event.

    Only ever populated on the agreement record carried by an ``e.state.conflict.duplicity.f``
    refusal, never on a verdict: a duplicitous identifier has no key state to return, so there is
    nothing for this to hang off but the error (@d6gxvs). On that record ``agreed`` and ``lagging``
    are empty, there being no established state to have agreed with.
    """

    silent: tuple[str, ...]
    """Asked, and did not answer."""


@dataclass(frozen=True)
class AnchoredVerdict:
    """The one anchored-consume result (@nh3txp): what heti verified, and what from.

    ``key_state`` is the state the signature was valid under. It says the signature verifies under
    the keys authoritative at that point — never that the artifact *dates from* there, which is a
    property only a seal can establish (@vky5rj).
    """

    aid: str
    key_state: KeyState
    evidence: Evidence
    agreement: Agreement
    delegation: tuple[KeyState, ...] = field(default=())
    """This identifier's delegators, immediate first, up to the root. Empty for a root AID.

    A verifier acting on a delegated identifier must act on facts about the identifiers above it —
    ``DND``, an abandonment that forecloses any further delegated rotation, a fork anywhere in the
    chain. Those are established by the same replay as the subject's own key state, so withholding
    them would force a consumer to re-parse what heti has already walked (@tynop7, @8zy2zrh3).

    Immediate delegator first, because that is the order a caller asks in: who authorised this, and
    who authorised them. The last entry is always the root, whose own ``delegator`` is ``None``.
    """

    covered: tuple[str, ...] = field(default=())
    """Request components the signature covers; empty when no context bound any."""
