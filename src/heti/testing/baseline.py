"""Valid KERI material, built by keripy, ready to be deviated from.

The rule (``this.i`` @4zqk7d): heti never hand-rolls KERI events. A homegrown builder would be a
second implementation of event construction, and any bug it shared with heti's verifier would hide
in both — the tests would pass and the code would be broken. So a baseline is keripy's own
``Habery``/``eventing`` output, replayed exactly as ``clonePreIter`` emits it, and every
adversarial fixture is a *named deviation* from that.

A :class:`Baseline` is a **recipe**, not an open database: the steps are recorded and the material
is built on demand inside a temporary keystore that is torn down before the bytes are returned.
That keeps a fixture immutable, chainable, and free of anything to close.
"""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace

from keri.app import habbing
from keri.core import (Kevery, Parser, Salter, SealEvent, interact, messagize, receipt)
from keri.core.counting import Counter
from keri.kering import Version

from heti.anchored.consume import Evidence, Segment, Source
from heti.anchored.consume.resolve import genus_stated
from heti.testing.mutations import GENUS_LENGTH, BuildOp

DEFAULT_SALT = b"heti-baseline!!!"
"""A fixed 16-byte salt, so a recipe names the same identifier every time it is built."""

_CACHE: dict[tuple, tuple[str, tuple[str, ...], bytes]] = {}
_CACHE_LOCK = threading.Lock()
"""Guards the recipe cache. Building is deterministic, so a race would only duplicate work — but
heti's contract is that every public entry is safe from any thread (@vpttan), and the kit is held
to the same standard as the rest of the surface (@4zqk7d)."""


@dataclass(frozen=True)
class Step:
    """One event in a recipe: what kind, and what the controller committed in it.

    ``data`` is keripy's own parameter of that name — the list of dicts an event carries in its
    ``a`` field — held JSON-encoded so a recipe stays hashable and a fixture stays cacheable. It is
    what lets two otherwise identical events differ while both stay validly signed, which is how a
    fork is built without touching a byte (@d6gxvs).
    """

    ilk: str
    data: str | None = None

    @property
    def committed(self) -> list | None:
        return None if self.data is None else json.loads(self.data)


def _encode(data) -> str | None:
    return None if data is None else json.dumps(data, sort_keys=True)


class Material:
    """Anything a fixture can hand to a verifier: a baseline, or a deviation from one.

    Subclasses supply :meth:`stream`, :attr:`aid` and :attr:`witnesses`; everything a test reaches
    for — a segment, evidence, a further mutation — is expressed in terms of those.
    """

    def stream(self) -> bytes:
        raise NotImplementedError

    @property
    def aid(self) -> str:
        raise NotImplementedError

    @property
    def witnesses(self) -> tuple[str, ...]:
        raise NotImplementedError

    def segment(self, *, source_aid: str | None = "BWitness", first_hand: bool = True,
                fn: int = 0, observed_at: str = "") -> Segment:
        """Wrap the replay as one source's segment.

        ``source_aid=None`` makes it unattributed: the bytes still verify, but nothing establishes
        who supplied them, so it counts toward no threshold (@4ixjgb, @hba6o7).
        """
        source = None if source_aid is None else Source(
            aid=source_aid, first_hand=first_hand, fn=fn, observed_at=observed_at,
        )
        return Segment(stream=self.stream(), source=source)

    def evidence(self, *, sources: tuple[str | None, ...] = ("BWitness",),
                 first_hand: bool = True) -> Evidence:
        """The same replay as it would arrive from each of ``sources``."""
        return Evidence(parts=tuple(
            self.segment(source_aid=aid, first_hand=first_hand) for aid in sources
        ))

    def forked_with(self, other: Material) -> Material:
        """Both branches of a fork, in one segment, as a single source would have supplied them.

        Neither branch is touched, and no byte is edited: two recipes off one trunk share a salt, so
        they share the identifier and the keys up to the divergence, and keripy signs both. Whether
        that is duplicity or a lawful superseding recovery is keripy's to decide, not the builder's —
        the same construction expresses both, and which one it is depends on the events (@d6gxvs).

        For a fork arriving from *different* sources, build ``Evidence`` from each branch's own
        segment instead; segmentation is what makes that distinguishable at all (@4ixjgb).
        """
        return _Forked(branches=(self, other))

    def mutate(self, *ops) -> Material:
        """Apply named deviations, leaving this material untouched.

        Build operators are folded into the recipe and the material is rebuilt; stream operators
        are applied to the finished replay, in the order given.
        """
        base = self
        for op in ops:
            if isinstance(op, BuildOp):
                base = op.apply(base)
        stream_ops = tuple(op for op in ops if not isinstance(op, BuildOp))
        return Mutated(base=base, ops=stream_ops) if stream_ops else base


@dataclass(frozen=True)
class Baseline(Material):
    """A recipe for a valid, witnessed key event log.

    Build one with :meth:`inception` and extend it with :meth:`interact`, :meth:`rotate` or
    :meth:`abandon`. Each returns a *new* recipe, so a chain never mutates its own prefix and a
    fixture handed to two tests cannot be changed by either.
    """

    steps: tuple[Step, ...]
    witness_count: int = 0
    tally: int | None = None
    salt: bytes = DEFAULT_SALT
    skip_receipts: frozenset[int] = frozenset()
    """Steps, by index, whose witnesses withhold their receipts."""

    skip_events: frozenset[int] = frozenset()
    """Events, by position in first-seen order, omitted from the replay."""

    resigned: frozenset[int] = frozenset()
    """Events, by sequence number, signed by a key outside the key state."""

    forged_receipts: frozenset[int] = frozenset()
    """Events whose witnesses receipt something other than the event they name."""

    stranger_receipts: frozenset[int] = frozenset()
    """Events additionally receipted by an AID with no standing as a witness."""

    broken_chain: bool = False
    """Whether to append a validly signed event whose prior digest chains to nothing."""

    event_order: tuple[int, ...] | str | None = None
    """A permutation of the replay's events, or ``"reverse"``, or ``None`` for as-accepted."""

    @property
    def _assembled(self) -> bool:
        """Whether the replay must be built event by event rather than cloned wholesale.

        ``clonePreIter`` is kept for the pristine baseline so the happy path stays the production
        shape; an operator that hands keripy deliberately wrong inputs needs the message built from
        its parts instead (@4zqk7d — it is still keripy assembling).
        """
        return bool(self.resigned)

    # --- building the recipe ---

    @classmethod
    def inception(cls, *, witnesses: int = 0, tally: int | None = None,
                  salt: bytes = DEFAULT_SALT) -> Baseline:
        """Start a log with an inception event designating ``witnesses`` witnesses.

        ``tally`` is the witness threshold (``toad``) the controller declares, defaulting to
        keripy's own choice for the set size.
        """
        return cls(steps=(Step("icp"),), witness_count=witnesses, tally=tally, salt=salt)

    def interact(self, *, data=None) -> Baseline:
        """Append an interaction event — a non-establishment event that advances the log.

        ``data`` is what the controller commits in the event, keripy's own parameter. Two
        interactions differing only in it are two validly signed events at one sequence number,
        which is the material a fork is made of.
        """
        return replace(self, steps=self.steps + (Step("ixn", _encode(data)),))

    def rotate(self, *, data=None) -> Baseline:
        """Append a rotation event, moving to the pre-rotated keys."""
        return replace(self, steps=self.steps + (Step("rot", _encode(data)),))

    def introduced(self) -> Material:
        """The same replay plus the controller's own signed endpoint designations.

        What an OOBI response actually looks like: key events and `rpy` messages in one stream
        (@9ffgeyjj). It exists because those replies carry the SUBJECT's prefix, so a replay that
        faults on them attributes the fault to the identifier under test — which is how a healthy
        stream comes to be reported as a controller signature that does not verify.
        """
        return _Introduced(base=self)

    def delegate(self) -> Delegated:
        """A recipe for a *new* identifier delegated by this one.

        The delegator's own KEL travels with it, because keripy cannot establish a delegated key
        state without the delegating seal — which is why v1 refuses delegated AIDs outright rather
        than half-verifying them (@axzxac).
        """
        return Delegated(delegator=self)

    def abandon(self) -> Baseline:
        """Append a rotation to a **null** pre-rotation commitment.

        That is how a controller says "no more events": the spec makes an empty next-key list mean
        the identifier MUST be deemed abandoned, which is a fact a verifier acts on (@tynop7).
        """
        return replace(self, steps=self.steps + (Step("abn"),))

    # --- what was built ---

    @property
    def aid(self) -> str:
        """The controller's transferable AID."""
        return self._built[0]

    @property
    def witnesses(self) -> tuple[str, ...]:
        """The designated witnesses' AIDs, in the order the events name them."""
        return self._built[1]

    def stream(self) -> bytes:
        """The replay: key events with controller signatures and witness receipts attached.

        Prefixed with the KERI/ACDC genus-version count code. keripy's own replay is *not*
        genus-pinned, and the v1/v2 count-code tables reassign the same code points, so an unpinned
        stream can be silently mis-framed by a parser defaulting to the other table instead of
        cleanly rejected (@4ixjgb).
        """
        return self._built[2]

    # --- materialization ---

    @property
    def _built(self) -> tuple[str, tuple[str, ...], bytes]:
        key = (self.steps, self.witness_count, self.tally, self.salt, self.skip_receipts,
               self.skip_events, self.resigned, self.forged_receipts, self.stranger_receipts,
               self.broken_chain, self.event_order)
        with _CACHE_LOCK:
            if key not in _CACHE:
                _CACHE[key] = self._materialize()
            return _CACHE[key]

    @contextmanager
    def _open(self):
        """Build the log in a temporary keystore and yield the live controller.

        Deterministic, so reopening a recipe reproduces the same identifier and the same keys —
        which is what lets a fixture sign as the controller without holding a database open.
        """
        salter = Salter(raw=self.salt)
        witness_signers = salter.signers(
            count=self.witness_count, path="wit", transferable=False, temp=True,
        )
        wits = [signer.verfer.qb64 for signer in witness_signers]

        with habbing.openHby(name="heti-baseline", base="heti", salt=salter.qb64) as hby:
            hab = hby.makeHab(name="controller", **({"wits": wits, "toad": self.tally} if wits else {}))
            kevery = Kevery(db=hab.db, lax=False, local=False)
            self._receipt(hab, kevery, witness_signers, 0)

            for index, step in enumerate(self.steps[1:], start=1):
                if step.ilk == "ixn":
                    hab.interact(data=step.committed)
                elif step.ilk == "rot":
                    hab.rotate(data=step.committed)
                else:  # "abn" — rotate to a null pre-rotation commitment
                    hab.rotate(ncount=0, nsith="0")
                self._receipt(hab, kevery, witness_signers, index)

            yield hab, tuple(wits)

    def sign(self, data: bytes) -> bytes:
        """Sign as the controller, with the keys authoritative at this point in the recipe.

        Chain a rotation afterwards and the same signature becomes one made under a key that has
        since been rotated away — which is the case the anchored bundle exists to judge.
        """
        with self._open() as (hab, _):
            return hab.sign(ser=data, indexed=True)[0].qb64b

    def sign_request(self, *, method: str, path: str, headers: dict | None = None,
                     timestamp: str = "2026-01-01T00:00:00.000000+00:00") -> dict:
        """Sign an HTTP request as the controller, in the KERI flavour of RFC 9421.

        The same convention the ephemeral bundle signs and verifies, but from a **transferable**
        identifier — which is precisely the request the ephemeral bundle refuses and hands to the
        anchored one (@p3w5kq). Signing goes through keripy's own ``ending.siginput``, so the
        fixture cannot drift from the reference the way a hand-built base would.
        """
        from keri.end import ending

        with self._open() as (hab, _):
            hdrs = {name.lower(): value for name, value in (headers or {}).items()}
            hdrs["signify-resource"] = hab.pre
            hdrs["signify-timestamp"] = timestamp
            siginput_header, siger = ending.siginput(
                "signify", method, path, hdrs, hab=hab, alg="ed25519", keyid=hab.pre,
                fields=["Signify-Resource", "@method", "@path", "Signify-Timestamp"],
            )
            # Non-indexed, because that is what `siginput` returns and what the ephemeral
            # dialect's `designature` expects — the fixture follows the reference, never leads it.
            signage = ending.Signage(markers={"signify": siger}, indexed=False,
                                     signer=None, ordinal=None, digest=None, kind=None)
            return {
                "Signify-Resource": hab.pre,
                "Signify-Timestamp": timestamp,
                **siginput_header,
                **ending.signature([signage]),
            }

    def _materialize(self) -> tuple[str, tuple[str, ...], bytes]:
        with self._open() as (hab, wits):
            messages = self._assemble(hab) if self._assembled else [
                bytes(msg) for msg in hab.db.clonePreIter(pre=hab.pre)
            ]
            messages = [
                message for position, message in enumerate(messages)
                if position not in self.skip_events
            ]
            messages = self._ordered(messages)
            messages.extend(self._stranger_receipts(hab))
            if self.broken_chain:
                messages.append(self._astray(hab))
            replay = b"".join(messages)
            return hab.pre, wits, bytes(Counter.makeGVC(version=Version)) + replay

    def _assemble(self, hab) -> list[bytes]:
        """Rebuild the replay one event at a time, so an operator can hand keripy a wrong part.

        Still keripy assembling — ``messagize`` frames the message from the event and the
        signatures over it — but with a signature the key state will not accept in place of the
        one the log holds (@4zqk7d).
        """
        stranger = Salter(raw=self.salt).signers(
            count=1, path="stranger", transferable=False, temp=True,
        )[0]
        messages = []
        for serder in self._accepted(hab):
            sigers = hab.db.sigs.get(keys=(hab.pre, serder.said))
            if serder.sn in self.resigned:
                sigers = [stranger.sign(serder.raw, index=0)]
            wigers = hab.db.wigs.get(keys=(hab.pre, serder.said))
            messages.append(bytes(messagize(serder=serder, sigers=sigers,
                                            wigers=wigers or None)))
        return messages

    @staticmethod
    def _accepted(hab) -> list:
        """The authoritative event at each sequence number, in order.

        The last entry at a sn rather than the first, so a recipe that ends in a superseding
        recovery yields the branch the log actually stands on.
        """
        events = []
        for sn in range(hab.kever.sn + 1):
            said = hab.db.kels.getLast(keys=hab.pre, on=sn)
            events.append(hab.db.evts.get(keys=(hab.pre, said)))
        return events

    def _stranger_receipts(self, hab) -> list[bytes]:
        """Receipts from an AID with no standing, as a receipt couple carrying its own key.

        This is the shape KERI gives a non-controller, non-witness signature over a key event, so
        the signer is identified by the attachment rather than by position in a witness list —
        which is exactly why it verifies and still counts for nothing.
        """
        if not self.stranger_receipts:
            return []
        stranger = Salter(raw=self.salt).signers(
            count=1, path="outsider", transferable=False, temp=True,
        )[0]
        return [
            bytes(messagize(serder=receipt(pre=hab.pre, sn=serder.sn, said=serder.said),
                            cigars=[stranger.sign(serder.raw)]))
            for serder in self._accepted(hab) if serder.sn in self.stranger_receipts
        ]

    def _astray(self, hab) -> bytes:
        """One more event, validly signed, whose prior digest matches nothing in the log.

        Built by keripy from a deliberately wrong prior, which is what a mutation operator should
        hand it. It sits at the end, where the controller's current keys are the authoritative
        ones, so the signature is beyond question and only the chain is broken.
        """
        astray = interact(pre=hab.pre, dig="E" + "A" * 43, sn=hab.kever.sn + 1, data=[])
        return bytes(messagize(serder=astray, sigers=hab.sign(ser=astray.raw, indexed=True)))

    def _ordered(self, messages: list[bytes]) -> list[bytes]:
        if self.event_order is None:
            return messages
        if self.event_order == "reverse":
            return list(reversed(messages))
        return [messages[position] for position in self.event_order]

    def _receipt(self, hab, kevery, witness_signers, index) -> None:
        """Have every designated witness receipt the newest event, keripy's own way."""
        if not witness_signers or index in self.skip_receipts:
            return
        serder = hab.kever.serder
        over = b"not the event this receipt names" if index in self.forged_receipts else serder.raw
        wigers = [
            signer.sign(over, index=hab.kever.wits.index(signer.verfer.qb64))
            for signer in witness_signers
            if signer.verfer.qb64 in hab.kever.wits
        ]
        message = messagize(
            serder=receipt(pre=serder.pre, sn=serder.sn, said=serder.said), wigers=wigers,
        )
        Parser().parse(ims=bytearray(message), kvy=kevery, local=True)


@dataclass(frozen=True)
class Mutated(Material):
    """Material that has been deviated from at the wire level."""

    base: Material
    ops: tuple

    @property
    def aid(self) -> str:
        return self.base.aid

    @property
    def witnesses(self) -> tuple[str, ...]:
        return self.base.witnesses

    def stream(self) -> bytes:
        stream = self.base.stream()
        for op in self.ops:
            stream = op.apply(stream)
        return stream


@dataclass(frozen=True)
class _Forked(Material):
    """Two branches of one identifier's history, in the order they would arrive.

    The second branch's genus code is dropped rather than repeated: a segment is one replay and
    states its framing once, at the front (@4ixjgb).
    """

    branches: tuple[Material, ...]

    @property
    def aid(self) -> str:
        return self.branches[0].aid

    @property
    def witnesses(self) -> tuple[str, ...]:
        return self.branches[0].witnesses

    def stream(self) -> bytes:
        head, *rest = (branch.stream() for branch in self.branches)
        return head + b"".join(_ungenus(stream) for stream in rest)


def _ungenus(stream: bytes) -> bytes:
    return stream[GENUS_LENGTH:] if genus_stated(stream) else stream


@dataclass(frozen=True)
class Delegated(Material):
    """An identifier delegated by another, with the whole delegation chain alongside.

    Every link is needed: keripy escrows a delegated inception until it finds the approving seal, so
    a delegatee's KEL on its own establishes nothing at all. The chain travels root-first, which is
    what keripy's own OOBI replay serves for a delegated AID (``db.cloneDelegation``) and therefore
    what a verifier actually receives (@8zy2zrh3).

    ``depth`` is how many delegated links hang off the baseline. Depth 2 is not a bigger version of
    depth 1 but a different case: it is the one that proves the escrow fixed point (@3gx32zqn),
    because a leaf whose own delegator is promoted during a pass cannot be promoted by that same
    pass.
    """

    delegator: Baseline
    depth: int = 1
    do_not_delegate: bool = False
    """Whether the ROOT carries the ``DND`` trait, which a validator must refuse to delegate under."""

    delegator_extra: str | None = None
    """Extra data committed alongside the approving seal, so two chains can share a delegator.

    A fork is two validly signed versions of one event, and the only honest way to build one is to
    let keripy sign both. Two chains off one salt share every identifier and every key, so a
    delegating event that carries the seal *plus* this differs from one that carries the seal alone
    while both remain valid and both still approve the same delegatee — which is a fork in the
    DELEGATOR's KEL that leaves the subject's own KEL untouched (@d6gxvs).
    """

    def with_forked_delegator(self) -> Delegated:
        """The same chain whose delegating event commits one more thing — the other branch."""
        return replace(self, delegator_extra="forked")

    def delegate(self) -> Delegated:
        """One more link on the chain, delegated by what is currently its deepest identifier."""
        return replace(self, depth=self.depth + 1)

    def refusing_to_delegate(self) -> Delegated:
        """The same chain with a root that forbids delegation — which invalidates all of it."""
        return replace(self, do_not_delegate=True)

    @property
    def aid(self) -> str:
        """The deepest identifier: the one a verifier is being asked about."""
        return self._built[0][-1]

    @property
    def delegator_aid(self) -> str:
        """Its immediate delegator."""
        return self._built[0][-2]

    @property
    def chain(self) -> tuple[str, ...]:
        """Every identifier in the chain, root first, ending at :attr:`aid`."""
        return self._built[0]

    @property
    def witnesses(self) -> tuple[str, ...]:
        return self.delegator.witnesses

    def stream(self) -> bytes:
        """The whole chain, root first, so each approving seal is seen before what it approves."""
        return self._built[1]

    def unapproved(self) -> Material:
        """The deepest identifier's KEL alone, with no delegator to approve it."""
        return _Unapproved(parent=self)

    @property
    def _built(self) -> tuple[tuple[str, ...], bytes, bytes]:
        key = ("delegated", self.delegator.steps, self.delegator.witness_count,
               self.delegator.tally, self.delegator.salt, self.depth, self.do_not_delegate,
               self.delegator_extra)
        if key not in _CACHE:
            with _CACHE_LOCK:
                _CACHE[key] = self._materialize()
        return _CACHE[key]

    def _materialize(self) -> tuple[tuple[str, ...], bytes, bytes]:
        salter = Salter(raw=self.delegator.salt)
        witness_signers = salter.signers(
            count=self.delegator.witness_count, path="wit", transferable=False, temp=True,
        )
        wits = [signer.verfer.qb64 for signer in witness_signers]

        with habbing.openHby(name="heti-delegated", base="heti", salt=salter.qb64) as hby:
            top = hby.makeHab(
                name="delegator", DnD=self.do_not_delegate,
                **({"wits": wits, "toad": self.delegator.tally} if wits else {}),
            )
            kevery = Kevery(db=top.db, lax=False, local=False)
            self.delegator._receipt(top, kevery, witness_signers, 0)

            chain = [top]
            for link in range(self.depth):
                parent = chain[-1]
                child = hby.makeHab(name=f"delegate{link}", delpre=parent.pre)
                seal = SealEvent(i=child.pre, s=child.kever.serder.ked["s"],
                                 d=child.kever.serder.said)
                committed = [seal._asdict()]
                if self.delegator_extra is not None:
                    committed.append({"d": "E" + self.delegator_extra.ljust(43, "A")})
                parent.interact(data=committed)
                if parent is top:
                    # Only the baseline's own witnesses receipt; a delegated link designates none.
                    self.delegator._receipt(top, kevery, witness_signers, top.kever.sn)
                chain.append(child)

            genus = bytes(Counter.makeGVC(version=Version))
            replays = [b"".join(bytes(msg) for msg in hby.db.clonePreIter(pre=hab.pre))
                       for hab in chain]
            return (tuple(hab.pre for hab in chain), genus + b"".join(replays),
                    genus + replays[-1])


@dataclass(frozen=True)
class _Introduced(Material):
    """A replay with the controller's own end-role replies appended, as an OOBI serves them."""

    base: Baseline

    @property
    def aid(self) -> str:
        return self.base.aid

    @property
    def witnesses(self) -> tuple[str, ...]:
        return self.base.witnesses

    def stream(self) -> bytes:
        return self.base.stream() + _ungenus(self._replies())

    def _replies(self) -> bytes:
        key = ("introduced", self.base.steps, self.base.witness_count, self.base.tally,
               self.base.salt)
        if key not in _CACHE:
            with _CACHE_LOCK:
                _CACHE[key] = self._materialize()
        return _CACHE[key]

    def _materialize(self) -> bytes:
        salter = Salter(raw=self.base.salt)
        signers = salter.signers(count=max(self.base.witness_count, 1), path="wit",
                                 transferable=False, temp=True)
        wits = [signer.verfer.qb64 for signer in signers[:self.base.witness_count]]
        # The same environment name, hab name and salt the baseline itself uses, so the reply is
        # signed by and about the identifier under test. That is the shape that made the fault
        # dangerous — keripy attributes it to the subject rather than to some endpoint.
        # Nothing here may reach back into the baseline's own cache: _CACHE_LOCK is not reentrant,
        # and this runs while holding it. That the reply really is about the identifier under test
        # is asserted by the test that uses it, where it belongs.
        with habbing.openHby(name="heti-baseline", base="heti", salt=salter.qb64) as hby:
            hab = hby.makeHab(
                name="controller", **({"wits": wits, "toad": self.base.tally} if wits else {}),
            )
            return bytes(hab.makeEndRole(eid=signers[0].verfer.qb64, role="witness"))


@dataclass(frozen=True)
class _Unapproved(Material):
    """A delegatee's KEL with the delegator's withheld — establishes nothing, by design."""

    parent: Delegated

    @property
    def aid(self) -> str:
        return self.parent.aid

    @property
    def witnesses(self) -> tuple[str, ...]:
        return ()

    def stream(self) -> bytes:
        return self.parent._built[2]
