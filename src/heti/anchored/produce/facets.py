"""A facet is one face a party presents: exactly one transferable AID (`this.i` @3v6pr7st).

A base with two specializations, rather than one type with a ``mine`` flag. A method that exists
and always raises is a runtime surprise a type could have prevented, and the two sides genuinely
*add* different members rather than merely subtracting: ``OwnFacet`` gains what only a key-holder
can do, ``OtherFacet`` gains a refresh and a ``confirmed`` flag (@9ezdh7cn).

A facet is also an address-book entry, and the book holds both kinds. That is what makes the base
worth having — minting one's own and resolving somebody else's produce the same kind of thing, and
the consume half's gather begins at an ``OtherFacet``'s OOBI.

Nothing here holds keripy state. Every property reads through the lockbox on access, so a facet
handed out before a rotation reports what is true after it, and a facet held across a ``close`` says
so rather than answering from a stale copy.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import time
from collections.abc import Mapping
from urllib.parse import urlsplit

from keri.core import Counter, serdering
from keri.app import keeping
from keri.kering import Version

from heti.anchored.consume.resolve import read_key_state

from heti.anchored.consume.types import KelEvent, KeyState

from . import algorithms, declaring, designation, errors, external, sealing, witnessing
from .naming import Naming


GROUP_DIRECT_ISSUANCE = errors.ErrorCode(
    "e.feature.unsupported.group.direct.f",
    "This group cannot issue directly until its members can jointly anchor that act.",
    detail="{aid} is jointly controlled, and a direct issue needs its members' signatures on "
           "the anchoring event. Heti has no joint ceremony for this direct form yet.",
    args=("aid",),
)

GROUP_SINGLE_SIGNATURE = errors.ErrorCode(
    "e.feature.unsupported.group.single-signature.f",
    "This jointly controlled identifier needs a joint signing ceremony for that act.",
    detail="{aid} is jointly controlled, so one member's signature cannot prove this act.",
    args=("aid",),
)

UNSIGNED_REQUEST_URL = errors.ErrorCode(
    "e.input.format.request-url.unsigned.f",
    "This request URL has a query or fragment that its KERI signature cannot cover.",
    hint="Pass a URL without a query or fragment; this dialect signs only its path.",
)

UNSUPPORTED_REQUEST_ALGORITHM = errors.ErrorCode(
    "e.feature.unsupported.request-algorithm.f",
    "This facet's key algorithm cannot be named in the KERI HTTP signature dialect.",
)

UNSUPPORTED_RESPONSE_ALGORITHM = errors.ErrorCode(
    "e.feature.unsupported.response-algorithm.f",
    "This facet's key algorithm cannot sign an RFC 9421 response that fiki would verify.",
    hint="Sign responses with an Ed25519 facet; fiki signs and verifies nothing else.",
)

SIGNED_ACDC_TOO_LARGE = errors.ErrorCode(
    "e.input.range.signed-acdc.f",
    "This signed ACDC would be too large for its verifier to accept.",
    detail="The stream would be {length} bytes, and the verifier accepts at most {limit} bytes.",
    args=("length", "limit"),
)

_REQUEST_ALGORITHMS = {
    algorithms.Algorithm.ED25519: "ed25519",
    algorithms.Algorithm.P256: "ecdsa-p256-sha256",
}


def _demand_text(value, called: str, *, allow_none: bool = False) -> None:
    """One naming field, checked for type before anything semantic is asked of it.

    A ``TypeError`` rather than a heti error code, which the repo's error standard would otherwise
    require: none of these is reachable by anything a person types, so tripping one is a mistake in
    a composition root, and a mistake in code wants a traceback.
    """
    if allow_none and value is None:
        return
    if not isinstance(value, str):
        allowed = "a str or None" if allow_none else "a str"
        raise TypeError(f"{called} must be {allowed}, not {type(value).__name__}")


class Facet:
    """What is true of any AID a party knows about, its own or somebody else's."""

    def __init__(self, *, lockbox, aid: str) -> None:
        self._lockbox = lockbox
        self._aid = aid

    def __repr__(self) -> str:
        return f"{type(self).__name__}(aid={self._aid!r})"

    @property
    def aid(self) -> str:
        """The identifier. heti's public word is ``aid``; keripy's ``pre`` stays internal."""
        return self._aid

    @property
    def alias(self) -> str | None:
        """A local nickname, or ``None``.

        Never a key: local, non-unique, changeable, and never parsed for meaning by anyone but its
        creator. It may be a search hint over a party's own facets, and it is never an identity,
        never a wire value (papers/oia.md).
        """
        self._lockbox._open_or_raise()
        return self._lockbox._alias_of(self._aid)

    @property
    def oobis(self) -> tuple[str, ...]:
        """Where this AID can be reached, widest first.

        The URL it was bootstrapped from, and then one per witness its key state designates — built
        in keripy's own ``/oobi/<aid>/witness/<witness>`` form. Widening from the KEL rather than
        remembering only the bootstrap URL is what makes an address book survive the introducer
        going away, and it is somebody else's designation rather than heti's guess.
        """
        self._lockbox._open_or_raise()
        return self._lockbox._oobis_for(self._aid)

    @property
    def key_state(self) -> KeyState:
        """Everything a verifier acts on, as plain data — the same shape the consume half returns."""
        return read_key_state(self._kever().state())

    @property
    def algorithm(self):
        """The signing algorithm this identifier uses, or ``None`` if heti has no name for it.

        Read off the current public key rather than remembered, because the key is the fact and a
        stored copy could disagree with it. That also makes this true of an identifier heti did not
        mint, which is the case a stored copy could not have covered at all.

        ``None`` means the key carries a code outside ``Algorithm`` — nothing is wrong with the
        identifier, heti just has no name to offer for it (@xln7d5dw).
        """
        keys = self.key_state.keys
        return algorithms.of_key(keys[0]) if keys else None

    @property
    def inherited(self) -> declaring.Inherited:
        """What this identifier's witness set says about it (`this.i` @0uq4v4fg).

        Nothing at all for an identifier whose key state this lockbox has never learned. A contact
        written down rather than resolved (@93zcwvcs) has no witness list to read, and an answer
        derived from an absent one would be a statement about heti's own ignorance wearing the
        identifier's name.
        """
        try:
            state = self.key_state
        except KeyError:
            return declaring.Inherited(tags=(), declared=(), silent=(), unasked=())
        return self._lockbox.inherited(witnesses=state.witnesses)

    @property
    def naming(self) -> Naming:
        """Everything this lockbox remembers about what the identifier is called.

        The alias, the parts it was rendered from, whether its subject is the owner, and the
        flags recorded against it — one read, because a caller that had to make several could
        see them disagree (@8eunte04).
        """
        self._lockbox._open_or_raise()
        return self._lockbox._naming_of(self._aid)

    @property
    def accepted_weaknesses(self) -> str:
        """Which weaknesses in this identifier's construction somebody decided to live with.

        Opaque text this layer never reads. COIA §6.4 requires an implementation to have a policy
        governing when the unfit flag is re-set and supplies none, so both the policy and the
        vocabulary it names weaknesses in are the display layer's (@4dyjv053).

        Spelled out rather than called ``accepted``, because ``OwnFacet`` already has ``approved``
        for a delegation a delegator signed off, and two past participles a letter apart meaning
        unrelated things is a reading hazard this repo can do without.
        """
        self._lockbox._open_or_raise()
        return self._lockbox._accepted_of(self._aid)

    def accept_weaknesses(self, *, record: str) -> None:
        """Replace the acceptance record whole.

        Whole rather than appended, because an acceptance is a statement of what is currently
        accepted rather than a log of what once was — and a policy that re-checks needs to be able
        to say that something is no longer accepted.
        """
        self._lockbox._open_or_raise()
        if not isinstance(record, str):
            raise TypeError(f"record must be a str, not {type(record).__name__}")
        self._lockbox._set_accepted(self._aid, record)

    def rename(
        self,
        *,
        alias: str | None,
        who: str = "",
        role: str = "",
        scope: str = "",
        reflexive: bool = False,
        flags: str = "",
    ) -> None:
        """Change what this facet is called. The AID is untouched.

        An alias is the owner's private note to themselves and nothing about the identifier, so
        changing one is a local edit with no protocol consequence at all — which is precisely why
        it must never be used as a key (papers/oia.md).

        **This is the one mutator, and it takes the rendering and the parts together** (@8eunte04).
        Every field it governs is written on every call, so there is no way to leave a rendering
        disagreeing with what it was rendered from — and a call that supplies only ``alias`` is not
        half an update but a complete one saying this entry has no parts. That is the state every
        alias in every lockbox made before this existed is in, and the state a person who insists
        on a label of their own stays in; it is never refused (@8t5uez4y).

        ``role`` is what makes an entry parted, because it is the part the convention cannot do
        without. Supply it with either a ``who`` or ``reflexive``, and never both: a reflexive
        entry's subject is the owner, so it carries no name — which pronoun stands for them belongs
        to whatever language renders the alias, and storing one would freeze the language into the
        store. Reflexivity is stated here rather than inferred anywhere, because the alternative is
        reading the string to guess, and that is the method COIA's own registry rules out.

        ``flags`` is opaque text, and it does not need parts: a partless alias may carry flags when
        the person put them there.
        """
        self._lockbox._open_or_raise()
        _demand_text(alias, "alias", allow_none=True)
        for value, called in ((who, "who"), (role, "role"), (scope, "scope"), (flags, "flags")):
            _demand_text(value, called)
        if not isinstance(reflexive, bool):
            raise TypeError(f"reflexive must be a bool, not {type(reflexive).__name__}")

        if role:
            if who and reflexive:
                raise TypeError(
                    "an entry is reflexive or it names somebody, never both: reflexive says the "
                    "subject is this lockbox's owner, so there is no who to record."
                )
            if not who and not reflexive:
                raise TypeError(
                    "a role needs a who, or reflexive=True where the subject is this lockbox's "
                    "owner. Which one it is decides whether the entry may ever be flagged "
                    "unverified, so it is stated rather than guessed from the alias."
                )
            if alias is None:
                raise TypeError(
                    "parts need an alias to be rendered into. Storing them with nothing rendered "
                    "would be exactly the disagreement this call exists to prevent."
                )
        elif who or scope or reflexive:
            raise TypeError(
                "a who, a scope and reflexive all qualify a role, and this call names none. Pass "
                "a role as well, or pass the alias alone, which says the entry has no parts."
            )

        self._lockbox._set_naming(self._aid, Naming(
            alias=alias, who=who, role=role, scope=scope, reflexive=reflexive, flags=flags,
        ))

    def kel(self) -> bytes:
        """This facet's key history as CESR: events, controller signatures, witness receipts.

        Genus-pinned, because keripy's own replay is not and the v1/v2 count-code tables reassign
        the same code points — an unpinned stream can be silently mis-framed rather than cleanly
        rejected (@4ixjgb). This is exactly what the consume half expects in a ``Segment``.

        It names this facet and no other. A KEL carrying a sibling's identifier would be the
        correlation leak that passes every signature check there is (@3v6pr7st).
        """
        self._lockbox._open_or_raise()
        genus = bytes(Counter.makeGVC(version=Version))
        database = self._lockbox._hby.db
        return genus + b"".join(bytes(msg) for msg in database.clonePreIter(pre=self._aid))

    def events(self) -> tuple[KelEvent, ...]:
        """This key history as display lines: one :class:`KelEvent` per event, in order.

        A read model over the same bytes :meth:`kel` returns, never an authority — each
        field is read off the event's serder and nothing is verified, so a screen can
        list a history without re-parsing CESR and without acquiring an opinion about
        it. Works for own facets and other parties' alike: the store holds whatever
        evidence exists, and this reports exactly that — an AID with no recorded history
        lists nothing, which is a fact about the store rather than an error.
        """
        self._lockbox._open_or_raise()
        database = self._lockbox._hby.db
        listed = []
        for message in database.clonePreIter(pre=self._aid):
            serder = serdering.SerderKERI(raw=bytes(message))
            body = serder.ked
            stated = body.get("kt")
            listed.append(KelEvent(
                sn=serder.sn,
                ilk=serder.ilk,
                said=serder.said,
                keys=len(body.get("k") or ()),
                threshold=",".join(stated) if isinstance(stated, list) else stated,
                seals=len(body.get("a") or ()),
            ))
        return tuple(listed)

    def _kever(self):
        self._lockbox._open_or_raise()
        return self._lockbox._hby.kevers[self._aid]


class OwnFacet(Facet):
    """A facet whose keys this party holds: it can sign, rotate and anchor."""

    @property
    def split(self) -> bool:
        """Whether the lockbox cannot produce this facet's committed next key."""
        self._lockbox._open_or_raise()
        mgr = self._lockbox._hby.mgr
        pubs = sealing.committed_pubs(self._lockbox, self._aid)
        if not pubs:
            return True
        params = mgr.ks.prms.get(self._aid)
        if params is not None and params.algo == keeping.Algos.salty and params.salt:
            return False
        return not any(sealing.passcode_opens(self._lockbox, pub) for pub in pubs)

    @property
    def approved(self) -> bool:
        """Whether this facet's latest establishment event has a delegator's seal behind it.

        Always true for a root identifier — nothing above it, so nothing to wait for, and a caller
        never has to test for two shapes (@8vhr5458).

        For a delegated one it is the question that matters, because keripy accepts a delegatee's
        own event locally without approval: ``locallyOwned`` short-circuits ``validateDelegation``,
        so the facet has a key state and looks ready before any validator would accept it.
        """
        self._lockbox._open_or_raise()
        kever = self._kever()
        return kever.delpre is None or self._lockbox._sealed(self._aid)

    def approval_request(self) -> bytes:
        """This facet's latest delegated establishment event, for its delegator to seal.

        Ordinary KEL bytes — keripy's own ``msgOwnEvent``, genus-pinned like everything else heti
        emits (@4ixjgb) — so a caller carries it by whatever means the deployment already has, and
        a delegator verifies it with the machinery it already owns (@8vhr5458).
        """
        self._lockbox._open_or_raise()
        if self._kever().delpre is None:
            raise errors.NOT_DELEGATED(aid=self._aid)
        # The whole key history, not the one event. A delegator has to check the delegatee's WITNESS
        # signatures as well as its controller's (spec-body.md:1777), and for a rotation it has to
        # see the witness pool that is being changed — neither of which travels with a bare event.
        return self.kel()

    async def accept(self, *, approval: bytes, timeout: float | None = None) -> KeyState:
        """Take up the delegator's approval, then finish this facet's own witnessing.

        The seal is *found* rather than trusted: the approval is replayed into this lockbox and
        heti looks for an event seal naming this facet's own latest event. What it then records is
        keripy's authorizer event seal, which is what makes a later replay of this KEL carry the
        ``-S`` couple that tells a third party where the approval lives.
        """
        self._lockbox._open_or_raise()
        state = await self._lockbox._take_approval(self._aid, approval, timeout=timeout)
        await self._demand_witnessed(timeout)
        return state

    async def approve(self, *, request: bytes, timeout: float | None = None) -> bytes:
        """Check a delegatee's request and seal it into this facet's own key history.

        The spec puts obligations on a delegator that are not a validator's (spec-body.md:1777),
        and they are why cooperative delegation is worth anything: a delegator that seals whatever
        it is handed turns its own KEL into an oracle for somebody else's claims. So the request
        must be a delegated establishment event, name *this* facet, carry verifying controller
        signatures, and have reached the delegatee's own toad (@9uedl5cg).

        Returns this facet's key history, for the delegatee to ``accept``.
        """
        self._lockbox._open_or_raise()
        return await self._lockbox._approve(self._aid, request, timeout=timeout)

    def sign(self, *, data: bytes) -> bytes:
        """Sign ``data`` with this facet's current key, returning CESR-qualified qb64.

        Synchronous, because signing is local computation and consults no peer. ``bytes`` in and
        ``bytes`` out: keripy's ``Siger`` stays inside, as ``EphemeralKey.sign`` already
        established one bundle down.

        **Indexed**, because a facet is transferable and may hold several keys, so a verifier has
        to know which key made this. That is also what the consume half's ``verify`` reads, which
        is what lets the two halves meet at all.
        """
        if not isinstance(data, bytes):
            raise TypeError(f"data must be bytes, not {type(data).__name__}")
        self._demand_held("sign")
        self._demand_approved()
        hab = self._lockbox._hab(self._aid)
        return hab.sign(ser=data, indexed=True)[0].qb64b

    async def sign_async(self, *, data: bytes) -> bytes:
        """:meth:`sign`, awaited, so it works whoever holds the key (@57vqcqh6).

        For a key this lockbox holds it is exactly :meth:`sign`. For one an external signer holds,
        heti awaits the signer, verifies the signature against the current key before returning
        it, and holds no lock meanwhile, so a slow signer stops nothing else.
        """
        if not isinstance(data, bytes):
            raise TypeError(f"data must be bytes, not {type(data).__name__}")
        hab = self._lockbox._hab(self._aid)
        if not external.is_external(hab):
            return self.sign(data=data)
        self._demand_approved()
        binding = external.bound(self._lockbox, self._aid)
        siger = await external.signature(binding, hab.kever.verfers[0].qb64, data)
        return siger.qb64b

    def sign_request(self, *, method: str, url: str, headers: Mapping | None = None,
                     body: bytes | None = None) -> dict[str, str]:
        """Sign the KERI HTTP dialect with the current transferable key.

        The returned headers include a signed SHA-256 content digest when ``body`` is supplied.
        The dialect signs the URL path and refuses a query or fragment. Authority is unsigned.
        """
        from keri.end import ending
        from keri.help import helping
        from .grouping import GroupFacet, own_facet

        if isinstance(own_facet(lockbox=self._lockbox, aid=self._aid), GroupFacet):
            raise GROUP_SINGLE_SIGNATURE(aid=self._aid)
        self._demand_held("sign_request")
        _demand_live(self.key_state)
        self._demand_approved()
        hab = self._lockbox._hab(self._aid)
        algorithm = _REQUEST_ALGORITHMS.get(self.algorithm)
        if algorithm is None:
            raise UNSUPPORTED_REQUEST_ALGORITHM()
        parsed = urlsplit(url)
        if parsed.query or parsed.fragment:
            raise UNSIGNED_REQUEST_URL()
        path = parsed.path or "/"
        hdrs = {name.lower(): value for name, value in (headers or {}).items()}
        hdrs["signify-resource"] = self._aid
        hdrs["signify-timestamp"] = helping.nowIso8601()
        fields = ["Signify-Resource", "@method", "@path", "Signify-Timestamp"]
        if body is not None:
            digest = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
            hdrs["content-digest"] = f"sha-256=:{digest}:"
            fields.append("Content-Digest")
        siginput, siger = ending.siginput(
            "signify", method, path, hdrs, hab=hab, alg=algorithm, keyid=self._aid,
            fields=fields,
        )
        signage = ending.Signage(markers={"signify": siger}, indexed=False,
                                 signer=None, ordinal=None, digest=None, kind=None)
        hdrs.update({name.lower(): value for name, value in siginput.items()})
        hdrs.update({name.lower(): value for name, value in ending.signature([signage]).items()})
        return hdrs

    def sign_response(self, *, status: int, request=None, headers: Mapping | None = None,
                      body: bytes | None = None, covered=None) -> dict[str, str]:
        """Sign an RFC 9421 response with the current transferable key, through fiki (@43y5stmw).

        Returns the headers ``fiki.sign_response`` produces — ``Signature-Input``, ``Signature``
        and, for a body, ``Content-Digest`` — with ``keyid`` set to this facet's AID. ``request``
        is the ``fiki.Request`` being answered; ``covered`` overrides fiki's default components and
        is still floored at ``fiki.RESPONSE_MINIMUM``. A verifier resolves the AID to its current
        key, since a transferable prefix embeds only its inception key.
        """
        import fiki

        self._demand_held("sign_response")
        return fiki.sign_response(key=_RawSigner(self._lockbox._hab(self._aid)),
                                  **self._response(status=status, request=request,
                                                   headers=headers, body=body, covered=covered))

    async def sign_response_async(self, *, status: int, request=None,
                                  headers: Mapping | None = None, body: bytes | None = None,
                                  covered=None) -> dict[str, str]:
        """:meth:`sign_response`, awaited, so it works whoever holds the key (@57vqcqh6).

        For a key this lockbox holds it is exactly :meth:`sign_response`. For one an external
        signer holds, fiki builds the signature base twice with ``created`` pinned: first with a
        key that only records it, then, once the signer has signed that base, with a key that
        hands the signature back and refuses any other base. fiki stays the one place the base is
        built.
        """
        import fiki

        self._lockbox._open_or_raise()
        if not external.is_external(self._lockbox._hab(self._aid)):
            return self.sign_response(status=status, request=request, headers=headers,
                                      body=body, covered=covered)
        # Read once into plain strings, because both passes must read the same message and the
        # caller's mappings, list-valued fields included, may change while the signer signs.
        # fiki's own canonical form, which is idempotent, so either pass reads it unchanged.
        from fiki.base import canonical

        if request is not None:
            request = dataclasses.replace(request, headers=canonical(request.headers))
        given = self._response(status=status, request=request,
                               headers=None if headers is None else canonical(headers),
                               body=body, covered=None if covered is None else list(covered))
        # Pinned before the signer is asked, so a signer slower than the verifier's freshness
        # window returns a response it will refuse; signer_timeout bounds that today (~7xz2).
        given["created"] = int(time.time())
        recorded = _RecordedBase()
        fiki.sign_response(key=recorded, **given)
        siger, _ = await external.current(self._lockbox, self._aid, recorded.base)
        return fiki.sign_response(key=_Signed(recorded.base, siger.raw), **given)

    def _response(self, *, status, request, headers, body, covered) -> dict:
        """The checks every response signature makes, and the arguments fiki signs it with."""
        import fiki
        from .grouping import GroupFacet, own_facet

        if isinstance(own_facet(lockbox=self._lockbox, aid=self._aid), GroupFacet):
            raise GROUP_SINGLE_SIGNATURE(aid=self._aid)
        _demand_live(self.key_state)
        self._demand_approved()
        if self.algorithm is not algorithms.Algorithm.ED25519:
            raise UNSUPPORTED_RESPONSE_ALGORITHM()
        if covered is None and request is not None and _carries_signature(request):
            # fiki's default plus the request's own Signature, which fiki leaves out: without it
            # an answer verifies against an identical request from any other signer.
            covered = ["@status", fiki.req("@method"), fiki.req("@path"), fiki.req("@query"),
                       fiki.req("signature")]
            # An empty body is still a body to fiki, so its digest is covered; a request's body
            # counts only when it has content, which is fiki's own rule for the req side.
            if body is not None:
                covered.append("content-digest")
            if request.body:
                covered.append(fiki.req("content-digest"))
        return dict(status=status, request=request, headers=headers, body=body, covered=covered,
                    keyid=self._aid,
                    minimum=fiki.RESPONSE_MINIMUM if request is not None else None)

    def issue_signed(self, *, schema: str, issuee: str, attributes: Mapping,
                     nonce: str) -> bytes:
        """Issue a JSON signed ACDC as an unanchored CESR stream, with no retention."""
        from keri.acdc import messaging
        from keri.core import Diger, Number, eventing
        from keri.kering import Vrsn_2_0
        from . import registries, verifying
        from .grouping import GroupFacet, own_facet
        registries._bounded_issuance(schema=schema, issuee=issuee, attributes=attributes,
                                     nonce=nonce)

        if isinstance(own_facet(lockbox=self._lockbox, aid=self._aid), GroupFacet):
            raise GROUP_SINGLE_SIGNATURE(aid=self._aid)
        self._demand_held("issue_signed")
        _demand_live(self.key_state)
        self._demand_approved()
        if not isinstance(attributes, Mapping):
            raise TypeError(f"attributes must be a mapping, not {type(attributes).__name__}")
        verifying._signed_fields(dict(attributes, i=issuee), nonce)
        schemer = self._lockbox._schema(schema)
        uuid, attrs, _ = registries._minted(schemer, dict(attributes), nonce,
                                            issuee=issuee)
        acdc = messaging.acdcmap(israid=self._aid, schema=schema, uuid=uuid,
                                 attribute=attrs, iseaid=issuee)
        verifying._fitted(schemer, acdc)
        hab = self._lockbox._hab(self._aid)
        last = self._kever().lastEst
        stream = bytes(eventing.messagize(
            acdc, tsgs=[(self._kever().prefixer, Number(num=last.s), Diger(qb64=last.d),
                         hab.sign(ser=acdc.raw, indexed=True))], gvrsn=Vrsn_2_0,
        ))
        if len(stream) > verifying.SIGNED_ACDC_BYTES_LIMIT:
            raise SIGNED_ACDC_TOO_LARGE(length=len(stream),
                                        limit=verifying.SIGNED_ACDC_BYTES_LIMIT)
        return stream

    async def publish(self, *, timeout: float | None = None) -> int:
        """Push this facet's latest event to its witnesses, and report the receipts reached.

        The one verb @0jqunqv7 hoped not to need. Every mutator resumes an unreceipted prior event
        by itself, so a caller reaches for this in exactly one situation: a *mint* fell short of
        toad, there is no follow-on mutation to carry the retry, and the facet nonetheless exists
        and is owed its receipts.

        Reports rather than refuses. Whether falling short matters is the caller's judgment, and
        this is also how a caller asks "where has this got to" without committing to anything.
        """
        return await self._lockbox._witness(self._aid, timeout=timeout)

    async def rotate(self, *, cuts=None, adds=None, toad: int | None = None,
                     timeout: float | None = None, recovery: str | None = None) -> KeyState:
        """Rotate to the pre-committed next keys, and return the state that results.

        With every argument omitted the witness set and its threshold carry forward unchanged.
        Silence means "as before"; it never means "as heti would have chosen", because heti has no
        witness posture of its own to fall back on (@0wrjurj0).

        Serialized per AID, because unguarded concurrent rotation leaves the keystore out of sync
        with the KEL and the facet unable to rotate ever again, while still signing perfectly well
        (@6gd83l6k measured that at seventeen trials in thirty).

        The lock covers the keystore-and-KEL mutation, which is synchronous, and stops there:
        receipting is I/O and a lock held across an await would hold the event loop, which is the
        failure @vpttan names and L4 checks structurally. One consequence worth naming — two
        *witnessed* rotations racing on one facet can both pass the pending check and produce two
        events, of which the second outruns the first's receipts. The guarantee here is per call.
        """
        self._lockbox._open_or_raise()
        outside = self._held_outside(recovery)
        key = None if outside else sealing.resolve(self._lockbox, recovery)
        current = self.key_state
        _demand_live(current)
        self._demand_approved()
        _, threshold = designation.redesignate(
            current=current.witnesses, current_toad=current.witness_threshold,
            cuts=cuts, adds=adds, toad=toad,
        )
        async with self._turn():
            if await self._settle_stale(timeout):
                return self.key_state

            if outside:
                await external.rotate(self._lockbox, self._aid, toad=threshold, cuts=cuts or (),
                                      adds=adds or ())
                await self._demand_witnessed(timeout)
                return self.key_state

            with self._lockbox._locks.for_aid(self._aid):
                hab = self._lockbox._hab(self._aid)
                _demand_committed(hab)
                # Under this identifier's lock, so no other rotation of it is between unseal and
                # reseal: anything of its committed next keys still in the clear is a crash's
                # leftover, and is sealed before the rotation starts.
                sealing.repair(self._lockbox, self._aid, key)
                old = sealing.sealed_pubs(self._lockbox, self._aid)
                params = hab.mgr.ks.prms.get(self._aid)
                migrated = params is not None and params.algo == keeping.Algos.salty
                sn = hab.kever.sner.num
                with sealing.transient(self._lockbox, key) as pair:
                    sealing.unseal_into_keystore(self._lockbox, self._aid, recovery=recovery,
                                                 encrypter=pair.encrypter)
                    try:
                        if migrated:
                            hab.mgr.ks.prms.pin(self._aid, keeping.PrePrm(
                                pidx=params.pidx, algo=keeping.Algos.randy, salt="",
                                stem=params.stem, tier=params.tier))
                        hab.rotate(toad=threshold, cuts=list(cuts or ()), adds=list(adds or ()))
                    except BaseException:
                        if hab.kever.sner.num == sn:
                            # Nothing was established, so the unsealed keys are still only committed
                            # next keys and go back to living sealed. Had the event landed they
                            # would be the current signing keys, and removing them would stop it
                            # signing.
                            sealing.clear_unsealed(self._lockbox, old)
                            if migrated:
                                hab.mgr.ks.prms.pin(self._aid, params)
                        else:
                            sealing.repair(self._lockbox, self._aid, key)
                            sealing.retire(self._lockbox, old)
                        raise
                    sealing.repair(self._lockbox, self._aid, key)
                sealing.retire(self._lockbox, old)
            await self._demand_witnessed(timeout)
        return self.key_state

    async def anchor(self, *, seals, timeout: float | None = None) -> KeyState:
        """Write seals into an interaction event, and return the state that results.

        A seal binds data to a place in this key history, and the place is not the signer's to
        choose — which is the property the whole anchored bundle is named for (@vky5rj). Ordering
        is meaningful, so the seals go in exactly as given: heti does not sort them, deduplicate
        them or look inside them beyond checking they are the shape KERI can carry.

        Anchoring changes no keys. It advances the sequence number and nothing else, which is what
        makes it cheap enough to do often.
        """
        await self._anchor(seals, timeout)
        return self.key_state

    async def _anchor(self, seals, timeout) -> int:
        """The body of :meth:`anchor`, returning the sequence number of the event that carried them.

        Not necessarily the latest: on a witnessed facet, concurrent anchors coalesce into the next
        event (@69ln7vtw), and by the time this caller resumes a later batch may have been written.

        **Retry is resume, decided by content.** A latest event short of toad, with nothing of this
        facet's in flight, is the remains of an earlier attempt (@0jqunqv7). It is this caller's
        own retry only if it carries this call's seals, contiguous and in order, and then it is
        settled and nothing is written. Otherwise this call's seals are queued, the stale event is
        settled first, and they are written after it — the rule that used to return success here
        without writing anything is the one that lost seals (tick 6ajo).
        """
        state = self.key_state
        _demand_live(state)
        self._demand_approved()
        if "EO" in state.traits:
            raise errors.TRAIT_FORBIDS(aid=self._aid, trait="EO")
        anchored = _sealed(seals)

        hab = self._lockbox._hab(self._aid)
        if not hab.kever.wits:
            return await self._write_interaction(anchored)
        lanes = self._lockbox._lanes  # a lease, not a lock: nothing is held across the awaits
        with lanes.using():
            anchoring = self._lockbox._anchoring(self)
            if (not anchoring.busy() and witnessing.receipts(hab) < hab.kever.toader.num
                    and _carries(hab.kever.serder, anchored)):
                sn = hab.kever.sner.num
                await self._demand_witnessed(timeout)
                return sn
            return await anchoring.anchor(anchored, timeout)

    async def _write_interaction(self, anchored) -> int:
        """Write one interaction event carrying ``anchored`` into the local KEL, and return its sn.

        Local only: witnessing is the caller's next step. The one place an anchor's event is made,
        so the coalescing leader and an unwitnessed anchor take the same path, whoever holds the
        key: the keystore under the identifier's lock, or an external signer awaited outside it
        (@0kzj6lfu). So it is also the one place the write is announced to ``Lockbox.on_anchor``
        callbacks (@8zd6zygg): the event's facts are captured under the per-AID lock and announced
        after it is released, still before witnessing.
        """
        announcer = self._lockbox._announcer
        hab = self._lockbox._hab(self._aid)
        if external.is_external(hab):
            sn = await external.interact(self._lockbox, self._aid, anchored)
            # Read back by sn rather than off the key state, which another thread may already have
            # advanced; nothing was awaited since the write, so ``at`` is still the write's instant.
            announcer.announce(announcer.capture(
                aid=self._aid, serder=lambda: next(hab.db.getEvtLastPreIter(pre=self._aid, sn=sn))))
            return sn
        with self._lockbox._locks.for_aid(self._aid):
            hab.interact(data=list(anchored))
            captured = announcer.capture(aid=self._aid, serder=lambda: hab.kever.serder)
            sn = hab.kever.sner.num
        announcer.announce(captured)
        return sn

    async def abandon(self, *, timeout: float | None = None,
                      recovery: str | None = None) -> KeyState:
        """Rotate to an empty next-key commitment, giving up this facet's future for good.

        "When the Next, ``n`` field value in a Rotation ... is an empty list, then the associated
        AID MUST be deemed abandoned, and no more key events MUST be allowed in its KEL." That is
        a one-way door with no undo anywhere in the protocol, so it is its own verb rather than an
        argument to ``rotate`` — a caller cannot reach it by getting a keyword wrong.

        The raw ``sign`` verb still works afterwards, and ``key_state.abandoned`` says so. Heti
        refuses KEL mutations, signed HTTP requests and signed ACDC issuance from that ended
        identity; the last two are higher-level acts whose consumers could mistake a working key
        for a live identity.
        """
        self._lockbox._open_or_raise()
        outside = self._held_outside(recovery)
        key = None if outside else sealing.resolve(self._lockbox, recovery)
        _demand_live(self.key_state)
        self._demand_approved()
        async with self._turn():
            if await self._settle_stale(timeout):
                return self.key_state

            if outside:
                await external.rotate(self._lockbox, self._aid,
                                      toad=self.key_state.witness_threshold, last=True)
                await self._demand_witnessed(timeout)
                return self.key_state

            with self._lockbox._locks.for_aid(self._aid):
                hab = self._lockbox._hab(self._aid)
                sealing.repair(self._lockbox, self._aid, key)
                old = sealing.sealed_pubs(self._lockbox, self._aid)
                sn = hab.kever.sner.num
                with sealing.transient(self._lockbox, key) as pair:
                    sealing.unseal_into_keystore(self._lockbox, self._aid, recovery=recovery,
                                                 encrypter=pair.encrypter)
                    try:
                        hab.rotate(ncount=0, nsith="0")
                    except BaseException:
                        if hab.kever.sner.num == sn:
                            sealing.clear_unsealed(self._lockbox, old)
                        else:
                            sealing.repair(self._lockbox, self._aid, key)
                            sealing.retire(self._lockbox, old)
                        raise
                    sealing.repair(self._lockbox, self._aid, key)
                sealing.retire(self._lockbox, old)
            await self._demand_witnessed(timeout)
        return self.key_state

    async def issue(self, *, schema: str, attributes=None, aggregate=None,
                    issuee: str | None = None, edge=None, rules=None,
                    compact_rules: bool = False, nonce: str | bool | None = None,
                    registry: str | None = None, timeout: float | None = None):
        """Issue a credential in a registry of its own, its state blinded (tick 7vhf).

        Incepts the credential's registry with a fresh salt and blinds the ``issued`` state, so
        a stock-keripy verifier accepts the chain given the disclosure. The issuer keeps the salt
        encrypted and never returns it in plaintext; a grant of the credential to its issuee
        carries it sealed to the issuee's current keys. An interrupted issue is not resumed:
        the retry settles it, records its chain, and refuses with ``PRIOR_SETTLED``, and the
        credential is then in ``credentials(role="issued")``.

        The ACDC is JSON with ``rd`` always present (@2ce9tr0y, @89kk7cft), validated against the
        named schema **before anything anchors** — an issuer that cannot validate its own
        credential must not commit to it. The schema is named by SAID and must already be in the
        lockbox's immutable tier (:meth:`Lockbox.learn_schema`).

        A credential carries ``attributes`` or ``aggregate``, exactly one — ``a`` and ``A`` are an
        alternate pair and the fork's builders refuse both or neither, so heti mirrors that rule
        rather than inventing a second one. ``attributes`` builds an ``acm``; an ``aggregate``
        builds an ``acg`` (@3fp05p2f), which is the ilk Sam Smith's `sedi-age` is issued as and
        the ilk every aggregate-bearing ACDC in the corpus uses. ``rd`` survives
        that: ``acg`` is fixed-field with no optional fields at all, so ``rd`` is required rather
        than permitted, and the revocability @4trv8p9d chose ``acm`` to protect was never at risk.

        An ``aggregate`` is a sequence of claim blocks, each of which heti saidifies and nonces,
        behind an issuee block heti places at element 1 because ``SerderACDC.iseaid`` reads that
        position and no other (@4trv8p9d, @u75gb3uv). A caller block may not carry ``i``: the
        issuee comes from ``issuee=`` or the credential is an affidavit, and a block naming a
        party anywhere else produces a credential every keripy reader calls untargeted (tick
        ``4gnp``).

        ``edge`` is the credential's edge section as a mapping of named edge blocks — each
        naming its far node, that node's schema, and the operator, or an edge group with no far
        node of its own whose members are edge blocks or further groups (the fork reads an omitted
        operator as AND; Sam Smith's Core ``guardians`` group requires AND or OR, @4xtrpk5s) —
        and heti fills the structure
        around them: every ``d`` derived through the fork's own ``Compactor``, every ``u`` minted.
        It has to, because the fork's builders pass ``edge=`` through verbatim and a schema
        declaring the edge's ``d`` as a bare string accepts the empty one they leave. An edge
        arriving with its own ``d`` is refused rather than silently corrected. Both arms take
        edges, because both fork builders do. Note what an edge costs on the far side: heti's own
        verify path accepts only ``E1E`` and surfaces it **unwalked** (@7glgxqpp), so a credential
        chained with any other operator is one heti will mint and refuse to verify.

        ``rules`` is the credential's rules section in whichever of its two forms the caller
        holds, because the schema is what says which one it will accept and heti's job is to
        honor that (@6lqnrpkh). A **mapping** is the expanded section — its own ``d`` alongside
        the legal language — and travels expanded; a **str** is that section already compacted to
        its SAID. Schemas differ in which they take: `sedi-id` and `sedi-present-age-portrait`
        declare the SAID only, while Sam Smith's SEDI schemas, `citation` and `org-vet` take
        either form. ``compact_rules=``
        reduces a mapping to its SAID, so a caller holding the document gets the compacted form
        without heti taking a SAID on trust; it defaults False because compaction discards the
        language a reader may need. A str is refused unless it is a digest, since nothing
        downstream checks it, and a mapping whose own ``d`` disagrees with what its text derives
        is refused rather than silently corrected. Either form rides the ACDC under the
        credential's own SAID discipline and is surfaced by every verdict as text, never
        interpreted anywhere (@89kk7cft, @3pszqp).

        Nonces are minted wherever the schema declares a slot for one — the top-level ``u``, and
        the ``u`` in the attribute block's expanded arm (@8znj834r). The schema is where the
        disclosure design already lives, so heti honors it rather than holding a privacy opinion
        of its own, and a schema declaring no ``u`` gets none. ``nonce=`` pins the top-level value;
        ``nonce=False`` suppresses every slot. A value
        the caller put in ``attributes`` is never overwritten. What heti filled is named by
        :attr:`Issuance.nonced`, and what none of it buys is on tick ``6zxo``: issuance timing
        stays public and the issuer-holder pairing is inferable from the anchor sequence.

        Aggregate blocks are nonced UNCONDITIONALLY, whatever the schema declares, so
        ``nonce=False`` refuses rather than obeying. There the nonce is not a defence but the
        structure itself: a withheld block travels as its bare SAID, so an unnonced aggregate is a
        selective disclosure that discloses everything it withheld.

        ``registry=`` names a registry :meth:`incept_registry` made ahead of the credential, for a
        caller that has to publish or embed the registry's SAID before it knows what will be issued
        into it (@0w8jq8p5). The credential is committed to it with one blinded update, anchored
        alone. Only this facet's own registry is accepted, settled, salted here, and still empty:
        anything else refuses before anything is kept or anchored, as ``FOREIGN_REGISTRY``,
        ``UNSETTLED_REGISTRY``, ``NO_REGISTRY_SALT`` or ``USED_REGISTRY``.
        """
        from keri.acdc import messaging
        from keri.help import nowIso8601

        from . import blinding, registries

        registries._bounded_issuance(schema=schema, attributes=attributes, aggregate=aggregate,
                                     issuee=issuee, edge=edge, rules=rules, nonce=nonce)
        self._lockbox._open_or_raise()
        state = self.key_state
        _demand_live(state)
        self._demand_approved()
        if "EO" in state.traits:
            # anchor() would refuse too, but only after the salt, the credential and the
            # inception had been kept; refusing here leaves nothing behind (Copilot on #38).
            raise errors.TRAIT_FORBIDS(aid=self._aid, trait="EO")
        if registry is None:
            salt = blinding.mint()
            rip = messaging.regcept(israid=self._aid, uuid=blinding.mint(), stamp=nowIso8601())
            regid = rip.said
        else:
            # A registry incepted ahead of its credential: refused here if it is not this facet's
            # or holds no salt, and if it is unsettled or used once prior acts have settled.
            rip, regid = None, registries._demand_own(self._lockbox, self._aid, registry)
            salt = blinding.salt(lockbox=self._lockbox, aid=self._aid, regid=regid)
        handle = registries.Registry(lockbox=self._lockbox, aid=self._aid, regid=regid)
        return await handle._issue_blinded(
            facet=self, salt=salt, rip=rip, schema=schema, attributes=attributes,
            aggregate=aggregate, issuee=issuee, edge=edge, rules=rules,
            compact_rules=compact_rules, nonce=nonce, timeout=timeout)

    async def incept_registry(self, *, timeout: float | None = None):
        """Incept an empty registry, its salt held here, for a credential not yet issued.

        For a caller that needs a registry's SAID before the credential it will hold — a pool of
        one-use registries reserved ahead of issuance, or a presentation registry another
        credential names in ``a.rd`` (@0w8jq8p5). Its chain is the inception alone until
        :meth:`issue` with ``registry=`` commits one credential to it; it takes no other. Returns
        the :class:`Registry` handle, whose ``regid`` is the SAID to pass. An interrupted inception
        is not resumed: the retry settles it and refuses with ``PRIOR_SETTLED``, and the registry
        is then in :meth:`registries`.
        """
        from . import registries

        return await registries.incept(facet=self, timeout=timeout)

    async def revoke(self, *, said: str, timeout: float | None = None):
        """Revoke a credential this facet issued, blinding ``revoked`` on its own registry.

        Returns a ``Revocation``: the registry's settled chain and this facet's KEL. Refuses a
        credential this facet never issued
        (``NOT_ISSUED``) and one already revoked (``ALREADY_REVOKED``), read off the registry
        through this facet's salt (tick 7vhf).
        """
        from . import registries

        return await registries.blinded_act(facet=self, said=said, revoking=True,
                                            timeout=timeout)

    async def churn(self, *, said: str, timeout: float | None = None):
        """Add a no-op blinded update to a credential's registry, changing nothing it states.

        Blinded state hides when an issuer acts only if updates that change nothing also happen
        (ACDC spec :2131-2137). heti runs nothing between calls, so the issuing application
        drives this, on whatever schedule hides its real acts (tick 7vhf). Returns a
        ``Revocation`` shape: the settled chain and this facet's KEL.
        """
        from . import registries

        return await registries.blinded_act(facet=self, said=said, revoking=False,
                                            timeout=timeout)

    def registries(self) -> tuple:
        """Every registry this facet has incepted, and no other facet's.

        Per facet and only per facet, because facet isolation extends to registries: a listing
        that crossed facets would correlate faces the owner meant to keep apart (@3v6pr7st).
        """
        from . import registries

        return registries.owned(lockbox=self._lockbox, aid=self._aid)

    # --- retention: what this facet holds and what it issued (@368skmjs) ---

    def credentials(self, *, role: str | None = None) -> tuple:
        """The credentials this facet retains: what it admitted, what it issued, or both.

        ``role`` is ``"held"`` for the ones this facet is the issuee of and ``"issued"`` for
        the ones it issued; omitting it lists both. Per facet and only per facet, because a
        listing that crossed facets would correlate faces the owner meant to keep apart
        (@3v6pr7st) — and there is deliberately no lockbox-wide listing to reach for instead.

        What comes back says what is *held*, never how it stands: an entry carries the
        evidence and what the evidence says about itself, and whether a credential is still
        good is :meth:`recheck`'s question (@368skmjs). Ordered by role and then SAID, so two
        machines holding the same credentials list them the same way.
        """
        from . import credentials

        return credentials.kept(lockbox=self._lockbox, aid=self._aid, role=role)

    def forget(self, *, said: str) -> None:
        """Drop this facet's retained copy of a credential. **This is not revocation.**

        Forgetting is local: it is this lockbox ceasing to remember, and nothing about it is
        visible to anybody else. A credential this facet issued goes on being valid to every
        party that holds it, and the registry goes on attesting it, until it is revoked —
        which is an act in a TEL the world can see and is :meth:`Registry.revoke`'s to
        perform (@368skmjs).

        Nothing is conveyed and nothing is signed. What is gone afterwards is this facet's
        ability to answer with the bytes: a credential it holds and forgets must be conveyed
        again by whoever still has it.
        """
        from . import credentials

        credentials.forget(lockbox=self._lockbox, aid=self._aid, said=said)

    async def recheck(self, *, said: str, recency, timeout: float | None = None):
        """Ask whether a retained credential is still good, and answer as of right now.

        The retained evidence goes through :meth:`Lockbox.verify_acdc` unchanged — same
        judgment, same gathering, ``recency`` required with no default for the same reason —
        so a revocation that has landed since refuses by name here exactly as it would for a
        stranger presenting the credential.

        This is the only way to learn how a retained credential stands, and deliberately so.
        Nothing is written back, because a verdict is a judgment at an instant and a stored
        one would be stale truth rendered with the confidence of fresh (@368skmjs).
        """
        from . import credentials

        return await credentials.recheck(lockbox=self._lockbox, aid=self._aid, said=said,
                                         recency=recency, timeout=timeout)

    # --- the IPEX ceremony: signed acts, so they belong to the facet (@8ht325vx) ---

    def grant(self, *, recipient, issuance=None, acdc=None, tel=None,
              far=None, message: str = "", blinders=None, challenge: str | None = None,
              prior: str | None = None) -> bytes:
        """Grant a credential: build and sign the IPEX grant exn, and hand back the bytes.

        Pass ``issuance=`` from registry or direct issue, or ``acdc=`` and ``tel=``
        from an :class:`AdmitResult`. A direct credential uses ``tel=None``.
        Each artifact rides as a nested substream keyed by SAID, so the recipient
        can verify from the bytes plus KELs it gathers itself.
        For a credential with edges, pass ``far=[(acdc, tel), ...]`` with every node the
        chain reaches. A direct far credential uses ``tel=None``. A far node on a blinded
        registry travels with its own disclosures, as ``(acdc, tel, blinders)`` or derived from
        the salt this facet holds when it issued that credential (@2esspycr).
        A blinded registry's state travels in the grant (tick 7vhf). The disclosures a recipient
        needs are derived from the salt this facet holds for the registry, as issuer or issuee,
        or taken from ``blinders=`` when it holds none. A grant from the issuer to the
        credential's issuee also carries the salt, sealed to the issuee's current keys, which
        the issuee opens on admit.

        ``challenge`` is a verifier's nonce, signed into the grant as ``a.challenge``, which is
        what an offline presentation answers an engagement with (@8wvrnmd3).

        ``prior`` is the SAID of the exn this grant answers, signed in as the grant's ``p``: an
        Overture agent's grant points at the batch that carried the issuance overture (Overture
        spec 8.1, @27crntey). ``None`` leaves ``p`` empty.

        Synchronous, because granting is building and signing: heti carries no transport, so
        conveying the returned bytes — and bringing back the admit or spurn they earn — is the
        caller's, exactly as the delegation ceremony left it (@8vhr5458).
        """
        from . import ipex

        self._demand_held("grant")
        return ipex.grant(facet=self, recipient=recipient, issuance=issuance, acdc=acdc,
                          tel=tel, far=far, message=message, blinders=blinders,
                          challenge=challenge, prior=prior)

    async def grant_async(self, *, recipient, issuance=None, acdc=None, tel=None, far=None,
                          message: str = "", blinders=None,
                          challenge: str | None = None, prior: str | None = None) -> bytes:
        """:meth:`grant`, awaited, so it works whoever holds the key (@57vqcqh6).

        For a key this lockbox holds it is exactly :meth:`grant`. For one an external signer
        holds, heti builds the same exn, awaits the signer holding no lock, and verifies the
        signature against the current key, refusing with ``e.state.conflict.kel.moved.r`` if a
        rotation changed that key while the signer was signing.
        """
        from . import ipex

        given = dict(recipient=recipient, issuance=issuance, acdc=acdc, tel=tel, far=far,
                     message=message, blinders=blinders, challenge=challenge, prior=prior)
        self._lockbox._open_or_raise()
        if not external.is_external(self._lockbox._hab(self._aid)):
            return self.grant(**given)
        return await ipex.grant_external(facet=self, **given)

    async def issue_direct(self, *, schema: str, attributes, issuee: str | None = None,
                           edge=None, rules=None, compact_rules: bool = False,
                           nonce: str | bool | None = None,
                           timeout: float | None = None, strict_direct: bool = True):
        """Issue an ACDC without a registry, sealing its SAID in this facet's KEL.

        ``strict_direct=False`` issues under a schema that admits ``rd``, as ACDC v1.0 allows and
        as only a verifier passing the same flag accepts (@8k0xerwm)."""
        from . import registries
        from .grouping import GroupFacet, own_facet

        registries._bounded_issuance(schema=schema, attributes=attributes, issuee=issuee,
                                     edge=edge, rules=rules, nonce=nonce)

        # OwnFacet is public, so its Python class says nothing about the AID's actual control.
        # Resolve it through the lockbox before a one-member anchor can be written.
        if isinstance(own_facet(lockbox=self._lockbox, aid=self._aid), GroupFacet):
            raise GROUP_DIRECT_ISSUANCE(aid=self._aid)
        return await registries.issue_direct(facet=self, schema=schema, attributes=attributes,
                                             issuee=issuee, edge=edge, rules=rules,
                                             compact_rules=compact_rules, nonce=nonce,
                                             timeout=timeout, strict_direct=strict_direct)

    async def admit(self, *, grant, recency, timeout: float | None = None,
                    message: str = "", retention: float | None = None, blinders=None):
        """Verify a received grant end to end, and sign the receipt only if it all holds.

        Admitting IS verifying: the same registry judgment and gathering as
        :meth:`Lockbox.verify_acdc` — ``recency`` required with no default, exactly as there —
        plus the check that path cannot make: the grant's signature against the **current**
        key state of its sender, gathered fresh under the same bound (@8sgnrd8g). A grant that
        does not verify yields a named refusal and no admit; to refuse a sound grant on
        policy, :meth:`spurn` — heti holds no policy seam (@3pszqp).

        A blinded registry's state is read with the disclosures the grant carries, or with
        ``blinders=`` when the caller conveyed them separately, through the same judgment as
        :meth:`Lockbox.verify_acdc`; they never substitute for registry evidence. When this
        facet is the issuee and the grant carries the registry's salt sealed to its keys, it
        opens the salt, reads the state with disclosures of its own, and keeps the salt
        encrypted, so later churn and revocation stay readable without asking the issuer.

        Returns an :class:`~heti.anchored.produce.AdmitResult` when the sender's threshold is
        met: the signed receipt to convey back, the verdict, the presenter claim the ceremony
        earned, and the credential bytes the holder keeps.

        Returns a :class:`~heti.anchored.produce.HeldGrant` when it is not (@029hw48g). A group
        signing on separate devices sends one endorsement at a time, so falling short is the
        ordinary first outcome rather than a failure: the grant is escrowed against the sender's
        current key state, and handing the same message back with another member's endorsement
        on it completes the ceremony. Nothing is judged, receipted or kept until it does.

        ``retention`` overrides for this call how long a short grant is held, defaulting to the
        lockbox's own. Widening it past the lockbox's takes effect only after the difference has
        elapsed, which is what stops a widened window re-admitting something already pruned.
        """
        from . import ipex

        return await ipex.admit(facet=self, grant=grant, recency=recency, timeout=timeout,
                                message=message, retention=retention, blinders=blinders)

    async def admit_offline(self, *, grant, kel, challenge, source, freshness, recency,
                            timeout: float | None = None, message: str = ""):
        """Admit a grant presented face to face, with no network (@8wvrnmd3, @4y3slxc2).

        ``grant`` must answer ``challenge``, the nonce this verifier's engagement showed, and
        ``kel`` is the presenter's own key history, replayed here because a face-to-face
        verifier has usually never seen the holder. The credential's registry state comes from
        ``source``, this verifier's own Observer, under ``freshness`` exactly as in
        :meth:`Lockbox.verify_current_acdc`; the issuer's KEL is this lockbox's last gather
        within ``recency``. Both bounds are required with no default.

        Returns an :class:`~heti.anchored.produce.offline.OfflineAdmitResult`, whose
        ``presenter_key_state`` says the presenter's keys were taken from the presentation:
        offline, nothing shows they are current. A grant short of its sender's threshold is
        refused rather than held, because face to face there is no later delivery.
        """
        from . import offline

        self._demand_held("admit_offline")
        return await offline.admit_offline(facet=self, grant=grant, kel=kel, challenge=challenge,
                                           source=source, freshness=freshness, recency=recency,
                                           timeout=timeout, message=message)

    def spurn(self, *, grant, message: str = "") -> bytes:
        """Refuse a received grant: a signed refusal that asserts nothing about its validity.

        The refusal is chained to the grant's SAID and signed, so it is a non-repudiable "no"
        — and it is only a "no": nothing is judged, so spurning says nothing about whether
        the grant would have verified (I7).
        """
        from . import ipex

        self._demand_held("spurn")
        return ipex.spurn(facet=self, grant=grant, message=message)

    def exchange(self, *, route: str, recipient: str, attributes: Mapping, nests=(),
                 prior: str | None = None, stamp: str | None = None):
        """Build and sign a KERI v2 exn under ``route``, addressed to ``recipient`` (@27crntey).

        The general signing verb under the IPEX ones, for a protocol heti does not model — the
        receipts and status reports imbu sends as an Overture agent. The body carries this
        facet as ``i``, ``recipient`` as ``ri``, ``attributes`` as ``a``, ``stamp`` or now as
        ``dt``, ``prior`` as ``p`` (a SAID, or empty), and empty ``x`` and ``q``. It is signed
        with this facet's current keys, naming its latest establishment event.

        ``nests`` are messages with their attachments, as a heti verb returned them or a peer
        sent them, carried inside this one; the body commits to them only if ``attributes``
        names their SAIDs, which is the caller's protocol's rule. A route under ``/ipex/`` is
        refused, because grant, admit and spurn carry checks a bare exchange would skip.

        Returns an :class:`~heti.anchored.produce.Exchange`: the SAID, and the genus-pinned
        bytes, one CESR message + attachments group, for the caller to convey.
        """
        from . import exchanging

        self._demand_held("exchange")
        return exchanging.exchange(facet=self, route=route, recipient=recipient,
                                   attributes=attributes, nests=nests, prior=prior, stamp=stamp)

    async def exchange_async(self, *, route: str, recipient: str, attributes: Mapping, nests=(),
                             prior: str | None = None, stamp: str | None = None):
        """:meth:`exchange`, awaited, so it works whoever holds the key (@57vqcqh6).

        For a key this lockbox holds it is exactly :meth:`exchange`. For one an external signer
        holds, heti builds the same exn, awaits the signer holding no lock, and verifies the
        signature against the current key, refusing with ``e.state.conflict.kel.moved.r`` if a
        rotation changed that key while the signer was signing.
        """
        from . import exchanging

        given = dict(route=route, recipient=recipient, attributes=attributes, nests=nests,
                     prior=prior, stamp=stamp)
        self._lockbox._open_or_raise()
        if not external.is_external(self._lockbox._hab(self._aid)):
            return self.exchange(**given)
        return await exchanging.exchange_external(facet=self, **given)

    # --- the group ceremony: a shared identifier of mine (@7eqlgph8) ---
    #
    # All four act AS A PARTICULAR MEMBER, which is why they live here rather than on the lockbox —
    # and it is how keripy models it too, since makeGroupHab takes an mhab and multisigInceptExn
    # takes a hab. There is no lead-and-join asymmetry to choose between: a group identifier is the
    # SAID of its inception event and that event is a pure function of the configuration, so every
    # member derives the same identifier and only the signatures differ.

    def propose_group(self, *, members, isith, nsith=None, witnesses, toad: int | None = None,
                      delegator: str | None = None) -> bytes:
        """Propose a group this facet is a member of, and return the proposal as bytes.

        ``members`` is every member **including this facet**, because explicit beats implicit and
        because silently adding the proposer would make the identifier depend on who typed the
        command. The roster is sorted lexicographically on the way out, which makes the identifier
        a pure function of the member *set* plus the policy — so two members independently
        proposing the same group converge instead of forking (@0zv3wt9w). A weighted threshold
        binds by index, so weights are reordered as pairs with their members.

        What comes back is raw CESR: keripy's own ``/multisig/icp`` exchange message, genus-pinned,
        byte-identical to what a courier would put on a mailbox and to what ``kli multisig join``
        emits. heti carries no transport, so conveying it is the caller's (@8vhr5458).

        ``isith`` and ``nsith`` say what they mean by their type (@5r0q6m9l): an int is a count
        of signatures, a str is KERI's own ``kt`` wire form (hexadecimal, so ``"10"`` is
        sixteen), and a list is fractional weights, one per member.
        """
        from . import grouping

        self._demand_held("propose_group")
        return grouping.propose(facet=self, members=members, isith=isith, nsith=nsith,
                                witnesses=witnesses, toad=toad, delegator=delegator)

    def review_group(self, *, proposal: bytes):
        """Describe what joining a proposal would commit this facet to, without committing to it.

        A read, and only a read: nothing is derived, nothing is written, and no group is created —
        which is the point of separating this from :meth:`join_group`, since a proposal is
        untrusted bytes from outside. It reports whether this facet is in the roster at all, and
        whether any member's keys have moved off what the configuration pinned, rather than
        refusing on either: a refusal here would protect nobody and leave a screen with nothing to
        render.

        The roster comes back in the order the artifact carries. A group incepted through ``kli``
        has whatever order its proposer chose, and re-sorting on receipt would derive a different
        identifier than the group being joined (@8se38kck).
        """
        from . import grouping

        return grouping.review(facet=self, proposal=proposal)

    def join_group(self, *, proposal: bytes) -> bytes:
        """Sign a proposed group as this member, and return the same shape of artifact back.

        Refuses if this facet is not in the roster, and refuses if this facet's own keys have moved
        since the proposal was made — that second one is @8se38kck's whole point, because a member
        who rotated makes everybody else derive a *different* identifier and the only symptom would
        otherwise be a signature that verifies against an event nobody can name.
        """
        from . import grouping

        self._demand_held("join_group")
        return grouping.join(facet=self, proposal=proposal)

    async def assemble_group(self, *, proposal: bytes, signatures, alias: str | None = None,
                             timeout: float | None = None):
        """Fold the members' signatures into the group's inception, and finish what heti can.

        **Idempotent and re-runnable**, which is what makes a resume verb unnecessary: resuming is
        assembling again with whatever signatures are now in hand (@7eqlgph8).

        Returns this facet's :class:`~heti.anchored.produce.grouping.Membership` of the group.
        Short of the signing threshold its group reports ``complete=False`` rather than raising,
        because collecting signatures
        is somebody else's act — the same reading of @8vhr5458 that made minting a delegated facet
        return. Witnessing *is* heti's, so a complete group short of its toad raises
        ``e.state.pending.witness.r`` with the group existing either way.
        """
        from . import grouping

        self._demand_held("assemble_group")
        result = await grouping.assemble(facet=self, proposal=proposal, signatures=signatures,
                                         alias=alias, timeout=timeout)
        # A key event's ceremony yields the group; what this member holds afterwards is its
        # membership of it (@6z382ntl). A TEL act or a grant yields its own artifact unchanged.
        if isinstance(result, grouping.GroupFacet):
            return grouping.Membership(member=self, group=result)
        return result

    def memberships(self) -> tuple:
        """Every group this identifier takes part in, or took part in, as far as this lockbox
        knows: current ones, pending inceptions, and history (@6z382ntl).

        Listed whether or not the membership is current, because it is true that this identifier
        took part; :attr:`~heti.anchored.produce.grouping.Membership.current` says whether it can
        contribute to what the group does next.
        """
        from . import grouping

        return grouping._memberships(self)

    def _demand_approved(self) -> None:
        """Refuse anything that would emit a claim no validator could accept.

        A signature under an unapproved delegated AID verifies for nobody, because no validator
        will establish that AID's key state at all (spec-body.md:1779) — and a further event built
        on an unapproved one compounds it. Refusing is the difference between failing closed and
        handing a caller unusable output (@8vhr5458).
        """
        if not self.approved:
            raise errors.PENDING_APPROVAL(
                aid=self._aid, delegator=self._kever().delpre,
            )

    def _turn(self):
        """This facet to itself for one act, behind the anchors queued before it (@69ln7vtw).

        An unwitnessed facet has nothing to wait behind and may be driven from several threads,
        each with its own loop, so it takes no turn: the per-AID lock is the whole story there.
        """
        if not self._lockbox._hab(self._aid).kever.wits:
            return contextlib.nullcontext()
        return self._held_turn()

    @contextlib.asynccontextmanager
    async def _held_turn(self):
        """A witnessed facet's turn, with the lanes held on this loop for the whole act."""
        lanes, anchoring = self._lockbox._lanes, self._lockbox._anchoring  # a lease, not a lock
        with lanes.using():
            async with anchoring(self).turn():
                yield

    def _held_outside(self, recovery) -> bool:
        """Whether an external signer holds this facet's keys, refusing a recovery code if so.

        A recovery code seals next keys this lockbox holds (@7eg285mu); an external signer holds
        its own, so passing one is a mistake in the caller rather than something to ignore.
        """
        outside = external.is_external(self._lockbox._hab(self._aid))
        if outside and recovery is not None:
            raise TypeError("a recovery code seals next keys this lockbox holds, and an external "
                            "signer holds this facet's; drop recovery=")
        return outside

    def _demand_held(self, act: str) -> None:
        """Refuse a synchronous signing verb on a facet whose keys an external signer holds.

        Synchronous verbs cannot await a signer, and there is no key in the keystore to reach for
        instead, so the refusal names the act rather than surfacing keripy's ``SignifyHab.sign``
        failure underneath it (@57vqcqh6).
        """
        demand_held(self._lockbox, self._aid, act)

    async def _settle_prior(self, timeout) -> bool:
        """Wait for this facet's queued anchors, then settle a stale latest event, as below.

        An event short of toad that another caller's coalesced anchor is still receipting is not a
        stale one, and settling it would read a peer's act as this caller's retry. So the verbs that
        settle first take their turn behind whatever is queued, and only then look.
        """
        if not self._lockbox._hab(self._aid).kever.wits:
            return False  # nothing is ever short of toad 0
        async with self._turn():
            return await self._settle_stale(timeout)

    async def _settle_stale(self, timeout) -> bool:
        """Finish this facet's own unreceipted latest event, and say whether there was one.

        @0wrjurj0 put the line at toad: an event short of it has not occurred yet, so a successor
        built on it would be a KEL outrunning its own accountability. Refusing outright would leave
        a caller nothing to do, so a mutator drives the pending event instead — and then **stops**,
        returning ``True``.

        Stopping is what makes a retry a *resume* rather than a second act. A caller whose
        ``rotate`` raised ``e.state.pending.witness.r`` and calls it again means "finish what I
        asked for", and a rule that finished the old event and then performed a new rotation would
        turn one intended rotation into two. Nothing is ambiguous about when this applies: the
        latest event is short of toad only when an earlier attempt left it that way (@0jqunqv7).
        """
        hab = self._lockbox._hab(self._aid)
        if witnessing.receipts(hab) >= hab.kever.toader.num:
            return False
        await self._demand_witnessed(timeout)
        return True

    async def _demand_witnessed(self, timeout) -> None:
        hab = self._lockbox._hab(self._aid)
        toad = hab.kever.toader.num
        if await self._lockbox._witness(self._aid, timeout=timeout) < toad:
            raise errors.PENDING_WITNESS(aid=self._aid)


def demand_held(lockbox, aid: str, act: str) -> None:
    """Refuse ``act`` for an identifier whose keys an external signer holds (@57vqcqh6).

    Each refusal lasts until its verb has an awaited form. grant, exchange and sign_response have
    theirs, grant_async, exchange_async and sign_response_async, so the synchronous verbs still
    refuse; the rest wait on ~62oe.
    """
    lockbox._open_or_raise()
    if external.is_external(lockbox._hby.habs.get(aid)):
        raise errors.EXTERNAL_SIGNER_UNSUPPORTED(aid=aid, act=act)


def _carries_signature(request) -> bool:
    return any(name.lower() == "signature" for name in request.headers)


class _RawSigner:
    """The one thing fiki asks of a key: raw signature bytes over a signature base.

    Non-indexed, because fiki's ``Signature`` is the bare Ed25519 signature and names its signer
    by ``keyid`` rather than by key index. keripy's ``Cigar`` stays inside, as ``sign`` does.
    """

    def __init__(self, hab):
        self._hab = hab

    def sign(self, data: bytes) -> bytes:
        return self._hab.sign(ser=data, indexed=False)[0].raw


class _RecordedBase:
    """A fiki key that records the signature base it is handed and signs nothing.

    Its placeholder is discarded with the headers it went into; the base goes to the signer.
    """

    base: bytes = b""

    def sign(self, data: bytes) -> bytes:
        self.base = bytes(data)
        return bytes(64)


class _Signed:
    """A fiki key holding one signature an external signer made, over one base.

    A second base would mean fiki built something other than what was signed, so it refuses
    rather than attach the signature to it.
    """

    def __init__(self, base: bytes, signature: bytes):
        self._base, self._signature = base, signature

    def sign(self, data: bytes) -> bytes:
        if bytes(data) != self._base:
            raise RuntimeError("fiki built a different signature base the second time")
        return self._signature


def _demand_live(state: KeyState) -> None:
    """Refuse a mutation on a facet whose controller has given up the ability to make one."""
    if state.abandoned:
        raise errors.ABANDONED(aid=state.aid, sn=state.sn)


def _demand_committed(hab) -> None:
    """Check the keys about to be revealed against what the KEL committed to (`~6lzy`).

    keripy will refuse this rotation too, and it will blame the prior-next signing threshold —
    ``exposeds`` drops a key whose digest does not match and the caller then fails ``satisfy``, so
    the message names a quorum when the cause is a digest. That is fail-closed and undiagnosable,
    and the difference matters: a threshold failure suggests looking at the rotation being asked
    for, while a digest failure means the keystore has drifted from the KEL, which is what
    @6gd83l6k's race produces and what no amount of retrying will fix.
    """
    from keri.core import coring

    committed = hab.kever.ndigers
    held = hab.mgr.ks.sits.get(hab.pre)
    revealed = {
        coring.Diger(ser=public.encode(), code=digest.code).qb64
        for public in held.nxt.pubs
        for digest in committed
    }
    missing = [digest.qb64 for digest in committed if digest.qb64 not in revealed]
    if missing:
        raise errors.ROTATION_DIGEST_MISMATCH(aid=hab.pre, digest=missing[0])


class OtherFacet(Facet):
    """Somebody else's facet: an address-book entry heti can refresh but never speak for.

    It has no mutators over the *identifier* — no sign, no rotate, no anchor, no abandon — and that
    absence is at the type level rather than a method that exists and raises, which is a runtime
    surprise a type could have prevented (@9ezdh7cn). What it adds is the two things that are only
    ever true of somebody else's: a refresh, and a flag saying whether a human has vouched for who
    is behind the identifier.
    """

    @property
    def confirmed(self) -> bool:
        """Whether a human confirmed who is behind this identifier, over a trusted channel.

        Not on the base, because the question never arises for one's own facet. An alias for a
        remote party asserts something about *who* is behind an identifier, and the gap between
        proved and guessed is where a man in the middle lives — COIA flags that doubt with a leading
        zero until a human clears it (papers/oia.md, @9ezdh7cn).

        Nothing heti does sets this. Resolving an OOBI establishes key state and an endpoint
        designation, and establishes nothing whatever about who holds the keys, so there is no code
        path from a successful resolution to a true here. "Never automate the verification of the
        proof" is the source's own instruction, and this is what obeying it looks like in an API.
        """
        self._lockbox._open_or_raise()
        return self._lockbox._is_confirmed(self._aid)

    @property
    def confirmed_ground(self) -> str:
        """What the confirmation rested on, in the words whoever made it used, or empty.

        Absence of doubt is not evidence of anything — COIA says so in as many words, and heti's
        screens have to be able to say what an unflagged entry actually rests on. This is that
        sentence. Empty where nobody recorded one, which is honest and is what every confirmation
        made before this existed carries (@7zqsgz78).
        """
        self._lockbox._open_or_raise()
        return self._lockbox._ground_of(self._aid)

    def confirm(self, *, ground: str = "") -> None:
        """Record that a human has checked who is behind this identifier.

        Synchronous and local: the act being recorded happened somewhere heti cannot see — a phone
        call, a meeting, a shared secret — and all heti does is remember that the owner said so,
        and what they said it rested on.
        """
        self._lockbox._open_or_raise()
        if not isinstance(ground, str):
            raise TypeError(f"ground must be a str, not {type(ground).__name__}")
        self._lockbox._set_confirmed(self._aid, True, ground=ground)

    async def refresh(self, *, timeout: float = 10.0) -> KeyState:
        """Fetch this contact's key history again and take up whatever it now establishes.

        A rotation by the other party is invisible until somebody looks, so this is the call that
        looks. It re-resolves the OOBI the entry was built from, and everything the resolution
        checks the first time it checks again — including duplicity, which is a finding about the
        *controller* and not a problem with the request.

        ``confirmed`` survives a refresh, deliberately. A human confirmed who is behind an
        identifier, not where it was reachable last Tuesday; clearing the flag on an authorized
        address change would train people to re-confirm without thinking (@6rhk39t8).
        """
        return await self._lockbox._resolve_other(aid=self._aid, timeout=timeout)


SEAL_FIELDS = {
    frozenset({"d"}): "a digest seal",
    frozenset({"i", "s", "d"}): "an event seal",
    frozenset({"s", "d"}): "a transaction event seal",
    frozenset({"rd"}): "a registry seal",
    frozenset({"nd"}): "a nonce seal",
}
"""The seal shapes KERI defines, by the exact field set each one carries.

An exact match rather than a subset test. A dict with an extra key is not a richer seal — it is a
seal with something in it that no verifier will look at, which is a caller misunderstanding worth
catching rather than carrying into a KEL forever.

The registry acts anchor the ``{i, s, d}`` event seal, ``i`` naming the registry, because that is
the only shape keripy's issuer engine finds an anchor by (@7xcwp495). The ``{s, d}`` couple stays
accepted here: it is what heti anchored registry events with before, and a caller may still mean
it.
"""


def _carries(serder, anchored) -> bool:
    """Whether an event's seals include ``anchored`` as one contiguous run, in the order given."""
    carried = list(serder.ked.get("a") or ())
    wanted = list(anchored)
    return any(carried[start:start + len(wanted)] == wanted
               for start in range(len(carried) - len(wanted) + 1))


def _sealed(seals):
    """Check the seals a caller handed over, and return them unchanged and in order.

    Refused before any event exists, because an interaction event is permanent and a seal nobody
    can resolve is worse than no event at all. What is *not* checked is whether the digest names
    anything real: heti does not know what it is a digest of, and pretending to check would be a
    claim it cannot make (@3pszqp).
    """
    if isinstance(seals, (str, bytes)) or not isinstance(seals, (list, tuple)):
        raise TypeError(
            f"seals must be a sequence of seal mappings, not {type(seals).__name__}."
        )
    if not seals:
        raise TypeError(
            "an interaction event that anchors nothing advances the sequence number for no reason "
            "a reader could recover; pass at least one seal."
        )
    for seal in seals:
        # Every field of every seal shape is text on the wire, so anything else is refused here
        # rather than stringified into something that only looks like a seal.
        if (not isinstance(seal, dict) or frozenset(seal) not in SEAL_FIELDS
                or not all(isinstance(value, str) for value in seal.values())):
            raise errors.MALFORMED_SEAL(seal=repr(seal))
        _demand_said(seal)
    return tuple(seals)


def _demand_said(seal) -> None:
    """Every seal shape carries a digest, and a digest that will not parse is not one."""
    from keri.core import coring

    if "nd" in seal:
        try:
            if coring.Noncer(qb64=seal["nd"]).qb64 != seal["nd"]:
                raise ValueError("nonce seal material was not canonical")
        except Exception as failure:
            raise errors.MALFORMED_SEAL(seal=repr(seal)) from failure
    for field in ("d", "rd"):
        if field not in seal:
            continue
        try:
            coring.Diger(qb64=seal[field])
        except Exception as failure:
            raise errors.MALFORMED_SEAL(seal=repr(seal)) from failure
    if "s" in seal:
        try:
            int(str(seal["s"]), 16)
        except ValueError as failure:
            raise errors.MALFORMED_SEAL(seal=repr(seal)) from failure
