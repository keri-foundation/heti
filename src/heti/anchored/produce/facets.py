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

from keri.core import Counter
from keri.kering import Version

from heti.anchored.consume.resolve import read_key_state
from heti.anchored.consume.types import KeyState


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
    def key_state(self) -> KeyState:
        """Everything a verifier acts on, as plain data — the same shape the consume half returns."""
        return read_key_state(self._kever().state())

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

    def _kever(self):
        self._lockbox._open_or_raise()
        return self._lockbox._hby.kevers[self._aid]


class OwnFacet(Facet):
    """A facet whose keys this party holds: it can sign, rotate and anchor."""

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
        hab = self._lockbox._hab(self._aid)
        return hab.sign(ser=data, indexed=True)[0].qb64b

    async def rotate(self) -> KeyState:
        """Rotate to the pre-committed next keys, and return the state that results.

        Serialized per AID: unguarded, concurrent rotation leaves the keystore out of sync with the
        KEL and the facet unable to rotate ever again, while still signing perfectly well
        (@6gd83l6k measured it at seventeen trials in thirty).
        """
        with self._lockbox._locks.for_aid(self._aid):
            hab = self._lockbox._hab(self._aid)
            hab.rotate()
        return self.key_state


class OtherFacet(Facet):
    """Somebody else's facet: an address-book entry heti can refresh but never speak for.

    It has no mutators, and that absence is at the type level rather than a method that exists and
    raises — a runtime surprise a type could have prevented (@9ezdh7cn). ``confirmed`` and
    ``refresh`` arrive with the slice that can resolve an OOBI.
    """
