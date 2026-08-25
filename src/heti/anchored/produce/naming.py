"""What an address-book entry is called, and what it was rendered from.

`this.i` @8t5uez4y decided that heti stores *who* an identifier is for, in what *role*, in what
*scope*, rather than treating a nickname as a free string somebody typed. @8eunte04 put those parts
here, in the library, beside the alias and the confirmed decision in keripy's own contact store —
because the alternative is two stores that have to agree, and the library can already change the
alias, so any disagreement would be silent and heti's own fault.

**This module knows nothing about COIA.** It holds five values and a decision about how they were
obtained; what a rendering looks like, which language it is in, and what a flag digit means all
belong to the display layer, which is the only place allowed to import ``heti.coia`` (@9z0gf872).
That is why ``flags`` is opaque text here: storing a digit is not reading one.

Two invariants are worth stating in one place, because the mutator enforces them and the rest of
heti relies on them.

**An entry is parted or it is not, and the role is what decides.** A role is the part COIA cannot
do without — an alias with no role discriminates nothing — so an entry with a role has parts and
an entry without one is a label nobody can re-render. Both are legitimate, permanently: every alias
in every lockbox made before this existed is partless, parts cannot be recovered by parsing a
string, and a person who insists on their own label is entitled to keep it.

**Reflexivity is stated, never inferred.** COIA's own registry says a reflexive alias is marked by
the caller asking for it and not by inspecting the string, and it is the fact that decides whether
the unverified flag may be written at all. A reflexive entry therefore carries no ``who``: the
subject is the owner, and which pronoun stands for them is a property of the language that renders
it, so keeping one here would freeze the language into the store.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["Naming"]


@dataclass(frozen=True)
class Naming:
    """Everything this lockbox remembers about what one identifier is called."""

    alias: str | None
    """The rendered nickname, or ``None`` where the entry has never been given one.

    Never a key: local, non-unique, changeable, and never parsed for meaning by anyone but its
    creator."""

    who: str = ""
    """The subject, as its creator would name them. Empty on a reflexive entry, where the subject
    is the owner, and empty on a partless one."""

    role: str = ""
    """What responsibility, posture or behaviour distinguishes this facet of the subject from
    every other one. Non-empty exactly when the entry has parts."""

    scope: str = ""
    """Which environment, context or relationship the role sits in. Optional even on a parted
    entry, because a context may be genuinely unconstrained."""

    reflexive: bool = False
    """Whether the subject is this lockbox's owner."""

    flags: str = ""
    """The qualifications recorded against the entry, as text this layer does not read.

    Opaque on purpose. What a digit means, which ones may appear, and which are derived fresh
    rather than stored are all the display layer's, and the alias quarantine is what keeps the
    question from being askable here."""

    @property
    def parted(self) -> bool:
        """Whether this entry can be re-rendered, which is what having a role amounts to."""
        return bool(self.role)
