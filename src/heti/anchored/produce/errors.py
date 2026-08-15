"""The produce half's error registry.

The grammar is @cohnne's and the IS-A test is @jqffos's — write a dot only where the child
genuinely IS-A the parent — and the four judgments that shaped these particular leaves are recorded
in @60sgyvuq. Two of them are worth repeating where the codes are:

A passcode that does not open a lockbox is **one** leaf whatever is wrong with it, because from
outside wrong, empty and too short are one fact and telling them apart tells an attacker which half
of a guess was right. The 21-character floor is checked on *create* only, where refusing to build
something weak is a different act with its own code.

Everything wrong with a witness a caller **named** lives under ``e.input.format.witness.``, because
every one of those is decidable by inspecting the request alone — the standard's own boundary for
``input`` — and none needs the network.

Codes classify by meaning and never by origin, so where this half meets an obstacle the consume
half already named, it raises the identical code by importing it.
"""

from __future__ import annotations

from heti.anchored.errors import (  # noqa: F401 — re-exported deliberately
    DUPLICITY,
    MISSING_KEL,
    PENDING_WITNESS,
)
from heti.errors import BakoboError, ErrorCode

__all__ = ["BakoboError", "DUPLICITY", "MISSING_KEL", "PENDING_WITNESS"]

# --- getting into the lockbox ---

BAD_PASSCODE = ErrorCode(
    "e.id.invalid.passcode.f",
    "That passcode doesn't open this lockbox.",
    hint="I won't say whether it was wrong, empty or too short — that would tell someone guessing "
         "which half of the guess to keep.",
)

SHORT_PASSCODE = ErrorCode(
    "e.input.range.passcode.f",
    "That passcode is too short to protect a lockbox, so I won't build one around it.",
    detail="A passcode needs at least {floor} characters and yours has {length}, so I won't build "
           "a lockbox around it.",
    args=("floor", "length"),
    hint="This is checked when the lockbox is created, which is the only moment the choice is "
         "still free.",
)

# --- the lockbox's own condition ---

LOCKBOX_EXISTS = ErrorCode(
    "e.state.conflict.lockbox.exists.f",
    "There is already a lockbox here, and I will not write over key material.",
    detail="There is already a lockbox at {path}, and key material that is written over is gone "
           "for good.",
    args=("path",),
    hint="Open it instead, or choose a path that holds nothing.",
)

LOCKBOX_OPEN = ErrorCode(
    "e.state.conflict.lockbox.open.f",
    "This lockbox is already open in this process, and a second handle onto it can destroy keys.",
    detail="The lockbox at {path} is already open in this process. Two handles onto one keystore "
           "can leave it unable to rotate, silently.",
    args=("path",),
    hint="Share the lockbox you already have; it is safe to use from any thread.",
)

LOCKBOX_CLOSED = ErrorCode(
    "e.state.conflict.lockbox.closed.f",
    "This lockbox is closed, and I won't quietly reopen one you shut.",
    hint="Open it again explicitly if you meant to keep working.",
)

NO_LOCKBOX = ErrorCode(
    "e.state.missing.lockbox.f",
    "There is no lockbox where you pointed me.",
    detail="I found no lockbox at {path}: {found}.",
    args=("path", "found"),
    hint="This is not a passcode problem — nothing there was even asked for one.",
)

NO_PARENT = ErrorCode(
    "e.state.missing.parent.f",
    "The directory that would hold this lockbox does not exist, and I won't create a tree of them.",
    detail="I would have to create {parent} first, and silently building a path is how key "
           "material ends up somewhere nobody meant.",
    args=("parent",),
    hint="Create the parent directory yourself, so the location is your decision.",
)

# --- the world outside ---

FILESYSTEM_REFUSED = ErrorCode(
    "e.env.filesystem.f",
    "The filesystem refused, so there is nothing I can do about it from here.",
    detail="The filesystem refused at {path}: {cause}.",
    args=("path", "cause"),
    hint="I didn't decide this one, so the cause above is the operating system's own words.",
)

# --- finding a facet ---

NO_SUCH_FACET = ErrorCode(
    "e.state.missing.facet.f",
    "This lockbox holds no facet like that.",
    detail="This lockbox holds no facet {addressed}.",
    args=("addressed",),
    hint="`facets()` lists what is here; only the owner ever gets that list.",
)

AMBIGUOUS_ALIAS = ErrorCode(
    "e.state.conflict.alias.f",
    "More than one facet answers to that alias, so I won't guess which you meant.",
    detail="{count} facets answer to the alias {alias}, so I won't guess which you meant.",
    args=("count", "alias"),
    hint="An alias is a local nickname and was never promised to be unique. Address the facet by "
         "its AID.",
)

# --- the witnesses you named ---
#
# Every one of these is decidable by looking at the request, which is the standard's own boundary
# for `input`, and none of them needs the network. They share a parent so a caller that only wants
# "something is wrong with a witness I named" can match `e.input.format.witness.` (@60sgyvuq).

MALFORMED_WITNESS = ErrorCode(
    "e.input.format.witness.aid.f",
    "One of the witnesses you named isn't a well-formed identifier.",
    detail="{given} isn't a well-formed AID, so I stopped before creating anything.",
    args=("given",),
    hint="A witness is named by its AID, not by a URL or an alias.",
)

TRANSFERABLE_WITNESS = ErrorCode(
    "e.input.format.witness.trans.f",
    "A witness has to be non-transferable, and one you named can rotate its keys.",
    detail="The witness {aid} is transferable. A receipt is only worth anything if the key that "
           "signed it can be recovered from the identifier itself, which rotation destroys.",
    args=("aid",),
    hint="You can see this in the AID's own derivation code, which is why I can refuse before "
         "asking anyone.",
)

DUPLICATE_WITNESS = ErrorCode(
    "e.input.format.witness.dup.f",
    "You named the same witness more than once, and I won't count it twice.",
    detail="The witness {aid} appears more than once. Counted twice it would meet a threshold one "
           "machine cannot meet alone.",
    args=("aid",),
)

UNDESIGNATED_WITNESS = ErrorCode(
    "e.input.format.witness.absent.f",
    "You asked me to cut a witness this facet has not designated.",
    detail="The witness {aid} is not in this facet's current set, so there is nothing to cut.",
    args=("aid",),
)

WITNESS_CUT_AND_ADDED = ErrorCode(
    "e.input.format.witness.overlap.f",
    "You asked me to cut and add the same witness in one rotation.",
    detail="The witness {aid} appears in both the cuts and the adds, and the result depends on an "
           "order neither of us should be relying on.",
    args=("aid",),
    hint="If you meant to keep it, leave it out of both.",
)

BAD_TOAD = ErrorCode(
    "e.input.range.toad.f",
    "That witness threshold cannot be met by the witnesses you named.",
    detail="A threshold of {toad} cannot be met by {count} witnesses.",
    args=("toad", "count"),
    hint="With witnesses designated the threshold is between 1 and their number; with none it is "
         "0. heti will not compute one for you — it is a security decision (@0wrjurj0).",
)

ABANDONED = ErrorCode(
    "e.state.conflict.abandoned.f",
    "This facet was abandoned, so no further events are allowed in its key history.",
    detail="{aid} rotated to an empty next-key commitment at sequence number {sn}. The spec is "
           "absolute about what follows: no more key events are allowed in that log.",
    args=("aid", "sn"),
    hint="It still signs, and its key state still says it is abandoned. What is gone is the "
         "ability to write anything more.",
)

ROTATION_DIGEST_MISMATCH = ErrorCode(
    "e.proof.rotation.digest.f",
    "The keys about to be revealed don't re-digest to what this key history committed to.",
    detail="{aid} committed to the next-key digest {digest}, and the key this lockbox holds does "
           "not produce it.",
    args=("aid", "digest"),
    hint="This usually means the keystore has drifted from the KEL. keripy reports the same "
         "situation as a signing-threshold failure, which sends you looking in the wrong place.",
)

ALREADY_MINE = ErrorCode(
    "e.state.conflict.facet.mine.f",
    "That identifier is already one of this lockbox's own facets, so it cannot also be a contact.",
    detail="{aid} is a facet this party controls. A facet is mine or theirs and never both, and an "
           "entry filing it as a stranger would be this party in its own address book.",
    args=("aid",),
    hint="If you meant to reach your own facet, `facet(aid=...)` already has it.",
)

MALFORMED_SEAL = ErrorCode(
    "e.input.format.seal.f",
    "That is not a seal shape I can anchor, so I stopped before writing anything.",
    detail="{seal} is not a seal KERI defines: a digest seal carries `d`, an event seal carries "
           "`i`, `s` and `d`, a transaction event seal carries `s` and `d`, and a registry seal "
           "carries `rd`.",
    args=("seal",),
    hint="An interaction event is permanent, and a seal nobody can resolve is worse than no event.",
)

TRAIT_FORBIDS = ErrorCode(
    "e.state.conflict.trait.f",
    "This facet's own configuration forbids the event you asked for.",
    detail="{aid} carries the {trait} trait, so its key history admits establishment events only "
           "and an interaction event cannot go in it.",
    args=("aid", "trait"),
    hint="That was fixed when the facet was minted and cannot be rotated away from.",
)

OOBI_UNANSWERED = ErrorCode(
    "e.env.oobi.timeout.r",
    "The OOBI I was given did not answer, so I learned nothing from it.",
    detail="{oobi} did not answer ({cause}), so I learned nothing about who lives there.",
    args=("oobi", "cause"),
    hint="Retryable: an OOBI that is merely unreachable now may answer later, and heti has written "
         "nothing either way.",
)

NOT_DELEGATED = ErrorCode(
    "e.state.conflict.not-delegated.f",
    "That identifier has no delegator, so there is nothing for anybody to approve.",
    detail="{aid} was incepted without a delegator, and a delegation is committed at inception — "
           "so it cannot acquire one later.",
    args=("aid",),
    hint="A delegated AID is the digest of an inception naming its delegator, so the relationship "
         "cannot be added afterwards. Mint again with delegator= if that is what was wanted.",
)

PENDING_APPROVAL = ErrorCode(
    "e.state.pending.approval.r",
    "This identifier's delegator hasn't approved its latest establishment event yet.",
    detail="{aid} is delegated by {delegator}, which has not yet sealed its latest establishment "
           "event, so nothing signed under it can be verified by anybody.",
    args=("aid", "delegator"),
    hint="Retryable, and the remedy is somebody else's act rather than another attempt at this "
         "one: send approval_request() to the delegator and hand what it returns to accept(). "
         "keripy accepts a delegatee's own event locally, so the facet looks ready before it is.",
)

WRONG_DELEGATOR = ErrorCode(
    "e.state.conflict.delegator.f",
    "That request asks a different identifier to approve it, so this one will not.",
    detail="The request names {named} as its delegator, and this facet is {aid}. Sealing it would "
           "put a claim into this identifier's own key history permanently.",
    args=("aid", "named"),
    hint="A delegated inception commits its delegator's AID, so this cannot be repointed — the "
         "delegatee has to incept again against the right delegator.",
)

MALFORMED_REQUEST = ErrorCode(
    "e.input.format.request.f",
    "That isn't a delegated establishment event, so there is nothing here to approve.",
    detail="I could not read a delegated inception or rotation out of the request ({cause}).",
    args=("cause",),
    hint="A request is what OwnFacet.approval_request() produces: the delegated event with its "
         "controller signatures, genus-pinned.",
)

UNSAFE_WITNESS_CHANGE = ErrorCode(
    "e.state.conflict.witness-change.f",
    "That rotation changes the delegatee's witness pool too much for me to approve unseen.",
    detail="The rotation changes {changed} of {aid}'s witnesses, which is not fewer than the {toad} "
           "its previous key state required — so approving it would let whoever signed it replace "
           "the pool that was protecting it.",
    args=("aid", "changed", "toad"),
    hint="This is the attack cooperative delegation exists to stop: an attacker holding the "
         "delegatee's pre-rotated keys swaps in witnesses it controls. heti cannot tell that from "
         "a lawful migration, so migrate in steps smaller than the prior threshold instead.",
)

# --- the registry lifecycle (@7wd9j4m4) ---

MALFORMED_SCHEMA = ErrorCode(
    "e.input.format.schema.f",
    "That schema does not address itself, so I won't store it.",
    detail="I could not accept the schema ({cause}): a schema names itself by carrying its own "
           "SAID under $id, and this one does not.",
    args=("cause",),
    hint="Compute the $id over the schema with the $id field empty, which is what makes the name "
         "tamper-evident. keripy's Schemer does this for you.",
)

UNKNOWN_SCHEMA = ErrorCode(
    "e.state.missing.schema.f",
    "I don't hold the schema you named, so I won't issue what I cannot validate.",
    detail="No schema with the SAID {said} is in this lockbox, and an issuer that cannot validate "
           "its own credential must not commit to it.",
    args=("said",),
    hint="Load it first with Lockbox.learn_schema(). Nothing was anchored.",
)

SCHEMA_MISMATCH = ErrorCode(
    "e.input.format.acdc.f",
    "The credential you asked for does not fit the schema you named, so nothing was issued.",
    detail="The ACDC built from your attributes fails validation against the schema {said}: "
           "{cause}.",
    args=("said", "cause"),
    hint="The schema is the issuer's own promise about shape, so this is checked before anything "
         "anchors.",
)

ALREADY_REVOKED = ErrorCode(
    "e.state.conflict.revoked.f",
    "That credential is already revoked, and revoking it again would add nothing but noise.",
    detail="The registry {regid} already records {said} as revoked at its head, so the chain "
           "gains nothing from another revocation.",
    args=("regid", "said"),
)

NOT_ISSUED = ErrorCode(
    "e.state.missing.issuance.f",
    "This registry does not currently attest that credential, so there is nothing to revoke.",
    detail="The registry {regid} does not commit to {said} at its head. A revocation of it here "
           "would attest a state nothing established.",
    args=("regid", "said"),
)

PRIOR_SETTLED = ErrorCode(
    "e.state.pending.prior.r",
    "This facet's previous act was still short of its witnesses, so I finished that instead.",
    detail="{aid}'s latest event was short of its witness threshold when you called. Receipting "
           "for it is complete now, and nothing you asked for was created.",
    args=("aid",),
    hint="Retryable, and the retry is clean: nothing is pending any more, so asking again "
         "performs your act (@0jqunqv7).",
)

PENDING_CORROBORATION = ErrorCode(
    "e.state.pending.corroboration.r",
    "Too few of this identifier's own witnesses answered for me to trust what I learned.",
    detail="{answered} of the {threshold} witnesses {aid} designates answered about it, which is "
           "short of the threshold its own controller declared, so I have not written it down. "
           "I had nowhere to reach: {unreachable}.",
    args=("aid", "answered", "threshold", "unreachable"),
    hint="Retryable: a witness that is unreachable now may answer later, and nothing has been "
         "written either way. Where a witness is listed as unreachable, resolve that witness's "
         "own OOBI first — only a witness can publish its own address, so a newly designated one "
         "may be unknown to every other party in the exchange. This is a third quorum: not the "
         "receipts an event needs (e.state.pending.witness.r), and not agreement between sources "
         "about a state (e.state.pending.agreement.r), but how many designated witnesses replied.",
)

NO_ENDPOINT = ErrorCode(
    "e.state.missing.endpoint.f",
    "I don't know where to reach one of the witnesses you named, so I won't designate it.",
    detail="I have no endpoint for the witness {aid}. An AID is not an address, and a witness I "
           "cannot reach can never receipt.",
    args=("aid",),
    hint="Resolve that witness's OOBI first. The designation goes into the event permanently, so "
         "this is much cheaper to fix now than afterwards (@6rhk39t8).",
)
