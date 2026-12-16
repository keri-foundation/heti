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
    UNSUPPORTED_TIME_ADDRESSING,
)
from heti.errors import BakoboError, ErrorCode

__all__ = ["BakoboError", "DUPLICITY", "MISSING_KEL", "PENDING_WITNESS",
           "UNSUPPORTED_TIME_ADDRESSING"]

SIGNED_ACDC_MALFORMED = ErrorCode(
    "e.input.format.signed-acdc.f",
    "Those bytes do not contain one signed ACDC, so I cannot verify them.",
    detail="The signed ACDC is malformed: {cause}.", args=("cause",),
)

SIGNED_ACDC_KEY_STATE = ErrorCode(
    "e.state.pending.establishment.r",
    "The issuer's verified key history does not yet contain the signature's named establishment event.",
    hint="Gather the issuer's KEL again after its witnesses have the establishment event.",
)

SIGNED_ACDC_REFERENCE = ErrorCode(
    "e.proof.signature.reference.f",
    "The signature names an establishment event that disagrees with the issuer's verified key history.",
)

SIGNED_ACDC_SIGNATURE = ErrorCode(
    "e.proof.signature.acdc.f",
    "The issuer's referenced key state does not satisfy this ACDC's signatures.",
)

SIGNED_ACDC_FIELDS = ErrorCode(
    "e.proof.claim.signed-acdc.f",
    "The signed ACDC does not disclose a valid issuee and challenge nonce.",
)

SIGNED_ACDC_PROOFING_TIME = ErrorCode(
    "e.proof.claim.proofing-datetime.f",
    "The signed ACDC does not disclose a valid timezone-aware proofing datetime.",
)

MISSING_NONCE_SEAL = ErrorCode(
    "e.state.pending.nonce-seal.r",
    "The named challenge nonce is not yet sealed in that identifier's verified key history.",
    hint="Gather the citizen's KEL again after its witnesses have the nonce-sealing event.",
)

MALFORMED_NONCE_SEAL_REQUEST = ErrorCode(
    "e.input.format.nonce-seal.f",
    "That AID or challenge nonce is malformed, so I cannot check its KEL seal.",
)

# --- getting into the lockbox ---

BAD_PASSCODE = ErrorCode(
    "e.id.invalid.passcode.f",
    "That passcode doesn't open this lockbox.",
    hint="I won't say whether it was wrong, empty or too short — that would tell someone guessing "
         "which half of the guess to keep.",
)

MALFORMED_RECOVERY = ErrorCode(
    "e.input.format.recovery-code.f",
    "That recovery code is not one heti generated.",
    hint="Use the 32-character code shown when the lockbox was created, kept on paper.",
)

WRONG_RECOVERY = ErrorCode(
    "e.id.invalid.recovery-code.f",
    "That recovery code does not open this lockbox's next keys.",
    hint="Check the code kept apart from this lockbox and its backups.",
)

RECOVERY_REQUIRED = ErrorCode(
    "e.state.missing.recovery-code.f",
    "This act needs the recovery code, and none is held for this lockbox.",
    hint="Pass recovery= with the code kept on paper, or open the lockbox with it.",
)

SEALED_KEY_UNREADABLE = ErrorCode(
    "e.self.corrupt.sealed-key.f",
    "I can't read this identifier's sealed next key, so I stopped before rotating it.",
    detail="The sealed record for {pub} is not one I can make sense of: {cause}. Rotating "
           "without it is impossible, and guessing at it could commit the identifier to a key "
           "nobody holds.",
    args=("pub", "cause"),
    hint="Restore the lockbox from a backup taken after this identifier's last rotation, and "
         "rotate it from there with the recovery code.",
)

NO_RECOVERY_SET = ErrorCode(
    "e.state.missing.lockbox.recovery-code.f",
    "This lockbox has no recovery code yet.",
    hint="Call set_recovery, or use the TUI recovery verb, before minting or rotating.",
)

RECOVERY_EXISTS = ErrorCode(
    "e.state.conflict.lockbox.recovery-code.f",
    "This lockbox already has a recovery code, and replacing it would strand its next keys.",
    hint="Use the code recorded when this lockbox was created.",
)

SHORT_PASSCODE = ErrorCode(
    # The KERI 1.x holder's floor (heti.anchored.interop.keri1), which opens stores other tools
    # made under passcodes they chose. A lockbox's own passcode is MALFORMED_PASSCODE (@58jdqk6c).
    "e.input.range.passcode.f",
    "That passcode is too short to protect a lockbox, so I won't build one around it.",
    detail="A passcode needs at least {floor} characters and yours has {length}, so I won't build "
           "a lockbox around it.",
    args=("floor", "length"),
    hint="This is checked when the lockbox is created, which is the only moment the choice is "
         "still free.",
)

MALFORMED_PASSCODE = ErrorCode(
    # `format`, because what is wrong is the shape, which is public: saying so tells a guesser
    # nothing a wrong passcode would not (@58jdqk6c).
    "e.input.format.passcode.f",
    "That passcode is not in the format heti generates.",
    hint="A passcode is 21 base64 characters, made with new_passcode() (or kli passcode generate) "
         "when the lockbox was created. heti does not take a password or phrase a person chose.",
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

LOCKBOX_BUSY = ErrorCode(
    # A third leaf under `e.state.conflict.lockbox.`, and not LOCKBOX_OPEN with a different
    # hint: that one is about a second *handle*, and the remedy is to share the first. This is
    # about an act that needs the store standing still, and its remedy is the opposite — close
    # the lockbox and then do it.
    "e.state.conflict.lockbox.busy.f",
    "This lockbox is open in this process, and I won't copy a store somebody is writing to.",
    detail="The lockbox at {path} is open in this process. A copy taken while an event is being "
           "written can hold a key history the keystore has no key for, which signs perfectly and "
           "can never rotate again.",
    args=("path",),
    hint="Close the lockbox first. A coherent copy is only possible when nobody is inside it.",
)

LOCKBOX_LOOP = ErrorCode(
    # Under `e.state.conflict.lockbox.` because the conflict is with the lockbox's own receipting,
    # which lives on one event loop at a time. Retryable: it clears when the other loop ends, and
    # nothing was written.
    "e.state.conflict.lockbox.loop.r",
    "This lockbox's witnessed work belongs to another event loop, so I stopped before writing.",
    detail="This lockbox's witness lanes and anchor queues belong to an event loop still running "
           "in another thread. An event written from this one could reach the KEL before its "
           "predecessor reaches toad, and moving the lanes would strand that loop's waiters.",
    hint="Drive one lockbox's witnessed AIDs from one event loop, or retry once that loop has ended.",
)

LOCKBOX_HELD = ErrorCode(
    # The fourth leaf under `e.state.conflict.lockbox.`, and one leaf rather than two even though
    # three acts reach it. LOCKBOX_OPEN and LOCKBOX_BUSY are split because their remedies are
    # opposites — share the handle you have, versus close it and try again. A holder in ANOTHER
    # process has one remedy whatever the caller was attempting, so splitting by act here would
    # mint a distinction nobody could act on differently.
    "e.state.conflict.lockbox.held.f",
    "This lockbox is open in another program on this machine.",
    # Deliberately not "two handles can destroy keys", which is what LOCKBOX_OPEN says and what
    # LMDB's own documentation supports for a single process opening a database twice. Across
    # processes LMDB serializes writers and resists corruption, so the honest claim is the one
    # LMDB makes no promise about: a home is three environments, atomicity is per environment,
    # and heti's per-identifier locks are threading objects (@43f5l56f, @6gd83l6k).
    detail="The lockbox at {path} is held by {holder}. A home is three separate stores and "
           "nothing makes a write to one atomic with a write to another, so two programs working "
           "in one home can leave the keystore holding no key for the key history's current key "
           "— which signs perfectly and can never rotate again.",
    args=("path", "holder"),
    hint="Stop that program, then try again. heti serializes rotations per identifier inside one "
         "process, and that is not a promise it can make across two.",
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

# Children of the leaf above: a filesystem that would take the bytes and still cannot be trusted
# with a memory-mapped store, and one heti could not ask about at all (@50ccwdj4).

REMOTE_FILESYSTEM = ErrorCode(
    "e.env.filesystem.remote.f",
    "That path is on a network filesystem, and a lockbox's store cannot be kept safely on one.",
    detail="{path} is on {kind}. LMDB, which holds a lockbox's keys, forbids network filesystems "
           "because its locking and its syncing do not hold across them, so I won't keep key "
           "material there.",
    args=("path", "kind"),
    hint="Choose a path on a disk attached to this machine. A FUSE filesystem is refused even "
         "when it is local, because from here sshfs and an encrypted overlay look the same.",
)

UNVERIFIED_FILESYSTEM = ErrorCode(
    "e.env.filesystem.unverified.f",
    "I could not find out whether that path is on a local disk, so I won't keep key material "
    "there.",
    detail="I could not tell whether {path} is on a local disk: {cause}.",
    args=("path", "cause"),
    hint="A lockbox's store must not be on a network filesystem, and where I cannot check, I "
         "refuse rather than assume.",
)

UNENFORCEABLE_PERMISSIONS = ErrorCode(
    # `feature`, not `env`: nothing failed to deliver. This platform does not offer the one thing
    # a restore promises, a file only its owner can read, through the call heti makes (@6u09gqsv).
    "e.feature.unsupported.permissions.f",
    "I can't keep a restored lockbox private to you on this platform, so I won't restore one here.",
    detail="Permission bits do not decide who may read a file on this platform ({platform}), so a "
           "restored keystore would be readable by everyone on the machine. Nothing was unpacked.",
    args=("platform",),
    hint="Restore on Linux or macOS, where a restored file keeps the permissions it was archived "
         "with.",
)

PERMISSIONS_NOT_KEPT = ErrorCode(
    # A child of `e.feature.unsupported.permissions.f`: the platform's permission bits do decide
    # access, but the filesystem under the destination accepted a mode and kept another, as Linux
    # FAT does (@6u09gqsv). Final, because asking the same filesystem again keeps nothing either.
    "e.feature.unsupported.permissions.filesystem.f",
    "The disk you chose doesn't keep file permissions, so I won't restore a lockbox there.",
    detail="The filesystem holding {path} did not keep the permissions a restored file was given, "
           "so a restored keystore would be readable by everyone on the machine. Nothing was "
           "restored.",
    args=("path",),
    hint="Restore onto a disk formatted for Linux or macOS, such as ext4, btrfs or APFS. A FAT or "
         "exFAT drive cannot keep a file private to you.",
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
    "This facet was abandoned, so it cannot perform this act.",
    detail="{aid} rotated to an empty next-key commitment at sequence number {sn}. No more "
           "key events are allowed, and Heti refuses signed requests and credentials from it.",
    args=("aid", "sn"),
    hint="The old key can still make a raw signature; use a live facet for new acts.",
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

# --- writing one down with nothing resolved (@93zcwvcs) ---
#
# The address book's third door, and the two things it can refuse. Both are decidable by reading
# the identifier itself — a derivation code says whether the keys can move — which is the
# standard's own boundary for `e.input.`, and is why neither of these ever touches the network.
# They share the parent `e.input.format.contact.` for the reason the witness leaves share theirs:
# a caller that only wants "something is wrong with the identifier I gave you" can match it.
#
# Deliberately NOT under `e.input.format.witness.`. Non-transferability is a property of AIDs
# rather than of witnesses — a person's own throwaway identifier has it too — so a leaf reserved
# for witnesses would be the mistake @93zcwvcs was recorded to prevent.

MALFORMED_CONTACT = ErrorCode(
    "e.input.format.contact.aid.f",
    "That isn't a well-formed identifier, so there is nothing for me to write down.",
    detail="{given} isn't a well-formed AID, so nothing has been written down.",
    args=("given",),
    hint="An address-book entry is made from an identifier. A URL is `add_other`'s to resolve.",
)

TRANSFERABLE_CONTACT = ErrorCode(
    "e.input.format.contact.trans.f",
    "That identifier can rotate its keys, so the identifier alone tells me nothing about it.",
    detail="{aid} is transferable: its authority lives in a key history rather than in the "
           "identifier itself, so an entry made from the identifier alone would be one I could "
           "not check a signature against.",
    args=("aid",),
    hint="Resolve its OOBI instead — that is what establishes a transferable identifier's key "
         "state. Writing one down with nothing resolved is for an identifier that carries its "
         "own key, where there is no key state to learn (@93zcwvcs).",
)

DATA_OOBI = ErrorCode(
    "e.input.format.oobi.data.f",
    "That address serves a document, not an identifier, so there is no key state in it.",
    detail="{oobi} answered with a schema whose SAID is {said}, the value its path names, so it "
           "is a data OOBI rather than an identifier's.",
    args=("oobi", "said"),
    hint="Learn the schema from it with resolve_schema (`schema learn` on screen). An "
         "identifier's OOBI may also name a role, as in /oobi/<aid>/witness, which removes the "
         "ambiguity (@9kvpvtr5).",
)

ROLELESS_OOBI_EMPTY = ErrorCode(
    "e.state.missing.kel.roleless.r",
    "That address established no identifier, and since it names no role it may name a document.",
    detail="{oobi} names no role, and what it answered established nothing for {aid}. keripy "
           "serves an identifier's key history at a role-less /oobi/<aid>, and also hands out "
           "documents at /oobi/<said>, so the path alone cannot say which this is.",
    args=("oobi", "aid"),
    hint="If it names a schema, learn it with resolve_schema (`schema learn` on screen). If it "
         "names an identifier, try again later; an OOBI that also names a role, "
         "/oobi/<aid>/witness/<eid>, removes the ambiguity (@9kvpvtr5).",
)

IDENTIFIER_OOBI = ErrorCode(
    "e.input.format.oobi.aid.f",
    "That address names an identifier and a role, not a document, so it holds no schema.",
    detail="{oobi} has the shape /oobi/<aid>/<role>, which every reading takes as an "
           "identifier's OOBI, so I did not fetch it as a schema.",
    args=("oobi",),
    hint="Resolve an identifier with add_other or learn_witness (`resolve` or `witness` on "
         "screen). A schema's OOBI names its SAID and nothing after it (@9kvpvtr5).",
)

NO_OOBI = ErrorCode(
    "e.state.missing.oobi.f",
    "I hold no address for that identifier, so there is nothing to fetch.",
    detail="I hold no OOBI for {aid}, which was written down rather than resolved. An identifier "
           "is not an address.",
    args=("aid",),
    hint="Resolve an OOBI somebody hands you for it. Retrying without one would ask the same "
         "nowhere twice, and nothing about the entry changes in the meantime.",
)

MALFORMED_SEAL = ErrorCode(
    "e.input.format.seal.f",
    "That is not a seal shape I can anchor, so I stopped before writing anything.",
    detail="{seal} is not a seal KERI defines: a digest seal carries `d`, an event seal carries "
           "`i`, `s` and `d`, a transaction event seal carries `s` and `d`, and a registry seal "
           "carries `rd`, and a nonce seal carries `nd`.",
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

OVERSIZE = ErrorCode(
    # A guard against unbounded allocation rather than an opinion about payloads (@43yrwwmz),
    # which is why the bound is generous and why the disposition is final: a server that sent
    # too much will send too much again, and a file that big will not shrink.
    "e.input.format.oversize.f",
    "That answered with more than I will hold, so I stopped reading and learned nothing.",
    detail="{where} sent more than {cap} bytes, which is the most I will take from one answer.",
    args=("where", "cap"),
    hint="This bound is a guard against a source that answers with an unbounded amount of "
         "data; it sits well above any real key history. If you meant to point at something "
         "this large, it is not something heti can read.",
)

OOBI_UNANSWERED = ErrorCode(
    "e.env.oobi.timeout.r",
    "The OOBI I was given did not answer, so I learned nothing from it.",
    detail="{oobi} did not answer ({cause}), so I learned nothing about who lives there.",
    args=("oobi", "cause"),
    hint="Retryable: an OOBI that is merely unreachable now may answer later, and heti has written "
         "nothing either way.",
)

EGRESS_REFUSED = ErrorCode(
    # A norm the deployment enforces through the policy it handed the lockbox (@7kp370s5), so
    # `rule`, and final: the same URL under the same policy is refused again.
    "e.rule.egress.f",
    "This deployment's egress policy does not permit that address, so I did not contact it.",
    detail="The egress policy refused {url}, so nothing was sent there.",
    args=("url",),
    hint="The policy is the one this lockbox was opened with. If that host should be reachable, "
         "widen the policy and try again.",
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

DELEGATION_FORBIDDEN = ErrorCode(
    "e.state.conflict.delegation-forbidden.f",
    "That delegator forbids delegation, so its seal approves nothing.",
    detail="{delegator} carries the DND trait, and a validator must drop every event it would "
           "delegate. {aid} would look approved here and be established by nobody else.",
    args=("aid", "delegator"),
    hint="DND is fixed at the delegator's inception, so no approval from it can ever count. "
         "Incept again naming a delegator that allows delegation.",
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
    "I don't hold the schema this credential names, so I cannot validate anything against it.",
    detail="No schema with the SAID {said} is in this lockbox. A party that cannot validate a "
           "credential's shape must neither commit to it nor conclude from it.",
    args=("said",),
    hint="Load it first with Lockbox.learn_schema(). An issuer refuses here before anything "
         "anchors; a verifier refuses here before anything is gathered.",
)

MISNAMED_SCHEMA = ErrorCode(
    # Under `e.proof.schema.` with MISFIT_ACDC, and the dot passes @jqffos's IS-A test in the
    # direction that matters: this IS-A schema proof failure — bytes that do not prove to be the
    # schema they were fetched as. It is not a kind of MISFIT_ACDC, which is about a credential;
    # a caller matching the family gets "something about a schema did not prove out", which is
    # exactly what both are.
    "e.proof.schema.said.f",
    "The address I fetched a schema from served a different schema, so I stored nothing.",
    detail="I asked {oobi} for the schema {asked} and it answered with {served}. A pointer that "
           "resolves to something else is the substitution content-addressing exists to catch.",
    args=("asked", "served", "oobi"),
    hint="The bytes that came back address themselves honestly — they are simply not the schema "
         "that was asked for. Fetch that other schema by its own SAID if it is the one wanted.",
)

SCHEMA_DIALECT = ErrorCode(
    # Under MALFORMED_SCHEMA's `e.input.format.schema.`, and the dot passes @jqffos's IS-A test:
    # a schema in the wrong dialect IS-A schema heti cannot use as given. Not a SCHEMA_MISMATCH or
    # a MISFIT_ACDC, which say a credential does not fit; here the credential is never weighed,
    # and the remedy is the schema publisher's (@5ygc8ygm).
    "e.input.format.schema.dialect.f",
    "That schema is not JSON Schema 2020-12, so I won't check a credential against it.",
    detail="The schema {said} declares $schema {dialect}. ACDC 1.0 allows only "
           "\"https://json-schema.org/draft/2020-12/schema\", and the validator, not the schema, "
           "decides which rules a credential is checked by.",
    args=("said", "dialect"),
    hint="Whoever published the schema has to publish it again declaring "
         "https://json-schema.org/draft/2020-12/schema, or declaring no $schema at all. Its SAID "
         "covers $schema, so this one cannot be corrected in place.",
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

# --- the rules section, in either of the two forms it travels in (@6lqnrpkh) ---
#
# Two codes rather than one, because the two doors fail in different directions and a caller can
# act on the difference. A str is a SAID heti was TOLD, and all heti can check is that it is a
# digest at all; a mapping is text heti DERIVES from, and there the check is that the caller's own
# `d` agrees with what the text says. Neither is a SCHEMA_MISMATCH: the schema is satisfied in
# both cases — `"type": "string"` accepts "not a said" — which is exactly why these exist.

MALFORMED_RULES = ErrorCode(
    "e.input.format.rules.f",
    "That rules value is not a SAID, so I won't issue a credential that points at it.",
    detail="A rules section given as text is the SAID of a rule block, and {rules} is not a "
           "digest keripy can read ({cause}).",
    args=("rules", "cause"),
    hint="I can't check what a SAID names — a governing framework lives somewhere I haven't "
         "looked — so checking that it IS one is the whole of what I can do, and the schema "
         "won't do it for me: a schema saying only \"type\": \"string\" accepts anything. Pass "
         "the rules block itself with compact_rules=True and I'll derive the SAID instead.",
)

MISSAIDED_RULES = ErrorCode(
    # Under `e.proof.` with MISNAMED_SCHEMA rather than beside MALFORMED_RULES, and the dot passes
    # @jqffos's IS-A test: this IS-A rules proof failure — a block that does not prove to be the
    # section it names itself — where MALFORMED_RULES is about the shape of an argument.
    "e.proof.rules.said.f",
    "That rules block doesn't address itself, so I stopped rather than quietly relabelling it.",
    detail="The rules block carries {declared} as its own `d`, but its text derives {derived}. "
           "A block whose SAID is not what its contents say means one of the two is not the "
           "document you think you have.",
    args=("declared", "derived"),
    hint="At issuance, leave `d` empty or drop it and I'll fill the slot; supply it and I'll "
         "hold you to it. At verification, ask for the correctly addressed block.",
)

MISSAIDED_ATTRIBUTES = ErrorCode(
    # MISSAIDED_RULES's sibling, one section over, and under `e.proof.` for the same reason: this
    # IS-A attribute-section proof failure — a block that does not prove to be the section it
    # names itself — rather than a complaint about an argument's shape.
    "e.proof.attributes.said.f",
    "That attribute block doesn't address itself, so I stopped rather than quietly relabelling it.",
    detail="The block at {path} carries {declared} as its own `d`, but its contents derive "
           "{derived}. A block whose SAID is not what its contents say means one of the two is "
           "not the credential you think you have.",
    args=("path", "declared", "derived"),
    hint="Supply a `d` derived from the block's most compact form in its own encoding. At "
         "issuance, a schema-declared SAID slot may be left empty for heti to fill; otherwise "
         "remove `d` or supply its correct value. At verification, ask for the correctly "
         "addressed block.",
)

UNDECLARED_ATTRIBUTE_SAID = ErrorCode(
    "e.input.format.nested-said.f",
    "This nested `d` cannot be issued safely under its schema.",
    detail="The object at {path} has a `d` field, but its schema does not declare a credential "
           "block there. The wire compactor would treat that field as a SAID and leave its "
           "application value outside the credential's commitment.",
    args=("path",),
    hint="Use a schema-declared credential block for this field, or rename the application field.",
)

NOTHING_TO_CONCEAL = ErrorCode(
    "e.state.missing.conceal.f",
    "There is nothing at that path to conceal, so I won't hand back a disclosure that hid nothing.",
    detail="The credential {said} carries nothing at {path}. Returning the bytes unchanged would "
           "leave you believing you had withheld something.",
    args=("said", "path"),
    hint="`conceal` names paths into the attribute section — `a` for the whole section, "
         "`a/<label>` for one sub-block. An aggregate credential is reduced by `reveal` instead, "
         "which names wire indices, because an aggregate withholds unless a block is revealed.",
)

ALREADY_REVOKED = ErrorCode(
    "e.state.conflict.revoked.f",
    "That credential is already revoked, and revoking it again would add nothing but noise.",
    detail="The registry {regid} already records {said} as revoked, so the chain gains nothing "
           "from another revocation.",
    args=("regid", "said"),
)

NOT_ISSUED = ErrorCode(
    "e.state.missing.issuance.f",
    "This registry does not currently attest that credential, so there is nothing to revoke.",
    detail="The registry {regid} does not record {said} as issued. A revocation of it here "
           "would attest a state nothing established.",
    args=("regid", "said"),
)

NOT_RETAINED = ErrorCode(
    # `state.missing` rather than a credential-input leaf: the SAID is well-formed and the
    # question is answerable, and what is absent is a row in this facet's own store. Facet-
    # affine by construction, so the AID is part of the answer — another facet in the same
    # lockbox may hold exactly this credential, and that is still not this one's to reach.
    "e.state.missing.credential.f",
    "This identifier keeps no copy of that credential, so there is nothing here to act on.",
    detail="Nothing is retained under {said} for {aid}. Retention is per identifier, so a "
           "credential another one of yours holds is not this one's to answer for.",
    args=("aid", "said"),
    hint="Retention happens where a credential is admitted or issued. If it was forgotten, the "
         "evidence has to be conveyed again by whoever still holds it.",
)

NO_REGISTRY_SALT = ErrorCode(
    "e.state.missing.registry.salt.f",
    "I hold no salt for that registry, so I cannot blind or unblind its state.",
    detail="This lockbox holds no salt for the registry {regid}. A registry's salt is held by the "
           "issuer that incepted it and by the issuee it was handed to, and by nobody else.",
    args=("regid",),
    hint="Act on the registry from the lockbox that issued the credential, or from the issuee's, "
         "after it has admitted the credential and opened its salt (tick 7vhf).",
)

FOREIGN_REGISTRY = ErrorCode(
    # One code for "another facet's" and "never seen here", so the refusal does not tell a caller
    # holding one facet that another facet in this lockbox owns that SAID (@3v6pr7st).
    "e.state.missing.registry.own.f",
    "This identifier did not incept that registry, so it cannot issue into it.",
    detail="{aid} has no registry {regid}. A credential is issued into a registry only by the "
           "identifier that incepted it.",
    args=("aid", "regid"),
    hint="Incept the registry from this identifier with incept_registry() and issue into the "
         "SAID it returns (@0w8jq8p5).",
)

UNSETTLED_REGISTRY = ErrorCode(
    "e.state.missing.registry.anchor.f",
    "That registry's inception was never anchored in its issuer's key history, so it does not "
    "exist yet for anyone else.",
    detail="The registry {regid} is in this lockbox, and no anchor of its inception has settled. "
           "A credential issued into it would rest on an inception no verifier can find.",
    args=("regid",),
    hint="Incept a new registry with incept_registry(); this one cannot be finished from here.",
)

USED_REGISTRY = ErrorCode(
    "e.state.conflict.registry.used.f",
    "That registry already carries a credential, and each registry holds exactly one.",
    detail="The registry {regid} already has an update after its inception, so a credential "
           "issued into it would share a registry with another (@7dcltme4).",
    args=("regid",),
    hint="Incept a fresh registry with incept_registry(), or issue without registry= and heti "
         "incepts one for the credential.",
)

UNSEALABLE_ISSUEE = ErrorCode(
    "e.feature.unsupported.issuee.key.f",
    "I can't hand that issuee its credential's salt, because one of its keys has no form I can "
    "seal to.",
    detail="The issuee's current key {key} is not an Ed25519 key, and a registry's salt is sealed "
           "to each issuee key as an X25519 sealed box, which only an Ed25519 key converts to.",
    args=("key",),
    hint="Issue to an identifier whose current keys are Ed25519. Without the salt the issuee could "
         "not show its credential's standing to anybody (tick 7vhf).",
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

REPLAY_UNFINISHED = ErrorCode(
    "e.state.pending.replay.r",
    "I ran out of time replaying this identifier's key history, so I have not resolved it yet.",
    detail="The deadline passed after I had replayed {replayed} of the {total} messages {oobi} "
           "answered about {aid} that I did not already hold. I kept them, so asking again "
           "replays only the rest.",
    args=("aid", "oobi", "replayed", "total"),
    hint="Retryable: ask again with the same timeout or a longer one. Each attempt replays only "
         "what the one before it did not, so a key history too long for one deadline still "
         "resolves in a few, and nothing reaches the address book until one finishes (@557x8ypw).",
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

# --- verify_acdc: the party-side wrap over the fork's registry verifier (@5j6lwe52) ---
#
# The V-row obligations live in the fork's own exception types; these leaves are heti's
# translation, minted only where a caller's handling genuinely differs. The fork's sentence
# travels as {cause} wherever the leaf gathers several upstream refusals, so nothing the
# verifier established is flattened into "something went wrong".

NOT_AN_ACDC = ErrorCode(
    "e.input.format.acdc.bytes.f",
    "Those bytes don't read as an ACDC I can verify.",
    detail="I could not read an ACDC out of the bytes you handed me: {cause}.",
    args=("cause",),
    hint="verify_acdc takes one ACDC in any serialization SerderACDC parses, genus-pinned or "
         "bare. Registry events and key events are different artifacts with different verbs.",
)

EDGE_BEARING = ErrorCode(
    "e.feature.unsupported.acdc.edges.f",
    "That credential chains to another through an edge I can't accept without checking it.",
    detail="The ACDC {said} carries an edge I will not accept unwalked: {cause}. I resolve no "
           "far node and apply no operator rule, so an edge that constrains the issuer asserts "
           "a delegation I never checked, and surfacing it would bless a graph I never walked.",
    args=("said", "cause"),
    hint="Present the credentials its edges rest on with far= and I will walk the chain. "
         "Without them, an E1E identity edge is accepted and surfaced on the verdict as "
         "`unwalked_edges`, because it constrains the issuee rather than the issuer.",
)

# --- verify_acdc with far nodes presented: the walked chain (@7x58x34w) ---
#
# The operator judgment is the fork's (keri.acdc.edging); these leaves say which part of the
# chain failed. A far node's own refusals are not re-minted here: a far node that is unanchored
# or misbound raises the same code the near credential would, naming the far node.

AS_OF_MISSING = ErrorCode(
    "e.input.missing.asof.f",
    "I have no registry position at which to judge that credential.",
    detail="The chain rule gave me no position for credential {said}, so I cannot judge it.",
    args=("said",),
    hint="Give the rule a position for every registry-backed link it judges.",
)

AS_OF_BEYOND_EVIDENCE = ErrorCode(
    "e.input.missing.evidence.asof.f",
    "The presented registry evidence does not reach that position.",
    detail="Position {position} for credential {said} is not in the presented registry "
           "evidence, whose head sequence number is {head}.",
    args=("position", "said", "head"),
    hint="Present the TEL through that position. A TEL cut short cannot stand in for one "
         "that reaches it.",
)

AS_OF_UNBOUND = ErrorCode(
    "e.input.format.asof.position.f",
    "A sequence number cannot position a credential that does not name its registry.",
    detail="Credential {said} carries no rd, so position {position} would name a slot in "
           "whichever registry was presented rather than in the one you recorded.",
    args=("said", "position"),
    hint="Position it by the TEL event's SAID, which belongs to exactly one registry. "
         "verdict.as_of already records SAIDs.",
)

AS_OF_UNNEEDED = ErrorCode(
    "e.input.format.asof.unneeded.f",
    "You supplied a registry position for a credential this verification never judged.",
    detail="The position for credential {said} is unneeded because this verification never "
           "judged its registry standing.",
    args=("said",),
    hint="Give positions only for the near credential and reached registry-backed far nodes.",
)

TOO_MANY_AS_OF = ErrorCode(
    "e.input.range.asof.f",
    "You supplied more registry positions than one chain can use.",
    detail="You supplied {count} positions, and I accept at most {limit} for one chain.",
    args=("count", "limit"),
    hint="Supply one position for each registry-backed credential this verification reaches.",
)

TOO_MANY_FAR_NODES = ErrorCode(
    "e.input.range.farnodes.f",
    "You handed me more far nodes than I will verify for one credential.",
    detail="You presented {count} far nodes and I verify at most {limit}. Each one costs a "
           "key-history gather and a registry check, so the bound is set before any is read.",
    args=("count", "limit"),
    hint="Present only the credentials this one's edges actually rest on.",
)

ACDC_OVERSIZE = ErrorCode(
    "e.input.range.acdc.oversize.f",
    "The credential you handed me, or its registry evidence, is larger than I will read.",
    detail="The {part} is {size} bytes, and I read at most {limit} bytes of it. The bound is "
           "checked before anything is parsed.",
    args=("part", "size", "limit"),
    hint="A credential is a few kilobytes. Present the credential and its registry chain "
         "themselves, not a stream that carries more than they do.",
)

FAR_NODE_OVERSIZE = ErrorCode(
    "e.input.range.farnode.oversize.f",
    "One of the far nodes you handed me is larger than I will read.",
    detail="The {part} of far node {index} is {size} bytes, and I read at most {limit} bytes "
           "of a far node's {part}. The bound is checked on every far node before any is "
           "parsed, so a bundle of oversized ones costs nothing to refuse.",
    args=("index", "part", "size", "limit"),
    hint="A real credential is a few kilobytes, and a registry chain grows only with its acts. "
         "Present the far node itself, "
         "not a stream that carries more than it.",
)

ISSUANCE_OVERSIZE = ErrorCode(
    "e.input.range.issuance.f",
    "The content you asked me to build a credential from is larger than I will build.",
    detail="The issuance exceeds {limit} {measure}, the most I will build into one credential, "
           "and the count crossed it in `{section}`. I measure before I build anything, so "
           "nothing was written.",
    args=("section", "measure", "limit"),
    hint="A credential is a few kilobytes and a few levels deep. Carry a large payload, such as "
         "an image or a document, as a digest the credential names rather than as the payload.",
)

FAR_NODE_UNNEEDED = ErrorCode(
    "e.input.format.farnode.unneeded.f",
    "You presented a far node the credential does not rest on, so I refuse the bundle.",
    detail="The far node {far} was presented with {said}, and {cause}.",
    args=("said", "far", "cause"),
    hint="Present each credential the edges reach, once. Evidence nobody asked for is either "
         "a mistake or a probe, and I will not guess which.",
)

FAR_NODE_MISSING = ErrorCode(
    "e.input.missing.evidence.farnode.f",
    "That credential rests on another you did not present, so I cannot judge its edges.",
    detail="The ACDC {said} has an edge whose far node was not presented: {missing}. An edge "
           "is a claim about that credential, and I will not accept the claim without it.",
    args=("said", "missing"),
    hint="Present the far node with its registry evidence, as (acdc, tel), alongside the "
         "others. A far node's own edges need their far nodes too.",
)

FAR_NODE_REVOKED = ErrorCode(
    "e.state.conflict.acdc.revoked.farnode.f",
    "That credential rests on one that has been revoked, so I refuse it.",
    detail="The ACDC {said} rests through an edge on {far}, which the registry {regid} records "
           "as revoked at the position it was judged at.",
    args=("said", "far", "regid"),
    hint="The credential itself may be unrevoked; what it depends on is not. Only the far "
         "node's issuer issuing again could change this.",
)

EDGE_UNSATISFIED = ErrorCode(
    "e.proof.chain.edge.f",
    "An edge in that credential's chain does not hold, so I refuse it.",
    detail="The ACDC {said} does not satisfy its edges: {cause}.",
    args=("said", "cause"),
    hint="The far nodes were read and judged; the relation the edge's operator or schema pin "
         "demands is not there. Presenting the same evidence again will not change it.",
)

FAR_NODE_INDETERMINATE = ErrorCode(
    # Refused before the lattice, never inside it: a far node whose standing is not
    # established has not verified, and an OR must not carry a group past it (@7x58x34w,
    # Copilot on bakobo/heti#12). A missing anchor is the retryable UNANCHORED instead.
    "e.state.missing.farnode.standing.f",
    "A credential in that chain has a registry that does not establish its standing.",
    detail="The far node {far} verifies against its registry {regid}, but the judged position "
           "does not establish its standing: {cause}.",
    args=("far", "regid", "cause"),
    hint="Only issued stands and only revoked refuses. A position that states nothing, or states "
         "something else, is evidence heti cannot read as either, and more of the same "
         "evidence will not change it.",
)

DELEGATION_PENDING = ErrorCode(
    "e.state.pending.approval.edge.r",
    "That credential's chain rests on a delegation whose approval I have not seen yet.",
    detail="The ACDC {said} has a DI2I edge that holds only if its issuer is delegated from the "
           "far credential's issuee, and the delegator's seal approving that delegation is not "
           "in the key histories I hold: {cause}.",
    args=("said", "cause"),
    hint="Retryable: a delegated identifier names its delegator in its own inception, but only "
         "the delegator's anchoring seal says the delegator agreed. Verify again once that "
         "approval has been made and its key event has reached me.",
)

EDGE_UNDECIDABLE = ErrorCode(
    "e.feature.unsupported.acdc.edges.operator.f",
    "That credential's chain uses a rule I cannot evaluate, so I won't pretend it holds.",
    detail="The ACDC {said} has an edge I could not decide: {cause}.",
    args=("said", "cause"),
    hint="An operator nobody reduces, or an edge withheld as a SAID, leaves the edge "
         "undecided, and undecided is not accepted.",
)

FAR_ISSUEE_UNDISCLOSED = ErrorCode(
    "e.input.missing.issuee.farnode.f",
    "That credential's chain rests on one whose issuee is hidden, so I cannot tell which rule "
    "its edge applies.",
    detail="The ACDC {said} has an edge with no operator to {far}, which was presented with its "
           "{where} concealed. With no operator, the edge demands I2I if that credential names an "
           "issuee and NI2I if it names none, and from these bytes I cannot tell which.",
    args=("said", "far", "where"),
    hint="Present the far node with its issuee disclosed: the attribute section expanded, or an "
         "aggregate's element 1 revealed (@48sfwh2p).",
)

EDGE_MALFORMED = ErrorCode(
    "e.input.format.acdc.edges.f",
    "That credential's edge section is not shaped like one, so I refuse it.",
    detail="The ACDC {said} has an edge section I cannot read: {cause}.",
    args=("said", "cause"),
    hint="A malformed shape is refused whatever the operators around it would have said.",
)

MISFIT_ACDC = ErrorCode(
    "e.proof.schema.f",
    "The credential does not validate against the schema it names, so I refuse it.",
    detail="The ACDC fails validation against its own schema {said}: {cause}.",
    args=("said", "cause"),
    hint="The schema is part of what the issuer committed to, so a misfit is evidence about "
         "the artifact, not a formatting nit.",
)

MISAGGREGATED = ErrorCode(
    # A fourth leaf beside schema, binding and anchor, and an IS-A by the same test: what
    # failed is a proof the credential offers about itself. Minted because keripy does not
    # make this check and heti cannot inherit it (~26iw, measured 2026-08-28) — an expanded
    # aggregate whose A[0] is a lie parses cleanly, and the ACDC's SAID is byte-identical to
    # the honest one, because the SAID commits to the aggregate's CONTENTS and not to the
    # label presented for them.
    "e.proof.aggregate.f",
    "The credential's aggregate does not derive the identifier it claims, so I refuse it.",
    detail="The ACDC {said} presents an aggregate identified as {declared}, but the blocks it "
           "discloses aggregate to {derived}. The credential's own SAID does not cover that "
           "label, so nothing else would have caught it.",
    args=("said", "declared", "derived"),
    hint="This is the disclosed form disagreeing with itself. Ask whoever presented it for the "
         "credential again.",
)

MISBOUND = ErrorCode(
    "e.proof.binding.f",
    "The registry evidence does not bind the credential you presented, so I refuse the "
    "substitution.",
    detail="A binding equality failed: {cause}.",
    args=("cause",),
    hint="v2 ACDCs are unsigned; the anchored td and the ACDC's rd are the issuer's only "
         "commitments to the credential, and evidence that fails them proves a different "
         "credential's state, not this one's.",
)

PRESENTATION_REGISTRY_MISMATCH = ErrorCode(
    "e.proof.binding.presentation-registry.f",
    "The presentation registry disagrees with an identity source, so I refuse the presentation.",
    detail="The identity source {far} names {found} in a.rd, while the presentation names "
           "{expected} in rd. Those registry names must agree.",
    args=("far", "found", "expected"),
    hint="Present Core and, for a county presentation, Residence with an expanded a.rd naming "
         "the same registry as the holder's presentation.",
)

UNSUPPORTED_SEDI_PROFILE = ErrorCode(
    "e.feature.unsupported.sedi-profile.f",
    "That schema claims a SEDI profile I have not reviewed, so I cannot use its profile fields.",
    detail="Schema {said} declares {profile} version {version}, but this verifier has no pin "
           "for that schema and version.",
    args=("said", "profile", "version"),
    hint="Use a pinned SEDI schema, or add a reviewed revision to the verifier's allowlist.",
)

SEDI_AGE_UNBOUND = ErrorCode(
    "e.proof.binding.sedi-age-identity.f",
    "That age credential does not bind itself to a Core identity, so I refuse it.",
    detail="Age credential {said} does not bind its holder to a SEDI Core: {cause}.",
    args=("said", "cause"),
    hint="Present an acg Age whose expanded coreIdentity edge names Sam Smith's Core schema "
         "with E1E among its operators (@3njsju7c).",
)

SEDI_GUARDIANS_UNBOUND = ErrorCode(
    "e.proof.binding.sedi-guardians.f",
    "That Core's guardians group does not name guardianships the way SEDI does, so I refuse it.",
    detail="Core {said} carries a guardians group I cannot treat as guardianship: {cause}.",
    args=("said", "cause"),
    hint="Group up to four guardianship edges, first to fourth, under AND or OR, each naming the "
         "SEDI guardianship schema with NI2I (@4xtrpk5s).",
)

WARD_ISSUEE_MISMATCH = ErrorCode(
    "e.proof.binding.ward-issuee.f",
    "A guardianship this Core's guardians group names does not name the Core's issuee as its "
    "ward, so I refuse the graph.",
    detail="The ward's Core {core} names {expected} as issuee, while the guardianship names {found} "
           "in a.ward. Those must be the same ward.",
    args=("core", "found", "expected"),
    hint="Disclose the guardianship's ward, and use a Core issued to that AID whose guardians "
         "group names the guardianship.",
)

WARD_AUTHORITY_MISMATCH = ErrorCode(
    "e.proof.binding.ward-authority.f",
    "The ward authorization rests on a guardianship its ward's Core does not name, so I refuse "
    "the graph.",
    detail="Ward AuthZ {authorization} names Guardian {named}, while the ward's Core {core} names "
           "{linked} in its guardians group. One authorization must rest on a guardianship the "
           "ward's Core names.",
    args=("authorization", "named", "core", "linked"),
    hint="Issue the authorization against the live guardianship named by the ward's Core.",
)

WARD_GUARDIANSHIP_UNDATED = ErrorCode(
    "e.proof.binding.ward-dates.f",
    "The guardianship a ward authorization rests on does not disclose readable dates, so I "
    "cannot hand back when it holds, and I refuse the graph.",
    detail="Guardianship {guardian} withholds {missing}, or gives it as something other than an "
           "RFC 3339 date-time with an offset. Sam Smith's guardianship is in force "
           "only between its issuedDate and its expirationDate, and the caller must be able to "
           "judge an act against them.",
    args=("guardian", "missing"),
    hint="Present the guardianship with its issuedDate block, and its expirationDate block if it "
         "has one, disclosed.",
)

MISANCHORED = ErrorCode(
    "e.proof.anchor.f",
    "The only seal for that artifact sits in somebody else's key history, and an endorsement "
    "is not a commitment.",
    detail="The anchor check failed: {cause}.",
    args=("cause",),
    hint="Only a seal in the issuer's own KEL commits the issuer. Anyone can seal somebody "
         "else's SAID into their own history, and it proves nothing about the issuer.",
)

UNANCHORED = ErrorCode(
    "e.state.pending.anchor.r",
    "Nothing in the issuer's key history anchors that artifact yet, so I can establish "
    "nothing about it.",
    detail="No anchoring seal for {said} appears in the issuer's KEL as I hold it. The anchor "
           "may still be in flight, so this establishes nothing rather than refusing.",
    args=("said",),
    hint="Retryable: gather again once the issuer's witnesses have the anchoring event, or "
         "once the anchor has actually been written.",
)

REGISTRY_WITHHELD = ErrorCode(
    "e.input.missing.evidence.registry.f",
    "The issuer's key history anchors registry updates that were not presented, so I cannot "
    "say where that credential stands now.",
    detail="The issuer's KEL seals {count} event(s) of registry {regid} that are not in the "
           "presented evidence for {said}, the first being {event}. Any of them could be a "
           "revocation, so the presented head is not the current state.",
    args=("said", "regid", "count", "event"),
    hint="Present the registry's whole chain as it stands now, or judge the credential as of a "
         "recorded position with as_of (@3rgwvpsj).",
)

REGISTRY_SEALS_UNTIED = ErrorCode(
    "e.input.missing.evidence.registry.seal.f",
    "The issuer anchors that registry's events without naming the registry, so I cannot tell "
    "whether any of its updates were withheld.",
    detail="Event {event} of registry {regid}, presented for {said}, is anchored in the issuer's "
           "KEL by a seal that does not name the registry. A revocation anchored the same way "
           "would be invisible to me, so the presented head cannot stand for the current state.",
    args=("said", "regid", "event"),
    hint="Judge the credential as of a recorded position with as_of, or have the issuer anchor "
         "registry events as {i, s, d} event seals (@3rgwvpsj).",
)

ANCHOR_SUPERSEDED = ErrorCode(
    "e.state.conflict.anchor.superseded.f",
    "The issuer's recovery superseded the key event that anchored that artifact.",
    detail="The seal for {said} on event {event} appears in the issuer's superseded key "
           "event {kel} at sequence number {sn}, but not in its current key history.",
    args=("said", "event", "sn", "kel"),
    hint="KERI never reinstates a superseded key event, so retrying cannot help. Only the "
         "issuer anchoring the same event again in its current key history could restore it.",
)

STALE_OBSERVATION = ErrorCode(
    "e.state.pending.observation.r",
    "My view of a key history is older than the bound you set, so I won't conclude from it.",
    detail="I last observed {aid}'s key history {age} seconds ago, your recency bound is "
           "{recency} seconds, and its witnesses gave me nothing fresher just now.",
    args=("aid", "age", "recency"),
    hint="Retryable: a fresh gather clears this the moment a witness answers. The bound is "
         "yours to widen if evidence this old is acceptable to your policy.",
)

ACDC_REVOKED = ErrorCode(
    "e.state.conflict.acdc.revoked.f",
    "That credential has been revoked, so I refuse it rather than describe it.",
    detail="The registry {regid} records {said} as revoked at its verified head. A revoked "
           "credential is a refusal, never a warning.",
    args=("said", "regid"),
    hint="More evidence cannot un-revoke a credential; only its issuer issuing again could.",
)

ISSUANCE_NOT_ISSUED = ErrorCode(
    "e.state.conflict.acdc.unissued.f",
    "That credential's registry does not show it issued, so I will not acknowledge it as an "
    "issuance.",
    detail="The issuer granted {said} to this identifier, its issuee, and the registry {regid} "
           "records it as {state}. An admit of an issuance needs it issued; keripy's own admit "
           "makes the same check (@2m3mrq04).",
    args=("said", "regid", "state"),
    hint="If the issuer issues it, admit a grant that carries the registry as it then stands.",
)

DIRECT_REGISTRY_CONFLICT = ErrorCode(
    "e.state.conflict.attestation.f",
    "That credential is attested two different ways at once, and I won't choose between them.",
    detail="The ACDC {said} has both a direct seal in its issuer's KEL and registry evidence "
           "({regid}) presented for it. Two attestation paths for one credential is duplicity "
           "one level up.",
    args=("said", "regid"),
)

DIRECT_REGISTRY_ADMITTED = ErrorCode(
    "e.proof.credential.registry.f",
    "That credential could have named a registry and did not, so a direct seal does not commit it.",
    detail="The ACDC {said} stands on no registry, but its schema {schema} "
           "does not forbid rd: its top level lists rd, or does not close with "
           "additionalProperties false. Only a credential whose schema forbids rd is issued "
           "directly, so an issuer cannot put a revocable credential beyond revocation by "
           "leaving its registry out.",
    args=("said", "schema"),
    hint="Issue it through a registry and present that registry's evidence with it, or issue it "
         "under a schema whose top level lists no rd and closes with additionalProperties false.",
)

DIRECT_SEAL_SHAPE = ErrorCode(
    "e.proof.anchor.shape.f",
    "The issuer's key history names that credential only in a seal of the wrong shape, so it "
    "does not commit it.",
    detail="The issuer's KEL names {said} only as {shape}. A directly issued credential is "
           "committed by the digest seal {{d}} of its SAID and by no other shape.",
    args=("said", "shape"),
    hint="Only the issuer can fix this, by anchoring the digest seal {d} of the credential's "
         "SAID in its own key history.",
)

REGISTRY_CONFLICT = ErrorCode(
    "e.state.conflict.registry.f",
    "The registry evidence conflicts with itself, so no state can be established from it.",
    detail="The registry evidence is duplicitous: {cause}.",
    args=("cause",),
    hint="Two anchored events at one place, or two registries committing one credential with "
         "disagreeing states, are findings about the issuer; more evidence cannot reconcile "
         "them.",
)

MALFORMED_REGISTRY = ErrorCode(
    "e.input.format.registry.f",
    "The registry evidence does not verify, and reading it further would not help.",
    detail="The presented registry evidence was refused: {cause}.",
    args=("cause",),
    hint="The cause is the verifier core's own sentence. A merely missing anchor is a "
         "different, retryable condition (e.state.pending.anchor.r); this one is permanent.",
)

UNVERIFIED_BLIND = ErrorCode(
    "e.proof.blind.f",
    "The disclosed registry state does not verify, so I cannot judge the credential.",
    detail="The blinded registry head cannot establish a state: {cause}.",
    args=("cause",),
    hint="Present the blinded state block that reproduces the registry head's commitment.",
)

MISSING_BLINDER = ErrorCode(
    "e.input.missing.blinder.f",
    "The blinded registry needs its disclosed state before I can judge the credential.",
    hint="Ask the holder for a grant, which carries the disclosures, or supply them with "
         "verify_acdc(blinders=) or admit(blinders=).",
)

BLINDER_OVERSIZE = ErrorCode(
    "e.input.range.blinder.f",
    "The disclosed blinded state is too large to inspect.",
    detail="The disclosed blinded state has {size} bytes; the limit is {limit}.",
    args=("size", "limit"),
)

# --- backup and restore: one encrypted archive (@0sp4ygs0) ---
#
# The archive protects exactly what the lockbox protects, so the refusals are shaped like the
# lockbox's own. A secret that does not open an archive is one leaf whatever is wrong with it,
# for BAD_PASSCODE's reason unchanged; a secret below the floor is refused at the moment the
# archive is written, which is the one moment the choice is still free.

MALFORMED_SECRET = ErrorCode(
    "e.input.format.secret.f",
    "That secret is not in the format heti generates, so I won't key an archive with it.",
    hint="The archive holds everything the lockbox holds, so its secret is held to the passcode's "
         "format: make one with new_passcode(), or leave the secret out to use the lockbox's own "
         "passcode.",
)

BAD_SECRET = ErrorCode(
    "e.id.invalid.secret.f",
    "That secret doesn't open this archive.",
    hint="I won't say whether it was wrong, empty or too short — that would tell someone guessing "
         "which half of the guess to keep. An archive is keyed by the lockbox's passcode unless "
         "somebody chose otherwise when it was made.",
)

ARCHIVE_EXISTS = ErrorCode(
    "e.state.conflict.archive.f",
    "Something is already at that path, and I won't write over a backup nobody asked me to.",
    detail="There is already a file at {path}. What is in it may be the only copy of a lockbox "
           "somebody still needs.",
    args=("path",),
    hint="Name a path that is free, or say force to write over that one deliberately.",
)

MALFORMED_ARCHIVE = ErrorCode(
    "e.input.format.archive.f",
    "That file is not an archive I can read, so I restored nothing.",
    detail="I could not read the archive: {cause}.",
    args=("cause",),
    hint="A truncated download and a file that was never an archive look the same from here. "
         "Check the file is the whole one, and that it is the file you meant.",
)

FOREIGN_ARCHIVE = ErrorCode(
    # Under the same family as MALFORMED_ARCHIVE and a leaf of its own, because the two are
    # different mistakes with different remedies: one is a damaged file, and this one is a
    # perfectly good file that belongs to some other program.
    "e.input.format.archive.foreign.f",
    "That is an archive, and it is not a heti lockbox backup.",
    detail="The archive opened and is not one of heti's: {cause}.",
    args=("cause",),
    hint="Every heti backup carries a manifest saying so, and this one does not. Check that the "
         "path names the archive `back_up` wrote rather than another zip file.",
)

UNSUPPORTED_BACKUP = ErrorCode(
    "e.feature.unsupported.archive.f",
    "That backup was written in a format this build of heti does not restore.",
    detail="The archive says it is a heti backup of version {version}, and this build restores "
           "version {supported}. Guessing at the difference is not a thing to do with the only "
           "copy of somebody's keys.",
    args=("version", "supported"),
    hint="A newer archive needs a newer heti. The archive is untouched, so nothing is lost by "
         "the refusal.",
)

# --- the IPEX ceremony: grant, admit, spurn (@8ht325vx, @6me0wc5r) ---

GRANT_OVERSIZE = ErrorCode(
    "e.input.range.grant.oversize.f",
    "That grant is larger than I will read.",
    detail="The grant is {size} bytes, and I read at most {limit} bytes before parsing it.",
    args=("size", "limit"),
    hint="Convey one credential and its bounded far evidence in one grant.",
)

GRANT_BODY_OVERSIZE = ErrorCode(
    "e.input.range.grant.body.oversize.f",
    "That grant's exchange would be larger than one KERI message can be.",
    detail="Its exchange body would be about {size} bytes, and a KERI message carries at most "
           "{limit}.",
    args=("size", "limit"),
    hint="The body holds the message and one SAID per registry event conveyed, so a shorter "
         "message is the usual remedy; a credential from a very busy registry may not fit "
         "beside a long one.",
)

EXCHANGE_OVERSIZE = ErrorCode(
    "e.input.range.exchange.oversize.f",
    "That exchange would be larger than I will build.",
    detail="It comes to {size} bytes with its nested messages, and I build at most {limit}, the "
           "most any heti fetch door accepts.",
    args=("size", "limit"),
    hint="Carry fewer or smaller nested messages, and send the rest in another exchange.",
)

EXCHANGE_BODY_OVERSIZE = ErrorCode(
    "e.input.range.exchange.body.oversize.f",
    "That exchange's body would be larger than one KERI message can be.",
    detail="Its body would be about {size} bytes, and a KERI message carries at most {limit}.",
    args=("size", "limit"),
    hint="The route, the recipient and the attributes are the body; shorten the attributes, or "
         "move what can travel as a nested message out of them.",
)

MALFORMED_NEST = ErrorCode(
    "e.input.format.exchange.nest.f",
    "A message you asked me to nest is not one I can carry, so I signed nothing.",
    detail="Nested message {index} could not be read as a KERI or ACDC message: {cause}.",
    args=("index", "cause"),
    hint="Pass each nest as the bytes of one message with its attachments, the way a heti verb "
         "returned it or a peer sent it.",
)

MALFORMED_GRANT = ErrorCode(
    "e.input.format.grant.f",
    "That is not an IPEX grant I can act on, so I stopped before judging anything.",
    detail="I could not accept the grant: {cause}.",
    args=("cause",),
    hint="A grant is one signed /ipex/grant exchange whose a section names the credential under "
         "`o`, as a one-item list, and its whole registry chain under `tel`, each named artifact "
         "riding as a nested "
         "substream with a matching SAID. This refusal is about the envelope; nothing inside it "
         "was judged.",
)

NEGOTIATION_DEFERRED = ErrorCode(
    "e.feature.unsupported.ipex.f",
    "That is an IPEX negotiation verb, which I don't speak yet.",
    detail="The exchange is an IPEX {verb}, and the negotiation verbs — apply, offer, agree — "
           "are deferred until a consumer actually negotiates disclosure (tick 3fyx).",
    args=("verb",),
    hint="heti speaks grant, admit and spurn: issuance and direct presentation. Refusing the "
         "rest by name is deliberate, so the deferral reads as a decision rather than a bug.",
)

STRANGER_PRESENTER = ErrorCode(
    "e.proof.presenter.f",
    "That credential names an issuee, and the party presenting it is neither the issuee nor "
    "the issuer.",
    detail="The grant was signed by {presenter}, but the credential confers on {issuee} and "
           "was issued by {issuer}. A targeted credential presented by anybody else is the "
           "substitution this check exists to refuse.",
    args=("presenter", "issuee", "issuer"),
    hint="Verifying the bytes alone would still succeed — that is what makes a stolen "
         "credential dangerous. Presenter-binding is exactly what the IPEX path adds "
         "(@8sgnrd8g), so it refuses here rather than describing.",
)

ISSUEE_UNDISCLOSED = ErrorCode(
    "e.input.missing.issuee.f",
    "That credential hides whether it names an issuee, so I cannot tell who may present it.",
    detail="The grant presents {said} with its {where} concealed, which is where an issuee would "
           "be named. A credential that names nobody and one whose issuee was withheld read the "
           "same from here, and only the first may be presented by anybody.",
    args=("said", "where"),
    hint="Present the credential with its issuee disclosed: the attribute section expanded, or "
         "an aggregate's element 1 revealed, as heti's disclose always does (@2zj4n54h).",
)

# --- the group ceremony: propose, review, join, assemble (@7eqlgph8, @8se38kck, @0zv3wt9w) ---
#
# Two of these refuse things keripy accepts. That is not heti second-guessing the fork: a nested
# threshold and a duplicate member both derive a perfectly good identifier, and both are ways of
# writing a configuration nobody meant into an event that cannot be rotated out of.

NESTED_THRESHOLD = ErrorCode(
    "e.feature.unsupported.threshold.nested.f",
    "That signing threshold has clauses inside clauses, and I don't build groups from those.",
    detail="The threshold {threshold} is a nested list of clauses. A heti group's threshold is "
           "m-of-n or a flat list of weights, and nothing else.",
    args=("threshold",),
    hint="keripy would accept this and derive an identifier from it, so the refusal is mine. Flat "
         "weights are supported and are what a real vLEI group config uses: [\"1/2\", \"1/2\"] is "
         "a two-of-two written as weights.",
)

UNKNOWN_ALGORITHM = ErrorCode(
    "e.input.format.algorithm.f",
    "That is not a signing algorithm I can mint with.",
    detail="I do not know the signing algorithm {algorithm}. The ones I mint are: {known}.",
    args=("algorithm", "known"),
    hint="An algorithm is stated at mint and cannot be rotated away from, so an unrecognised one "
         "is refused rather than quietly replaced with the default — a facet signing with an "
         "algorithm nobody chose is the whole hazard the knob exists to avoid (@xln7d5dw).",
)

DUPLICATE_MEMBER = ErrorCode(
    "e.input.format.member.dup.f",
    "You named the same member more than once, and I won't count one key-holder twice.",
    detail="The member {aid} appears more than once. Counted twice it would meet a threshold one "
           "key-holder cannot meet alone.",
    args=("aid",),
    hint="keripy derives an identifier for a roster like this without complaining, so the refusal "
         "is mine.",
)

NOT_IN_ROSTER = ErrorCode(
    "e.input.format.member.absent.f",
    "That roster doesn't name this identifier, so there is nothing here for it to sign.",
    detail="{aid} is not among the members {roster}. A member absent from the roster contributed "
           "no key to the group, so there is no index for its signature to occupy.",
    args=("aid", "roster"),
    hint="`members` is every member INCLUDING this one. Adding you silently would make the "
         "identifier depend on which member typed the command, which is the fork sorting the "
         "roster exists to close.",
)

MULTI_KEY_MEMBER = ErrorCode(
    "e.input.format.member.keys.f",
    "One of the members you named has more than one signing key, so it cannot contribute one.",
    detail="The member {aid} has {count} current signing keys. A group takes exactly one key from "
           "each member, so an identifier holding several has no single key to give.",
    args=("aid", "count"),
    hint="This is what refuses a group inside a group. Name one of that group's own members "
         "instead, or a single-signature identifier.",
)

BAD_SITH = ErrorCode(
    "e.input.range.sith.f",
    "That signing threshold cannot be met by the members you named.",
    detail="A threshold of {sith} cannot be met by {count} members.",
    args=("sith", "count"),
    hint="A group that can never sign can never rotate out of it either, and the threshold goes "
         "into the inception event permanently. With weights, name exactly one per member.",
)

MALFORMED_PROPOSAL = ErrorCode(
    "e.input.format.proposal.f",
    "That isn't a group proposal I can read, so I stopped before deriving anything.",
    detail="I could not read a group proposal out of the bytes you handed me ({cause}).",
    args=("cause",),
    hint="A proposal is what propose_group() and join_group() both produce: keripy's own "
         "/multisig/icp exchange message, endorsed by the member who signed that copy and "
         "carrying the inception event with its attachments, genus-pinned.",
)

WRONG_GROUP = ErrorCode(
    "e.state.conflict.gid.f",
    "That signature is for a different group, so I won't fold it into this one.",
    detail="The signature names the group {named} and this ceremony is about {gid}. Folding it in "
           "would put a member's endorsement of one configuration onto another one.",
    args=("gid", "named"),
)

MEMBER_MOVED = ErrorCode(
    "e.state.conflict.member.moved.f",
    "A member's keys have moved since this configuration was made, so it derives nothing now.",
    detail="{aid} committed the key {pinned} to this configuration and its current key is "
           "{current}. The identifier is derived from the members' keys, so everyone holding this "
           "configuration would now derive a different one.",
    args=("aid", "pinned", "current"),
    hint="Nothing repairs a configuration already in circulation — propose the group again. The "
         "symptom otherwise is a signature that verifies against an event nobody can name, which "
         "is why this is refused where it can still be acted on.",
)

PENDING_SIGNATURES = ErrorCode(
    "e.state.pending.signatures.r",
    "This group hasn't collected enough signatures yet, so it has no key state to answer from.",
    detail="{aid}'s inception is still in escrow rather than in a key history: the members' "
           "signatures have not met the threshold their configuration set.",
    args=("aid",),
    hint="Retryable, and the remedy is somebody else's act: collect the other members' join "
         "artifacts and assemble again. A proposed group having an identifier and no key state is "
         "a real state rather than an error — existing and having key state are different "
         "questions.",
)

# --- the same ceremony over a rotation (@7eqlgph8) ---
#
# A rotation needs refusals an inception does not, and the reason is one fact: a rotation does not
# change the identifier. An inception that derives differently derives a DIFFERENT AID and says so
# loudly; a rotation that derives differently keeps the AID and merely scatters signatures across
# two events nobody named.

MEMBERS_NOT_ROTATED = ErrorCode(
    "e.state.pending.member-keys.r",
    "This group's members haven't rotated their own identifiers yet, so it cannot rotate.",
    detail="A group's new keys are its members' CURRENT keys, and {gid} committed to its members' "
           "NEXT keys, so it cannot rotate until enough of them have rotated their own "
           "identifiers. Members still offering the key they contributed before: {count}, the "
           "first being {lagging}.",
    args=("gid", "count", "lagging"),
    hint="Retryable, and the remedy is each named member calling rotate() on its own facet, and "
         "the others refreshing that contact so they can see it. keripy accepts a rotation like "
         "this without a word and leaves it in escrow forever, so the refusal is mine.",
)

CANNOT_EJECT = ErrorCode(
    "e.state.conflict.ejection.f",
    "That rotation leaves out a member this group's rotation threshold cannot spare.",
    detail="Leaving {count} member(s) out of {gid}'s new roster leaves their prior-next "
           "commitments unexposed, and what remains cannot satisfy the rotation threshold the "
           "group committed to. The first of them is {absent}.",
    args=("gid", "count", "absent"),
    hint="Propose a DEPARTURE instead: name them in `departing`, and their key is exposed at "
         "weight zero so their own commitment counts toward the rotation while they hold no "
         "signing authority. That takes one rotation and their signature. Ejecting them without "
         "it takes two — a unanimous rotation that lowers the next threshold first.",
)

NOT_A_MEMBER = ErrorCode(
    "e.input.format.member.leaver.f",
    "You named somebody as departing who holds no rotation authority here to give up.",
    detail="{aid} is not among {gid}'s rotation members, so it has no prior-next commitment to "
           "expose and nothing to depart from.",
    args=("gid", "aid"),
    hint="Departure is a member leaving. Somebody who was never here, or who has already left, "
         "cannot leave again — and a member who only ever held signing authority is removed by "
         "leaving them out rather than by departing.",
)

NOBODY_REMAINS = ErrorCode(
    "e.input.range.roster.f",
    "That would leave the group with nobody holding rotation authority, which abandons it.",
    detail="Every one of {gid}'s members is named as departing, so the new next key list would be "
           "empty. An empty next commitment means the identifier is abandoned and no further key "
           "events are ever allowed in its log.",
    args=("gid",),
    hint="Abandonment is a one-way door with no undo anywhere in the protocol, so it is its own "
         "verb rather than something you can reach by getting a roster wrong. Leave at least one "
         "member holding rotation authority.",
)

CONTRADICTORY_DEPARTURE = ErrorCode(
    "e.input.format.member.leaving.f",
    "You named the same member as both departing and staying, so I can't tell which you meant.",
    detail="{aid} appears in the roster this rotation sets and is also named as departing. A "
           "member either keeps rotation authority or gives it up; it cannot do both in one "
           "event.",
    args=("aid",),
    hint="`members` is who remains afterwards. A departing member does not belong there — heti "
         "adds their key to the signing list itself, at weight zero, which is what lets their "
         "own commitment count toward the rotation on their way out.",
)

WRONG_PRIOR = ErrorCode(
    "e.state.conflict.prior.f",
    "That rotation follows a different event than this group's latest, so I won't sign it.",
    detail="The rotation follows {named} at sequence number {sn}, and {gid}'s key history is at "
           "{current}. Signing it would put this member's endorsement on an event no validator "
           "could ever accept.",
    args=("gid", "named", "sn", "current"),
    hint="Usually a proposal that has been overtaken: somebody assembled a different rotation "
         "while this one was in circulation. Nothing repairs it — propose the rotation again.",
)

DIVERGED_ROTATION = ErrorCode(
    "e.state.conflict.derivation.f",
    "I derive a different event from that configuration, so signing it would fork the group.",
    detail="The rotation I was handed is {named}, and the same configuration derives {mine} here. "
           "Two events under {gid} would collect signatures with nothing to reveal the split, "
           "because a rotation leaves the identifier unchanged.",
    args=("gid", "named", "mine"),
    hint="An inception that diverges derives a different identifier and announces itself. A "
         "rotation cannot, which is why this is checked rather than discovered.",
)

GRANT_TOO_OLD = ErrorCode(
    "e.input.range.grant-age.f",
    "That grant is older than I am willing to hold an unfinished one, so I have not kept it.",
    detail="The grant from {aid} is stamped further back than the {seconds} seconds this lockbox "
           "holds a grant that is short of its threshold, so there is nothing to accumulate onto.",
    args=("aid", "seconds"),
    hint="A grant short of its sender's threshold is held only for a window, because holding one "
         "for ever is how a replay gets a second chance (@029hw48g). Ask the sender to grant "
         "again — a fresh grant starts a fresh window. Raise `retention` on the lockbox, or on "
         "the call, if the people signing genuinely need longer than the window allows.",
)

GRANT_MISADDRESSED = ErrorCode(
    "e.proof.grant.recipient.f",
    "That grant is addressed to somebody else, so I won't admit it.",
    detail="The grant is addressed to {recipient}, and the facet asked to admit it is {aid}.",
    args=("recipient", "aid"),
    hint="A grant is signed for one recipient. Admitting one addressed elsewhere would let any "
         "party that saw it relay another party's presentation as if it had been made to them "
         "(@2lkvruwz). Ask the presenter to grant to this facet.",
)

GRANT_SIG_MISMATCH = ErrorCode(
    "e.proof.sig.grant.f",
    "The grant's signature does not verify against its sender's current key state, so I "
    "won't admit it.",
    detail="The grant names {aid} as its sender, and its signature does not verify against "
           "{aid}'s current keys as I gathered them just now.",
    args=("aid",),
    hint="heti checks the current key state on purpose: verifying against the establishment "
         "event the signer names would admit keys the controller has rotated away — the "
         "superseded-key window (upstream-ledger 5lnt). A grant signed before a rotation is dead; "
         "ask the presenter to grant again under its current keys.",
)

GRANT_CHALLENGE_MISMATCH = ErrorCode(
    "e.proof.grant.challenge.f",
    "That grant does not answer the challenge I showed, so I won't admit it.",
    hint="An offline presentation signs the verifier's challenge into the grant (@8wvrnmd3). A "
         "grant with another challenge, or none, was made for some other engagement, and "
         "admitting it would let a recorded presentation be replayed. Show a fresh engagement "
         "and ask the holder to present again.",
)

GRANT_SHORT_OFFLINE = ErrorCode(
    "e.proof.grant.threshold.f",
    "That grant does not carry enough of its sender's signatures, and offline I cannot wait "
    "for the rest.",
    detail="The grant from {aid} is signed, but not by enough of {aid}'s current keys to meet "
           "its threshold.",
    args=("aid",),
    hint="Online, a short grant is held while the rest of a group's endorsements arrive "
         "(@029hw48g). A face-to-face presentation has no later delivery, so it must arrive "
         "fully signed.",
)

PRESENTER_KEL_UNVERIFIED = ErrorCode(
    "e.proof.kel.presenter.f",
    "The key history that came with the presentation does not establish the presenter, so I "
    "cannot check who signed it.",
    detail="The key history presented for {aid} was not accepted: {cause}.",
    args=("aid", "cause"),
    hint="An offline presentation carries the holder's own KEL, because the verifier has usually "
         "never seen the holder (@8wvrnmd3). It must be the sender's complete, validly signed and "
         "witnessed history, naming no other identifier; a delegated holder is not supported "
         "offline yet.",
)

# --- the same ceremony over a TEL: issuance and revocation (design §7.3, @8phxpyt7) ---
#
# A v2 TEL event is never signed — keripy's TEL events are unsigned and anchor-authenticated —
# so what a member signs is the group's anchoring interaction
# event, and every refusal below is about the relation between that anchor and the TEL event
# travelling beside it.

UNSEALED_PROPOSAL = ErrorCode(
    "e.state.conflict.seal.f",
    "That proposal's anchoring event doesn't seal the registry event it carries, so I won't "
    "sign it.",
    detail="The anchoring event seals {sealed} and the proposal carries {carried}. Signing it "
           "would put this member's endorsement on a commitment to something the proposal never "
           "showed it.",
    args=("sealed", "carried"),
    hint="The seal is what binds a TEL event to the group that issued it, so this is the check "
         "the rest of the ceremony rests on: every other verb trusts that a matching anchor "
         "implies a matching registry event. A proposer chooses both halves, and nothing else "
         "here would notice them disagreeing.",
)

REGISTRY_EXISTS = ErrorCode(
    "e.state.conflict.registry.exists.f",
    "A registry with that identifier is already in this lockbox, and a second one would "
    "silently become the first.",
    detail="The registry {regid} is already here, and the proposal incepts it again.",
    args=("regid",),
    hint="keripy treats a repeated registry inception as idempotent and accepts it without "
         "complaining, which is right for a replayed event and wrong for a second registry — the "
         "group would come away holding the first one believing it was new. A proposal for a "
         "registry that already landed is an old one; ask whoever sent it for the current one.",
)

DIVERGED_ACT = ErrorCode(
    "e.state.conflict.act.diverged.f",
    "This group already has a different act in flight at that point in its key history, so "
    "signing this one would fork it.",
    detail="This member has already signed {mine} at that point in {gid}'s key history, and this "
           "proposal is {named}. Two events at one sequence number would collect signatures with "
           "nothing to reveal the split.",
    args=("gid", "mine", "named"),
    hint="Named for the ACT rather than for any one kind of act, because the fork does not care "
         "what the events were: a registry inception and an issuance proposed at the same moment "
         "collide exactly as two registry inceptions do. Both members proposing independently is "
         "the ordinary way it happens. Agree on one proposal and assemble that.",
)

WRONG_REGISTRY = ErrorCode(
    "e.state.conflict.registry.gid.f",
    "That registry event belongs to a different registry than the proposal names, so I won't "
    "act on it.",
    detail="The proposal names the registry {named} and the event it carries belongs to {found}. "
           "Acting on it would grow a chain this ceremony was never about.",
    args=("named", "found"),
    hint="A member in more than one group holds more than one registry, and an artifact naming "
         "the wrong one is well-formed and correctly signed — only its subject is wrong.",
)

UNOPENED_SALT = ErrorCode(
    "e.state.missing.salt.sealed.f",
    "That proposal carries no copy of the registry's salt that I can open, so I can't tell what "
    "it commits to.",
    detail="None of the sealed salts in the proposal for registry {regid} opens with {member}'s "
           "current keys. Without the salt the blinded update is unreadable, and signing it would "
           "commit this member to something it was never shown.",
    args=("member", "regid"),
    hint="The proposer seals the salt to each member's keys as it sees them. A member that has "
         "rotated since needs a proposal built after the proposer learned its new keys.",
)

MISBLINDED_PROPOSAL = ErrorCode(
    "e.state.conflict.blind.proposal.f",
    "That proposal's blinded update doesn't commit to what the proposal says it does, so I won't "
    "sign it.",
    detail="The blinded update {bup} does not reproduce, from the registry's salt, as committing "
           "{said} to {state} at the next place in the chain.",
    args=("bup", "said", "state"),
    hint="A blinded update names nothing in the clear, so the salt is the only way a member can "
         "see what it commits to (@8phxpyt7). A proposer chooses the update and the credential "
         "both, and this is the check that they agree.",
)

# --- the opt-in courier: the leaves a transport adapter needs and no more (@2lgh9zx2) ---

NO_MAILBOX = ErrorCode(
    "e.state.missing.mailbox.f",
    "I have no mailbox to reach that party at, so there is nowhere to leave this.",
    detail="I hold no witness address for {aid}, so there is no mailbox to leave an artifact in.",
    args=("aid",),
    hint="An AID is not an address. Resolve that party's OOBI first — or carry the bytes yourself, "
         "since the courier is optional and moves nothing a caller cannot convey by hand.",
)

MAILBOX_UNANSWERED = ErrorCode(
    "e.env.mailbox.timeout.r",
    "No mailbox answered, so nothing was delivered and nothing was read.",
    detail="No mailbox for {aid} answered ({cause}), so nothing moved in either direction.",
    args=("aid", "cause"),
    hint="Retryable: a witness unreachable now may answer later, and nothing has been written "
         "either way. heti neither retries nor schedules on your behalf, so repeating this is "
         "yours to decide — a delivery that failed quietly would be worse than one that stopped.",
)

MALFORMED_DELIVERY = ErrorCode(
    "e.input.format.delivery.f",
    "Those bytes are not something I can carry, or not something I can read as an artifact.",
    detail="I could not read this as an artifact the courier carries ({cause}).",
    args=("cause",),
    hint="The courier moves the artifacts the ceremony verbs produce, unchanged, and checks only "
         "that bytes are a message — what they mean is the ceremony's to judge, exactly as it is "
         "for bytes carried by hand.",
)

NOT_MINE_TO_SEND = ErrorCode(
    "e.state.conflict.not-sender.f",
    "That artifact is somebody else's to send, because they are the one who endorsed it.",
    detail="{aid} did not endorse this artifact; {named} did.",
    args=("aid", "named"),
    hint="Send it as the facet that produced it. Carrying somebody else's endorsement would put "
         "their name on an act you performed.",
)

CLOCK_SKEWED = ErrorCode(
    "e.self.config.clock.f",
    "Nothing was waiting, but these two clocks disagree by too much for that to mean anything.",
    detail="The mailbox was empty and {witness} reports a clock {seconds} seconds from this "
           "one, which is further than {tolerated} — far enough that a timeliness check at the "
           "far end would refuse what was asked, and an empty answer is what that looks like.",
    args=("witness", "seconds", "tolerated"),
    hint="Nothing here says whose clock is wrong, only that they cannot both be right — so this "
         "names a fault rather than a party. Fix whichever host is adrift, usually by letting it "
         "sync its time, and ask again; retrying under the same clocks reads the same. The "
         "reported gap is the one that must exist, so it is a floor and not an estimate.",
)

# --- signing as a group: what relocates to a ceremony, and what simply is not built (@7hdrt8ng) ---
#
# One code, and the scope of it is evidence rather than taste. A refusal was written for `sign`,
# `admit` and `spurn` as well, on the reading that signing as a group is unbuilt — and the suite
# refuted it: `G17` has both members sign one payload and a keystore-free consumer accept the pair
# against the group's declared threshold. Signing as a group works. What tick `2qbd` names is that
# a SINGLE call returns a partial signature whose type does not say so, which is a decision about
# a published return type rather than a capability to withhold. So only `grant` refuses here, and
# it refuses by RELOCATING, because a ceremony that performs it now exists.

NOT_A_CURRENT_MEMBER = ErrorCode(
    "e.state.conflict.member.former.f",
    "That identifier no longer takes part in this group, so it cannot contribute to what the group "
    "does next.",
    detail="{member} took part in {gid} earlier, but the group's latest key event no longer holds "
           "its key for signing or commits to its next key for rotating.",
    args=("member", "gid"),
    hint="What the group did while it took part is still on record, and the group is still a "
         "contact. Only the current members can contribute now (@6z382ntl).",
)

MUST_BE_PROPOSED = ErrorCode(
    "e.state.conflict.identifier.joint.f",
    "This identifier is a multisig, so that act has to be proposed rather than performed alone.",
    detail="{aid} commits only when enough of its members sign, so a lone {verb} would produce "
           "something no verifier could accept. Use {ceremony} instead, which circulates the act "
           "for those signatures.",
    args=("aid", "verb", "ceremony"),
    hint="The capability exists one verb along. This is not an act heti cannot perform as this "
         "identifier — it is one that other people have to agree to.",
)


# --- what a witness declared about itself (@39j9vrt2) ---
#
# One code, and it is here rather than beside FILESYSTEM_REFUSED because the obstacle is not the
# filesystem: the file opened and what came out of it is not what heti writes. The disposition is
# `.f` because a retry reads the same bytes.

DECLARATIONS_UNREADABLE = ErrorCode(
    "e.self.corrupt.declarations.f",
    "I can't read my own record of what this lockbox's witnesses have declared, so I stopped.",
    detail="The record at {path} is not one I can make sense of: {cause}. I won't carry on "
           "without it, because a witness that has once said it is laboratory infrastructure "
           "must go on saying so here whatever it says later, and forgetting that silently is "
           "the one failure this record exists to prevent.",
    args=("path", "cause"),
    hint="Delete the file to start the record over. That loses what this lockbox had seen, so any "
         "witness that has since stopped declaring will read as though it never did — which is "
         "why I am telling you rather than doing it.",
)

# --- verify_current_acdc: registry state from a local Observer (@347crmn4, @9xdqkfzx) ---

OBSERVER_UNAVAILABLE = ErrorCode(
    "e.env.observer.unavailable.r",
    "I could not get a usable answer from the Observer, so I will not conclude the credential is current.",
    detail="The Observer at {url} did not give a usable answer: {cause}.",
    args=("url", "cause"),
    hint="Retryable: an Observer that is down or restarting answers again once it is up. Never "
         "read as acceptance.",
)

OBSERVED_REGISTRY_UNKNOWN = ErrorCode(
    "e.state.pending.registry.r",
    "The Observer has never heard of that credential's registry, so I cannot say it is current.",
    detail="The Observer holds nothing for registry {regid}, and I fetch from nowhere else.",
    args=("regid",),
    hint="Retryable: the registry appears once its issuer publishes it and the Observer's next "
         "batch arrives. Nothing is fetched from the issuer meanwhile.",
)

OBSERVER_STALE = ErrorCode(
    "e.state.pending.freshness.r",
    "The Observer's last batch is older than your freshness bound, so its registry state may be out of date.",
    detail="The Observer's last batch arrived {age} seconds ago; your freshness bound is "
           "{freshness} seconds.",
    args=("age", "freshness"),
    hint="Retryable: the Registrar sends a batch every window, and the next one refreshes it.",
)

OBSERVER_GAP = ErrorCode(
    "e.state.pending.resync.r",
    "The Observer cannot vouch that its state for this registry is current: it missed a batch, or "
    "it holds a newer head for this registry that it has not yet been able to verify.",
    hint="Retryable: the Observer judges that head again, or resubscribes after a missed batch, "
         "and the gap closes once a head for this registry verifies. A head that fails for good "
         "keeps it open until the issuer publishes another.",
)

OBSERVER_NOT_LOCAL = ErrorCode(
    "e.input.format.observer.url.f",
    "An Observer is a process you run beside the verifier, so I only read one over loopback.",
    detail="{url} is not an http URL on 127.0.0.1, localhost or ::1.",
    args=("url",),
    hint="Run the Observer on the same machine as the verifier and point the source at it there.",
)

OBSERVER_UNAUTHENTICATED = ErrorCode(
    "e.id.invalid.observer.f",
    "The answer did not come from the Observer I am pinned to, so I will not use it.",
    detail="The answer from {url} is not signed by {aid} over the nonce I sent, so it is "
           "unsigned, signed by another key, or a replay of an earlier read.",
    args=("url", "aid"),
    hint="Something other than your Observer may be listening on its port. Check which "
         "process holds it before trusting any answer from there.",
)

NO_REGISTRY = ErrorCode(
    "e.input.missing.registry.f",
    "That credential names no registry, so it has no registry state to read or change.",
    detail="The ACDC {said} has no rd field: it was issued directly, sealed in its issuer's KEL. "
           "Verify it with verify_acdc; it cannot be revoked or churned.",
    args=("said",),
)

# --- the Observer's batch callback (@4fgkgc3t) ---

BATCH_UNAUTHENTICATED = ErrorCode(
    "e.id.invalid.batch.f",
    "That batch is not signed by the Registrar this Observer is subscribed to, so I ignore it.",
)

BATCH_MALFORMED = ErrorCode(
    "e.input.format.batch.f",
    "That batch does not have the shape a Registrar sends, so I ignore it.",
)

BATCH_FOREIGN = ErrorCode(
    "e.state.conflict.batch.subscription.f",
    "That batch belongs to a subscription this Observer no longer holds, so I ignore it.",
)

BATCH_OLD = ErrorCode(
    "e.state.conflict.batch.old.f",
    "I have already taken a batch with that number or a later one, so I ignore this one.",
)

BATCH_BACKLOG = ErrorCode(
    "e.state.pending.batch.backlog.r",
    "The Observer's batch queue is full, so I have not accepted this batch.",
    hint="Retry this signed batch after the Observer has judged earlier batches.",
)

READ_MALFORMED = ErrorCode(
    "e.input.format.observer.read.f",
    "A registry read must name one registry by its identifier and carry one nonce of 16 to 64 "
    "base64url characters for me to sign over.",
)

# --- the Observer's subscription to a Registrar (@4fgkgc3t) ---

REGISTRAR_UNAVAILABLE = ErrorCode(
    "e.env.registrar.unavailable.r",
    "I could not reach the Registrar to change this Observer's subscription.",
    detail="The Registrar at {url} did not give a usable answer: {cause}.",
    args=("url", "cause"),
    hint="Retryable: the Observer keeps its gap open and asks again; nothing it holds is trusted "
         "as current meanwhile.",
)

REGISTRAR_REFUSED = ErrorCode(
    "e.party.refused.subscription.f",
    "The Registrar refused this Observer's subscription request.",
    detail="The Registrar at {url} answered {status} {code}.",
    args=("url", "status", "code"),
)

# --- an external signer holds this identifier's keys (@0kzj6lfu, @5t0f8uuy, @57vqcqh6) ---

EXTERNAL_SIGNER_UNSUPPORTED = ErrorCode(
    "e.feature.unsupported.external-signer.f",
    "This identifier's keys are held by an external signer, and that act cannot use one yet.",
    detail="{aid}'s keys are held by an external signer, and {act} cannot await one yet.",
    args=("aid", "act"),
    hint="sign_async, grant_async, exchange_async and sign_response_async are the awaited forms "
         "of sign, grant, exchange and sign_response; the other verbs are getting awaited forms "
         "one at a time.",
)

SIGNER_DETACHED = ErrorCode(
    "e.state.missing.signer.f",
    "No external signer is attached for this identifier, so I cannot sign for it.",
    detail="{aid}'s keys are held by an external signer, and none is attached in this session.",
    args=("aid",),
    hint="A signer is bound per session: pass it to Lockbox.attach_signer after opening.",
)

SIGNER_KEYS_MISMATCH = ErrorCode(
    "e.state.conflict.signer.keys.f",
    "That signer's keys cannot serve this identifier.",
    detail="The signer's keys cannot serve this identifier: {cause}.",
    args=("cause",),
)

SIGNER_LOCAL = ErrorCode(
    "e.state.conflict.signer.local.f",
    "This identifier's keys are held in this lockbox, so no external signer can be attached.",
    detail="{aid}'s keys are held in this lockbox, so no external signer can be attached to it.",
    args=("aid",),
)

SIGNER_SIGNATURE = ErrorCode(
    "e.proof.signer.signature.f",
    "The external signer returned a signature that does not verify, so nothing was written.",
    detail="The signature does not verify against {verkey}, the key it should have been made "
           "with, so nothing was written.",
    args=("verkey",),
)

SIGNER_TIMEOUT = ErrorCode(
    "e.env.signer.timeout.r",
    "The external signer did not answer before its deadline, so nothing was written.",
    hint="Retryable: nothing was written, and the next attempt builds its event afresh.",
)

SIGNER_UNAVAILABLE = ErrorCode(
    "e.env.signer.unavailable.r",
    "The external signer failed, so nothing was written.",
    detail="The external signer failed, so nothing was written: {cause}.",
    args=("cause",),
    hint="Retryable: nothing was written, and the next attempt builds its event afresh.",
)

KEL_MOVED = ErrorCode(
    "e.state.conflict.kel.moved.r",
    "This identifier's key history moved on while its signer was signing, so the signed event "
    "was not written.",
    detail="{aid}'s key history moved past sequence number {sn} while its signer was signing, so "
           "the signed event was not written.",
    args=("aid", "sn"),
    hint="Retryable: the next attempt builds its event on the new latest one.",
)

# --- presenting from a set of copies (@6ffesq9d) ---

NO_FRESH_COPY = ErrorCode(
    # `state.missing`: the request is well-formed and what is absent is an unused copy. Never
    # answered by reusing one, which is the whole point of having copies.
    "e.state.missing.fresh-copy.f",
    "None of the copies offered is fresh, so I cannot present to a new context without reusing one.",
    detail="No copy named holds an unbound, unclaimed credential of schema {schema}. A copy "
           "belongs to at most one context, ever.",
    args=("schema",),
    hint="Get more copies issued and offer them, or present to a context that already owns one.",
)

CONTEXT_COPY_NOT_OFFERED = ErrorCode(
    "e.state.conflict.context-copy.f",
    "This context already owns a copy that was not among the copies offered, so I will not bind "
    "it a second one.",
    hint="Offer the copy this context owns, or present under a different context.",
)

CONTEXT_COPY_LACKS_SCHEMA = ErrorCode(
    # A context owns one copy across schemas, because the holder AID is the correlator; binding
    # it a second copy for another schema would hand one context two holder AIDs to recognise.
    "e.state.missing.context-credential.f",
    "The copy this context owns holds no credential of that schema, so I cannot present it here.",
    detail="{aid} is the copy this context owns, and it holds nothing of schema {schema}.",
    args=("aid", "schema"),
    hint="Have that schema issued to the copy this context owns, or present under another context.",
)

AMBIGUOUS_COPY = ErrorCode(
    "e.state.conflict.copy-credentials.f",
    "That identifier holds more than one credential of this schema, so I cannot tell which is "
    "its copy.",
    detail="{aid} holds {count} credentials of the schema; a copy holds exactly one.",
    args=("aid", "count"),
    hint="Forget the extra credential, or leave this identifier out of the copies offered.",
)

COPY_CLAIM_PENDING = ErrorCode(
    "e.state.pending.copy-claim.r",
    "The copy's claim is not in its key history yet, so the grant has not been returned.",
    detail="The seal claiming {aid} did not land after two attempts to anchor it.",
    args=("aid",),
    hint="Retry once the copy's witnesses are reachable; the same context returns to this copy.",
)

COPY_CLAIM_RACED = ErrorCode(
    # `state.conflict`: another act's seal reached the copy's key history before this claim did,
    # so the copy is spent and this presentation does not own it (@7ev5mwcf).
    "e.state.conflict.copy-claim.r",
    "Another act claimed that copy while this presentation was claiming it, so no grant was "
    "returned.",
    detail="A digest seal reached {aid}'s key history before this presentation's claim did, so "
           "the copy is spent and this context was not bound to it.",
    args=("aid",),
    hint="Retry: the next attempt chooses another fresh copy.",
)

# --- the address-checking egress policy (@2pzupjyw, tick 4ma2) ---

EGRESS_ADDRESS = ErrorCode(
    # A child of the lockbox policy's refusal, `e.rule.egress.f` (@7kp370s5): it IS one, raised
    # at connect time by the transport rather than by the policy's yes or no. Final, because an
    # address that is not public does not become public by asking again.
    "e.rule.egress.address.f",
    "That host is not on the public internet, so I did not connect to it.",
    detail="{url} resolves to {address}, which is not a globally routable address and is not "
           "in a range this deployment named.",
    args=("url", "address"),
    hint="If that host really is one of your own witnesses on a private network, name its range "
         "in the egress allowlist. There is no switch that turns the check off.",
)

EGRESS_RANGE = ErrorCode(
    "e.input.format.egress.range.f",
    "An entry in the egress allowlist is not a network range, so I did not build the policy.",
    detail="The egress allowlist could not be read: {cause}.",
    args=("cause",),
    hint="Name each range in CIDR form with its host bits clear, such as 10.0.0.0/8 or fd00::/8.",
)
