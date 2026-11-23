"""The anchored-bundle error registry.

Unlike the ephemeral bundle, this one has real **retryable** conditions: gathering more evidence is
a remedy that exists here, so ``.r`` appears and means exactly that — go and get more, then ask
again. It never means "wait and hope". Everything that more evidence cannot clear stays ``.f``
(``this.i`` @wrhnq3).

Codes classify by meaning and never by origin (@cohnne), so where this bundle meets an obstacle the
ephemeral bundle already named, it raises the identical code by importing it. The one-way boundary
permits that: ``heti.anchored`` may reuse ``heti.ephemeral``, never the reverse (@vyv56d).
"""

from __future__ import annotations

from heti.ephemeral.errors import SIG_MISMATCH  # noqa: F401 — re-exported deliberately; see below
from heti.errors import BakoboError, ErrorCode

__all__ = ["BakoboError", "SIG_MISMATCH"]

# --- the evidence you handed me ---

MISSING_EVIDENCE = ErrorCode(
    "e.input.missing.evidence.f",
    "You asked me to verify with no materials at all, so there is nothing to replay.",
    hint="Gather key state for this AID first, or pass evidence you already hold.",
)

MALFORMED_EVIDENCE = ErrorCode(
    "e.input.format.evidence.f",
    "I couldn't parse the evidence stream, and reading further wouldn't help.",
    detail="I couldn't parse the evidence stream; I expected {expected}.",
    args=("expected",),
    hint="A stream that merely ends early is a different problem — that one is worth retrying.",
)

MISSING_GENUS = ErrorCode(
    "e.input.missing.genus.f",
    "A segment doesn't say which CESR genus it speaks, so I would have to guess at its framing.",
    hint="Prefix each segment with the KERI/ACDC genus-version code; guessing drops signatures "
         "silently instead of failing.",
)

UNSUPPORTED_GENUS = ErrorCode(
    "e.feature.unsupported.genus.f",
    "The evidence names a CESR genus version I don't speak, so I won't guess at its framing.",
    detail="The evidence names CESR genus version {genus}, which I don't speak, so I won't guess "
           "at how its attachments are framed.",
    args=("genus",),
    hint="Ask the source to replay under a genus this build supports; mis-framing it would drop "
         "signatures silently.",
)

# --- what I can't do ---

UNSUPPORTED_NONTRANS_AID = ErrorCode(
    "e.feature.unsupported.aid.nontrans.f",
    "This identifier can't rotate, so it has no key history for me to replay.",
    detail="The identifier {aid} is non-transferable: its verifying key is recoverable from the "
           "AID itself and it can never rotate, so there is no key history here to establish.",
    args=("aid",),
    hint="Verify it through heti's ephemeral path, which recovers the key from the AID with no "
         "evidence at all.",
)

UNSUPPORTED_TIME_ADDRESSING = ErrorCode(
    "e.feature.unsupported.addressing.time.f",
    "I can't answer a question addressed by wall-clock time, only by a place in the key history.",
    detail="I can't answer as of {given}, because mapping an instant to a place in a key history "
           "runs through somebody's asserted clock, and you haven't said whose.",
    args=("given",),
    hint="Address the question by sequence number or by event SAID instead.",
)

# --- the cryptography ---

EVENT_SIG_MISMATCH = ErrorCode(
    "e.proof.event.sig.f",
    "A key event's controller signature doesn't verify, so the key history isn't authentic.",
    detail="The event at sequence number {sn} isn't validly signed by its controller, so I can't "
           "treat the key history as authentic.",
    args=("sn",),
    hint="A caller that doesn't care which way an event failed can match the prefix "
         "`e.proof.event.` instead.",
)

EVENT_CHAIN_BROKEN = ErrorCode(
    "e.proof.event.chain.f",
    "A key event's prior digest doesn't match the event it claims to follow, so the chain breaks.",
    detail="The event at sequence number {sn} names a prior event that isn't the one before it, so "
           "the key history doesn't chain.",
    args=("sn",),
    hint="Unlike a missing predecessor, this one is decided against events already in hand: no "
         "later arrival repairs it.",
)

DATA_SIG_MISMATCH = ErrorCode(
    "e.proof.sig.f",
    "The signature doesn't match the data under the signer's key state.",
    detail="The signature over the data you gave me doesn't verify under {aid}'s key state, so I "
           "can't treat it as authentic.",
    args=("aid",),
    hint="If the artifact is older than the key state you judged it against, say which place in "
         "the key history you mean.",
)

# A receipt that doesn't verify has no code of its own, deliberately (@2mvzoq). keripy drops it,
# so the event is left short of its declared tally rather than accepted on a forgery — and another
# honest witness settles that. It raises e.state.pending.witness.r, because a final code there
# would dress a liveness loss as a soundness verdict, which is the error @wrhnq3 corrected.

ENDORSEMENT_SIG_MISMATCH = ErrorCode(
    "e.proof.endorsement.sig.f",
    "A segment's endorsement doesn't verify, so I can't tell who supplied it.",
    detail="The endorsement attributed to {endorser} doesn't verify, so I can't attribute that "
           "segment to any source.",
    args=("endorser",),
    hint="An unattributable segment still verifies as bytes; it just counts toward no threshold.",
)

# --- the state I could reach ---

DUPLICITY = ErrorCode(
    "e.state.conflict.duplicity.f",
    "This identifier's key history forks: two valid, conflicting events share one place in it.",
    detail="Two valid but conflicting events share sequence number {sn} in the key history of "
           "{aid}, and the superseding rules don't reconcile them, so that identifier is "
           "duplicitous.",
    args=("aid", "sn"),
    hint="Duplicity is a finding about the controller, not a problem with your request; more "
         "evidence cannot unfork a log. The identifier named may not be the one you asked "
         "about: a fork in a delegator's key history destroys its delegatee's verifiability "
         "just as surely as one in the delegatee's own.",
)

MISSING_KEL = ErrorCode(
    "e.state.missing.kel.r",
    "The evidence doesn't reach that far, so gathering more may answer it.",
    detail="The evidence I have for {aid} doesn't reach that far, so gathering more may answer "
           "the question.",
    args=("aid",),
    hint="This is the retryable one: fetch from another source, or ask a source to replay further.",
)

PENDING_ESCROW = ErrorCode(
    "e.state.pending.escrow.r",
    "An event arrived before the one it builds on, so I'm waiting for the gap to be filled.",
    detail="The event at sequence number {sn} builds on one I haven't seen, so I'm holding it "
           "until the gap is filled.",
    args=("sn",),
)

PENDING_WITNESS = ErrorCode(
    "e.state.pending.witness.r",
    "The log isn't witnessed enough yet for me to accept it, so more receipts may settle it.",
    detail="The events for {aid} are waiting on witness receipts to reach the threshold their "
           "controller declared, so more receipts may settle it.",
    args=("aid",),
    hint="A witness quorum and a source threshold are different quorums; this is the first one.",
)

PENDING_AGREEMENT = ErrorCode(
    "e.state.pending.agreement.r",
    "Not enough sources agree yet, so I'm not ready to answer.",
    detail="{count} of the {threshold} sources you asked for agree so far, so I'm not ready to "
           "answer.",
    args=("count", "threshold"),
    hint="Widen the source set, lower the threshold deliberately, or try again once the rest "
         "catch up.",
)

# --- the world outside ---

KEL_OVERSIZE = ErrorCode(
    "e.input.range.kel.f",
    "A source sent more than I will read for one key history, so I stopped reading.",
    detail="The source {source} sent more than {cap} bytes for one key history. I read in chunks "
           "and stopped at that bound rather than trusting any length it announced.",
    args=("source", "cap"),
    hint="An identifier with ten thousand events is an order of magnitude inside the bound, so "
         "an answer this large is not a key history. Another source can still answer.",
)

WATCHER_TIMEOUT = ErrorCode(
    "e.env.watcher.timeout.r",
    "A source I asked didn't answer in time.",
    detail="The source {source} didn't answer within {timeout} seconds.",
    args=("source", "timeout"),
    hint="A source that stays silent is exactly what a second source is for.",
)

# --- the verifier's own watcher (@58m9nwx0) ---

WATCHER_UNAVAILABLE = ErrorCode(
    "e.env.watcher.unavailable.r",
    "I could not get a usable answer from the watcher, so I learned nothing from it.",
    detail="The watcher at {url} did not give a usable answer: {cause}.",
    args=("url", "cause"),
    hint="Retryable: a watcher that is down, restarting or misconfigured answers again once it "
         "is fixed. Never read as acceptance.",
)

WATCHER_UNAUTHENTICATED = ErrorCode(
    "e.id.invalid.watcher.f",
    "The answer did not come from the watcher I am pinned to, so I will not use it.",
    detail="The answer from {url} is not signed by {aid} over the request I sent, so it is "
           "unsigned, signed by another key, about another identifier, or a replay of an "
           "earlier read.",
    args=("url", "aid"),
    hint="Something other than your watcher may be answering at its address. Trying another "
         "source past a forged answer would fail open, so I stop here.",
)

UNWATCHED = ErrorCode(
    "e.state.missing.watch.f",
    "The watcher does not follow this identifier, so it has nothing to tell me about it.",
    detail="The watcher at {url} does not follow {aid}.",
    args=("url", "aid"),
    hint="An operator enrols the identifier at the watcher; until then a key-state plan can "
         "consult another source.",
)

POLL_PENDING = ErrorCode(
    "e.state.pending.poll.r",
    "The watcher follows this identifier but has not yet polled it successfully.",
    detail="The watcher at {url} has not yet completed a successful poll of {aid}.",
    args=("url", "aid"),
    hint="Retryable: the watcher's next successful poll answers it.",
)

# --- heti's own persistent stores (@023sxlw5) ---
#
# Both halves open LMDB stores, so the codes live here where both can raise them. A full map and
# any other LMDB failure are kept apart because an operator remedies them differently: one wants
# a larger map and a restart, the other wants someone to look at the store.

STORE_FULL = ErrorCode(
    "e.self.resource.store.full.f",
    "A store this process keeps is full, so I could not write to it.",
    detail="The store at {path} has used all of its {size}-byte map, so the write was refused and "
           "nothing it was part of took effect.",
    args=("path", "size"),
    hint="An operator remedy, not a caller's: set HETI_LMDB_MAP_SIZE to a larger byte count and "
         "restart the process. LMDB keeps the larger map when the store is reopened, so nothing "
         "needs copying, and on Linux the map is address space rather than disk. Retrying "
         "against the same map fails the same way.",
)

STORE_FAILED = ErrorCode(
    "e.self.unknown.store.f",
    "A store this process keeps failed in a way I cannot attribute, so I could not use it.",
    detail="The store at {path} raised {kind}: {cause}.",
    args=("path", "kind", "cause"),
    hint="This is a fault on this host rather than anything a caller sent. Check the disk and "
         "the store's directory, and keep the store's files before changing anything.",
)

MAP_SIZE_INVALID = ErrorCode(
    "e.self.config.store.map-size.f",
    "The configured store size is not a byte count, so I opened nothing.",
    detail="HETI_LMDB_MAP_SIZE is {value!r}, which is not a positive whole number of bytes.",
    args=("value",),
    hint="Set it to a byte count such as 17179869184 for 16 GiB, or unset it to take that "
         "default.",
)
