"""Keep committed next keys beyond the passcode's reach (`this.i` @7eg285mu).

The passcode opens the current signing keys. A separate recovery code seals every committed
successor, so a copy of the lockbox and its passcode cannot out-rotate its owner. Only a check of
the code is stored; the code and the key derived from it live in memory for one open at most.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass

import pysodium
from keri import kering
from keri.db import subing
from keri.core import signing
from keri.core.coring import MtrDex

from . import errors

UNREADABLE = (ValueError, kering.MaterialError, kering.ExtractionError)
"""What decoding a record can raise when the bytes are not what was asked for: libsodium's
refusal of a cipher under another key is a ValueError, and CESR parsing raises keripy's material
and extraction errors. Only these mean "this key cannot open it". Not KeriError as a whole,
because keripy's DatabaseError is one too. A storage failure means the question was never
answered, so it propagates rather than being read as an answer: reading it as "absent" would let
repair report success over an unsealed key, and reading it as "cannot open" would let split
report a safety it never checked."""

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CHECK_KEY = "code"


def new_recovery_code() -> str:
    """Make 160 random bits printable as eight groups of four Crockford digits."""
    bits = int.from_bytes(secrets.token_bytes(20), "big")
    chars = "".join(ALPHABET[(bits >> shift) & 31] for shift in range(155, -1, -5))
    return "-".join(chars[index:index + 4] for index in range(0, 32, 4))


def canonical(code: str) -> str:
    """The code as heti prints it, however a person typed it; refused when it is not one.

    Case, spaces and hyphens are ignored, and I, L and O read as 1, 1 and 0, because a person
    copying a code off paper should not lose an identifier's future to a letter that looks like
    a digit."""
    if not isinstance(code, str) or len(code) > 256:
        raise errors.MALFORMED_RECOVERY()
    payload = (code.upper().replace("-", "").replace(" ", "")
               .replace("I", "1").replace("L", "1").replace("O", "0"))
    if len(payload) != 32 or any(char not in ALPHABET for char in payload):
        raise errors.MALFORMED_RECOVERY()
    return "-".join(payload[index:index + 4] for index in range(0, 32, 4))


def _key(code: str) -> bytes:
    payload = canonical(code).replace("-", "")
    bits = 0
    for char in payload:
        bits = (bits << 5) | ALPHABET.index(char)
    return hashlib.blake2b(bits.to_bytes(20, "big"), digest_size=32,
                           key=b"heti-next-seal-v1").digest()


def _check(key: bytes) -> str:
    return hashlib.blake2b(key, digest_size=32, key=b"heti-next-check-v1").hexdigest()


def _stores(box):
    if not hasattr(box, "_recovery_stores"):
        keeper = box._hby.mgr.ks
        box._recovery_stores = (subing.Suber(db=keeper, subkey="hrck."),
                                subing.Suber(db=keeper, subkey="hnxt."))
    return box._recovery_stores


def has_recovery(box) -> bool:
    checks, _ = _stores(box)
    return checks.get(CHECK_KEY) is not None


def install(box, code: str) -> bytes:
    """Set the one check value for a new or migrated lockbox."""
    key = _key(code)
    checks, _ = _stores(box)
    if checks.get(CHECK_KEY) is not None:
        raise errors.RECOVERY_EXISTS()
    checks.put(CHECK_KEY, _check(key))
    box._sealing_key = key
    sweep(box, key)
    return key


def resolve(box, code: str | None = None) -> bytes:
    """Verify an explicit code, or use the one held for this open."""
    checks, _ = _stores(box)
    expected = checks.get(CHECK_KEY)
    if expected is None:
        raise errors.NO_RECOVERY_SET()
    if code is not None:
        key = _key(code)
        if not hmac.compare_digest(_check(key), expected):
            raise errors.WRONG_RECOVERY()
    elif box._sealing_key is not None:
        key = box._sealing_key
    else:
        raise errors.RECOVERY_REQUIRED()
    # No sweep here. Resolving runs outside any per-identifier lock, and a sweep would reseal a
    # key another thread had just unsealed to rotate with. Repair happens where it is safe: at an
    # open or install, before anything else can run, and per identifier under its own lock.
    return key


def passcode_opens(box, pub: str) -> bool:
    """Whether the passcode alone yields the private key stored for ``pub``: present, and under
    the passcode's encrypter or in plain text. A record under the transient key, left by a
    crash, does not count, because the passcode cannot open it."""
    pris = box._hby.mgr.ks.pris
    try:
        return pris.get(pub, decrypter=box._hby.mgr.decrypter) is not None
    except kering.InvalidCodeError:
        return _plain(pris, pub) is not None
    except UNREADABLE:  # a cipher under another key: the passcode cannot open it
        return False


def _plain(pris, pub: str):
    """The record read as a plain-text seed, or None when it is not one (a cipher under a key
    heti does not hold reads as neither)."""
    try:
        return pris.get(pub)
    except UNREADABLE:
        return None


def committed_pubs(box, aid: str) -> tuple[str, ...]:
    sit = box._hby.mgr.ks.sits.get(aid)
    return tuple(sit.nxt.pubs) if sit is not None else ()


def _read(box, pub: str, pair: Transient):
    """A stored private key, however it was left: under the passcode, under the transient key
    (a crash inside :func:`transient`), or in plain text (keripy's ingest, below)."""
    pris = box._hby.mgr.ks.pris
    for decrypter in (pair.passcode_decrypter, pair.decrypter):
        try:
            return pris.get(pub, decrypter=decrypter)
        except kering.InvalidCodeError:
            # keripy's ingest writes the signer it creates after the ingested ones without its
            # encrypter (keeping.py, Manager.ingest), so a next key can sit in the store in plain
            # text. That is the worst case this module exists for, so it is sealed rather than
            # left behind by a repair that could not read it.
            return _plain(pris, pub)
        except UNREADABLE:  # a cipher under the other key
            continue
    return None


def repair(box, aid: str, key: bytes) -> None:
    """Put one identifier's keys where they belong: current keys readable under the passcode,
    committed next keys sealed and gone from the keystore. A no-op when nothing was interrupted.
    Called under that identifier's lock, or before anything else can run."""
    mgr = box._hby.mgr
    sit = mgr.ks.sits.get(aid)
    if sit is None:
        return
    pair = _pair(box, key)
    for pub in sit.new.pubs:
        try:
            mgr.ks.pris.get(pub, decrypter=pair.passcode_decrypter)
            continue  # already where signing reads it
        except UNREADABLE:
            pass
        signer = _read(box, pub, pair)
        if signer is not None:
            mgr.ks.pris.pin(pub, signer, encrypter=pair.passcode_encrypter)
    _, sealed = _stores(box)
    for pub in sit.nxt.pubs:
        signer = _read(box, pub, pair)
        if signer is None:
            continue
        nonce = secrets.token_bytes(pysodium.crypto_secretbox_NONCEBYTES)
        sealed.pin(pub, (nonce + pysodium.crypto_secretbox(signer.qb64b, nonce, key)).hex())
        mgr.ks.pris.rem(pub)


def sweep(box, key: bytes) -> None:
    """Repair every identifier: a seal interrupted by a crash, or a lockbox from before codes."""
    for aid in box._hby.habs:
        repair(box, aid, key)


# --- the transient key: what keripy writes while a next key is in play ---
#
# Sealing a next key after keripy has written it is not enough, and was measured not to be
# (tests/produce/test_split_next_keys.py, the carving rows). keripy writes every new private key
# into the keystore under the passcode's encrypter before heti can seal it, and LMDB is
# copy-on-write and never zeroes a freed page: the deleted copy stays in data.mdb, a backup
# copies it verbatim, and anyone with the files and the passcode can carve it out. So for the
# span of a mint, rotate or abandon, the keystore's encrypter and decrypter are swapped for a
# pair derived from the recovery code. Whatever keripy writes in that span is unreadable with
# the passcode, live or freed; the current keys are rewritten under the passcode afterwards,
# because signing must keep working without the code, and the next keys are sealed.
#
# The swap is per thread, because one keystore serves every identifier in the lockbox and a
# rotation of one must not change how a concurrent signature by another is decrypted.


class _Switch:
    """Stands where keripy's Manager keeps its encrypter or decrypter, and forwards to the real
    one unless this thread is inside :func:`transient`."""

    def __init__(self, real):
        self._real = real
        self._local = threading.local()

    def __getattr__(self, name):
        over = getattr(self._local, "over", None)
        return getattr(self._real if over is None else over, name)

    def __bool__(self) -> bool:
        return True


class _Either:
    """A decrypter that tries the transient key and then the passcode's."""

    def __init__(self, first, second):
        self._first, self._second = first, second

    def decrypt(self, **kwa):
        try:
            return self._first.decrypt(**kwa)
        except ValueError:  # libsodium's refusal of a cipher under the other key
            return self._second.decrypt(**kwa)


def install_switches(box) -> None:
    """Put the per-thread switches in place, once per open."""
    mgr = box._hby.mgr
    if not isinstance(mgr.encrypter, _Switch):
        mgr.encrypter = _Switch(mgr.encrypter)
    if not isinstance(mgr.decrypter, _Switch):
        mgr.decrypter = _Switch(mgr.decrypter)


@dataclass(frozen=True)
class Transient:
    """The two key pairs in play inside :func:`transient`."""
    encrypter: object
    decrypter: object
    passcode_encrypter: object
    passcode_decrypter: object


def _pair(box, key: bytes) -> Transient:
    seed = hashlib.blake2b(key, digest_size=32, key=b"heti-next-transient-v1").digest()
    signer = signing.Signer(raw=seed, code=MtrDex.Ed25519_Seed, transferable=True)
    return Transient(encrypter=signing.Encrypter(verkey=signer.verfer.qb64),
                     decrypter=signing.Decrypter(seed=signer.qb64),
                     passcode_encrypter=box._hby.mgr.encrypter._real,
                     passcode_decrypter=box._hby.mgr.decrypter._real)


@contextlib.contextmanager
def transient(box, key: bytes):
    """Make this thread's keystore writes and reads use a key derived from the recovery code."""
    pair = _pair(box, key)
    mgr = box._hby.mgr
    # Writes are what must change; reads fall back to the passcode, because keripy reads its
    # root salt and the identifier's existing keys inside the same span.
    mgr.encrypter._local.over = pair.encrypter
    mgr.decrypter._local.over = _Either(pair.decrypter, pair.passcode_decrypter)
    try:
        yield pair
    finally:
        mgr.encrypter._local.over = mgr.decrypter._local.over = None


def unseal_into_keystore(lockbox, aid: str, *, recovery: str | None = None,
                         encrypter=None) -> None:
    """Put this identifier's committed successor signers where keripy rotates from.

    Inside :func:`transient` the caller passes that span's encrypter, so the unsealed key is
    written under the recovery code's key rather than the passcode's. Without one it is written
    under the passcode, which is only right for a caller that means to plant it (a test)."""
    key = resolve(lockbox, recovery)
    mgr = lockbox._hby.mgr
    encrypter = encrypter if encrypter is not None else mgr.encrypter
    _, sealed = _stores(lockbox)
    for pub in committed_pubs(lockbox, aid):
        value = sealed.get(pub)
        if value is None:
            continue  # A pre-code salty identifier already holds its successor in the keystore.
        try:
            data = bytes.fromhex(value)
            if len(data) < pysodium.crypto_secretbox_NONCEBYTES + pysodium.crypto_secretbox_MACBYTES:
                # pysodium checks a short nonce with TypeError, which UNREADABLE does not hold,
                # so a truncated record is refused here as the damage it is.
                raise ValueError("the sealed record is shorter than a nonce and a tag")
            seed = pysodium.crypto_secretbox_open(data[pysodium.crypto_secretbox_NONCEBYTES:],
                                                   data[:pysodium.crypto_secretbox_NONCEBYTES],
                                                   key)
            signer = signing.Signer(qb64b=seed)
        except UNREADABLE as failure:
            # The key was already proved against the check value, so a record that will not open
            # under it is damaged rather than opened with the wrong code.
            raise errors.SEALED_KEY_UNREADABLE(pub=pub, cause=f"{type(failure).__name__}") \
                from failure
        if signer.verfer.qb64 != pub:
            # The seal authenticates the bytes, not which entry they were filed under; a seed
            # filed under the wrong public key must not reach keripy as if it were that key.
            raise errors.WRONG_RECOVERY()
        mgr.ks.pris.pin(pub, signer, encrypter=encrypter)


def clear_unsealed(box, pubs: tuple[str, ...]) -> None:
    for pub in pubs:
        box._hby.mgr.ks.pris.rem(pub)


def sealed_pubs(box, aid: str) -> tuple[str, ...]:
    _, sealed = _stores(box)
    return tuple(pub for pub in committed_pubs(box, aid) if sealed.get(pub) is not None)


def retire(box, pubs: tuple[str, ...]) -> None:
    _, sealed = _stores(box)
    for pub in pubs:
        sealed.rem(pub)
