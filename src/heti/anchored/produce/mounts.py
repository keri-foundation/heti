"""Whether a lockbox's store would sit on a local disk, asked of the kernel (@50ccwdj4).

LMDB's documentation forbids remote filesystems outright — "Do not use LMDB databases on remote
filesystems, even between processes on the same host. This breaks flock() on some OSes, possibly
memory map sync, and certainly sync between programs on different hosts." — and a lockbox is two
LMDB environments holding key material. Being able to write somewhere (@4ee64h25) is not the same
as being safe to keep a memory-mapped database there, so this is a separate question with its own
refusal.

The answer is the kernel's, through ``statfs(2)``: on Linux its filesystem magic number, matched
against the network and cluster filesystems and FUSE; on macOS the ``MNT_LOCAL`` bit, which says
it in one place. Where heti has no way to ask, or the asking fails, the answer is a refusal rather
than an assumption.
"""

from __future__ import annotations

import ctypes
import os
import pathlib
import struct
import sys

from heti.anchored.produce import errors

__all__ = ["demand_local"]

_REMOTE_MAGIC = {
    0x6969: "NFS",
    0x517B: "SMB",
    0xFF534D42: "CIFS",
    0xFE534D42: "SMB2",
    0x01021997: "9p",
    0x00C36400: "Ceph",
    0x5346414F: "AFS",
    0x6B414653: "AFS",
    0x73757245: "Coda",
    0x7461636F: "OCFS2",
    0x01161970: "GFS2",
    0x0BD00BD0: "Lustre",
    0x564C: "NCP",
    # One number for every FUSE filesystem, so sshfs and gocryptfs look alike from here, and
    # whether either honours LMDB's locks is up to its daemon. Refused wholesale (@50ccwdj4).
    0x65735546: "FUSE",
}
"""Linux ``f_type`` values for filesystems whose bytes live, or may live, on another machine."""

_LINUX_SIZE = 512
"""Room for Linux's ``struct statfs`` (120 bytes on 64-bit), with margin for any architecture."""

_DARWIN_SIZE = 2168
_DARWIN_FLAGS = 64
_DARWIN_NAME = 72
_MNT_LOCAL = 0x00001000
"""macOS's 64-bit-inode ``struct statfs``: its size, where ``f_flags`` and ``f_fstypename`` sit,
and the flag that says the filesystem is stored locally (``<sys/mount.h>``)."""


def demand_local(*, path: str) -> None:
    """Refuse unless ``path`` would be on a local filesystem.

    The question is asked of the nearest directory that already exists, so nothing has to be made
    before it is answered, and a mount point — always a directory that is already there — is
    seen wherever it is.
    """
    probe = _PROBES.get(_platform())
    if probe is None:
        raise errors.UNVERIFIED_FILESYSTEM(
            path=path, cause=f"heti has no way to ask the {_platform()} kernel what filesystem "
                             "a path is on",
        )
    asked = _nearest(path)
    try:
        kind = probe(_libc(), os.fsencode(asked))
    except OSError as failure:
        raise errors.UNVERIFIED_FILESYSTEM(
            path=path, cause=failure.strerror or str(failure),
        ) from failure
    if kind is not None:
        raise errors.REMOTE_FILESYSTEM(path=path, kind=kind)


def _nearest(path: str) -> str:
    """The nearest directory on the way up from ``path`` that exists, which is what statfs can ask.

    Only absence climbs. ``Path.exists()`` reads any error as absence, so an EIO at an existing
    network mount would climb past it to a local parent and report that instead; any error but
    absence is the probe failing, and refuses as unverified.
    """
    where = pathlib.Path(path)
    while True:
        try:
            os.stat(where)
        except (FileNotFoundError, NotADirectoryError):
            where = where.parent
            continue
        except OSError as failure:
            raise errors.UNVERIFIED_FILESYSTEM(
                path=path, cause=failure.strerror or str(failure),
            ) from failure
        return str(where)


def _statfs(call, asked: bytes, size: int) -> ctypes.Array:
    buffer = ctypes.create_string_buffer(size)
    if call(asked, buffer) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return buffer


def _linux(libc, asked: bytes) -> str | None:
    """The network filesystem ``asked`` is on, or ``None`` for one this table does not name.

    ``f_type`` is the first member of the struct and its low 32 bits are the magic number on
    every little-endian architecture."""
    buffer = _statfs(libc.statfs, asked, _LINUX_SIZE)
    return _REMOTE_MAGIC.get(ctypes.c_ulong.from_buffer(buffer).value & 0xFFFFFFFF)


def _darwin(libc, asked: bytes) -> str | None:
    """The filesystem's own name when the kernel does not call it local, else ``None``.

    On x86-64 the 64-bit-inode struct is reached through ``statfs$INODE64``; on Apple silicon
    plain ``statfs`` already is that one."""
    try:
        call = getattr(libc, "statfs$INODE64")
    except AttributeError:
        call = libc.statfs
    raw = _statfs(call, asked, _DARWIN_SIZE).raw
    (flags,) = struct.unpack_from("=I", raw, _DARWIN_FLAGS)
    if flags & _MNT_LOCAL:
        return None
    return raw[_DARWIN_NAME:_DARWIN_NAME + 16].split(b"\0", 1)[0].decode(errors="replace")


_PROBES = {"linux": _linux, "darwin": _darwin}


def _platform() -> str:
    return sys.platform


def _libc():
    return ctypes.CDLL(None, use_errno=True)
