"""Where replay accumulates: a memory-mapped keripy database with nothing outside it.

Verification consults no peer, but it is not free of the filesystem API. keripy's ``Kevery`` walks
a stream into a ``Baser``, and LMDB has no anonymous mode, so replay needs a *path* — which is a
much smaller concession than it sounds, because LMDB is memory-mapped and the path can be
RAM-backed. Measured, an environment costs about what the replay it hosts costs, and no disk is
touched (``this.i`` @wklziv).

The one thing worth being careful about: keripy inherits ``TMPDIR``, and on a box where that names
a real filesystem the same code would write to disk. So heti chooses the directory rather than
accepting whatever the environment happens to say.
"""

from __future__ import annotations

import pathlib
import tempfile
from contextlib import contextmanager

from keri.db import basing

from heti.anchored import stores

RAM_DIRS = (
    pathlib.Path("/dev/shm"),  # ~74fj
    pathlib.Path("/run/shm"),
    pathlib.Path(tempfile.gettempdir()),
)
"""Candidate homes for a scratch environment, best first.

``/dev/shm`` is tmpfs by definition on Linux. The system temp directory is tmpfs on most
platforms heti targets and is the honest fallback everywhere else — it is a real path either way,
which is why this list exists rather than a bare ``gettempdir()``.
"""


def _ram_dir() -> str:
    """The best available home. Never empty: the last candidate is the system temp directory."""
    return str([candidate for candidate in RAM_DIRS if candidate.is_dir()][0])


@contextmanager
def scratch():
    """Yield a keripy database for one verification, and remove it afterwards.

    Nothing here outlives the caller: the environment is created for this replay, holds only what
    this evidence established, and is torn down on the way out — including when the body raises,
    since a failed verification leaks exactly as badly as a successful one.
    """
    with tempfile.TemporaryDirectory(prefix="heti-scratch-", dir=_ram_dir()) as home:
        # Mapped like every other store heti opens: a replay holds an issuer's whole KEL, and
        # keri-bench's reached 78 MB at 24,681 credentials (@023sxlw5).
        with stores.opening(basing.Baser, where=home) as size:
            db = basing.Baser(name="scratch", temp=False, headDirPath=home, reopen=True)
        stores.held(db, size)
        try:
            yield db
        finally:
            db.close(clear=True)
