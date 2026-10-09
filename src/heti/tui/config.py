"""The standing witness set: one file a person writes, and the copy each lockbox keeps.

`this.i` @7trt3us8. Every ``mint`` used to name its witnesses and its toad on the command line,
which is the notary re-selected for every house; a person picks the notaries they trust once and
refers to them afterwards. So heti the **application** carries a default set, under
``~/.config/heti``, and ``create`` copies that file into the new lockbox.

**A copy, not a reference.** After creation the lockbox's own copy is the only thing consulted:
there is no runtime precedence, no fallback, and no second source of truth. The application file
is a template for new lockboxes rather than a source of truth for existing ones — a reference
would let an edit here silently change what an existing lockbox mints under, retroactively and
invisibly, which is the one thing @7trt3us8 rejects everywhere it looks. The tradeoff it names is
that somebody editing this file will expect existing lockboxes to follow, so the screen that
takes a copy has to say that it took one.

**Reading the file is the library's; copying it is the TUI's.** The parser, :class:`Settings`
and the two codes a mistyped file raises live in :mod:`heti.config` since @5lz940sh made them
library surface, and this module imports them from there rather than keeping a copy. What stays
here is what only the application does: where a lockbox keeps its copy, and taking one. Nothing
under ``heti.anchored`` or ``heti.ephemeral`` may import either module, parse TOML, or name the
file (``tests/test_config_quarantine.py``); what the library does with a lockbox's copy is carry
it into a backup as one more opaque file under the home, which is what ``archive._tree`` already
does for everything there.
"""

from __future__ import annotations

import os

from heti.anchored.produce import errors as produce_errors
from heti.config import (
    DEFAULT_LANGUAGE,
    FILE,
    FOLDER,
    Settings,
    application_file,
    language_of,
    min_witnesses_of,
    read,
)

__all__ = ["DEFAULT_LANGUAGE", "FILE", "FOLDER", "Settings", "application_file", "copy_into",
           "language_of", "lockbox_file",
           "min_witnesses_of", "read"]


def lockbox_file(home: str) -> str:
    """Where a lockbox keeps its own copy: the top of the home, beside keripy's ``keri`` tree.

    At the top rather than inside ``keri`` because heti owns the home and keripy owns that
    subtree, and because a backup is the whole home — so the copy travels with the lockbox for
    free, which is what makes a restored lockbox mint under the set it was created with.
    """
    return os.path.join(home, FILE)


def copy_into(home: str, settings: Settings) -> str:
    """Put a copy of ``settings`` inside the lockbox at ``home``, and say where it went.

    The bytes as they were read, never re-serialized: a rewritten file would drop the person's
    comments and reorder their choices, and heti has no business editing a file it was handed.
    """
    where = lockbox_file(home)
    try:
        with open(where, "wb") as sink:
            sink.write(settings.raw)
    except OSError as failure:
        raise produce_errors.FILESYSTEM_REFUSED(
            path=where, cause=failure.strerror or str(failure),
        ) from failure
    return where
