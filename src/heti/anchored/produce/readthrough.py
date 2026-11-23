"""Reading keripy's key-state map so the database answers, not only what happens to be in memory.

keripy's ``basing.statedict`` reads through to the database on ``[]`` and on ``in``, and not on
``.get`` or on iteration, which see memory alone. A freshly opened lockbox has in memory only its
own identifiers' key state, so after a restart ``kevers.get`` answered ``None`` for every remote
identifier resolved before it. A grant then went to a holder without its sealed registry salt, and
the holder's presentations were refused for want of a blinder (imbu ad3b07c).

Every read of ``kevers`` in heti that is not a bare ``[]`` or ``in`` goes through here.
``tests/produce/test_readthrough.py`` holds the guard that keeps it that way.
"""

from __future__ import annotations


def kever(kevers, aid: str):
    """``aid``'s kever, loaded from the database if it is not in memory, or None if not held."""
    return kevers[aid] if aid in kevers else None

