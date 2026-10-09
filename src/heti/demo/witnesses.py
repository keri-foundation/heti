"""Where the demo's witnesses used to live, kept for the callers outside heti that import them here.

The class is :class:`heti.testing.TemporaryWitnesses` now (`this.i` @5qnlx0wr), and heti itself
imports it from there. Code outside heti imports ``Witnesses``, ``free_port`` and
``open_witness_stores`` from this module, so the old names stay, as the same objects rather than a
second implementation.
"""

from heti.testing.witnesses import TemporaryWitnesses as Witnesses
from heti.testing.witnesses import free_port, open_witness_stores

__all__ = ["Witnesses", "free_port", "open_witness_stores"]
