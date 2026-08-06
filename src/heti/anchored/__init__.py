"""heti's anchored-evidence bundle.

The KEL/TEL apparatus that ties a signing event to key-state sequence, so a signature can be
placed against the key state that was authoritative at a point in an identifier's own history —
which ephemeral evidence cannot do at all (``this.i`` @z5n3rp).

Two halves with different needs (@k7t2mq): :mod:`heti.anchored.consume` replays anyone's KEL and
needs no secrets, while the produce half maintains your own and holds a keystore. The consume half
is keystore-free and boundary-enforced (@r5w4np): it must not import the produce half.

This bundle is a sibling of ``heti.ephemeral``, not a layer above it (@vyv56d), and may reuse it.
"""
