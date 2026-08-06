"""The scratch keripy environment replay accumulates into (`this.i` @wklziv, as nuanced).

Verification consults no peer, but it is not free of the filesystem API: keripy's `Kevery` writes
into a `Baser`, and LMDB has no anonymous mode, so replay needs a *path* even though it never
needs a network. These tests pin the two properties that makes acceptable — the path is
RAM-backed, and nothing outlives the call that made it.
"""

import pathlib

from heti.anchored.consume.scratch import RAM_DIRS, scratch


def test_a_scratch_environment_is_ram_backed_not_on_disk():
    # The claim this defends: an environment costs about what the replay costs and touches no
    # disk. On a box where TMPDIR is a real filesystem, inheriting it would quietly break that.
    with scratch() as env:
        path = pathlib.Path(env.path).resolve()
    assert any(path.is_relative_to(candidate) for candidate in RAM_DIRS if candidate.exists()), (
        f"{path} is not under a RAM-backed directory"
    )


def test_the_environment_is_removed_when_the_caller_is_done_with_it():
    with scratch() as env:
        path = pathlib.Path(env.path)
        assert path.exists()
    assert not path.exists(), "a scratch environment outliving its call is a leak"


def test_it_is_removed_even_when_the_body_raises():
    try:
        with scratch() as env:
            path = pathlib.Path(env.path)
            raise RuntimeError("verification failed")
    except RuntimeError:
        pass
    assert not path.exists()


def test_two_scratch_environments_do_not_share_state():
    with scratch() as first, scratch() as second:
        assert first.path != second.path


def test_a_scratch_environment_can_actually_accept_a_replay():
    from keri.core import Kevery, Parser

    from heti.testing import Baseline

    kel = Baseline.inception(witnesses=2, tally=1).interact()
    with scratch() as env:
        kevery = Kevery(db=env, lax=False, local=False)
        Parser().parse(ims=bytearray(kel.stream()), kvy=kevery, local=False)
        kevery.processEscrows()
        assert kevery.kevers[kel.aid].sn == 1
