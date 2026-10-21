"""Remote key state read after a restart: what is on disk answers, not only what is in memory.

keripy's ``basing.statedict`` reads through to the database on ``[]`` and on ``in`` and not on
``.get``, so in a freshly opened lockbox ``kevers.get`` answers ``None`` for every identifier not
yet touched since the open — every remote one. A grant to a holder resolved before a restart went
out without its sealed registry salt, and the holder's later presentations were refused for want
of a blinder (imbu, ad3b07c). Each test here reopens a lockbox holding a remote identifier's KEL and
asks one of the paths that used to read it through ``.get``.
"""

import ast
import pathlib
from types import SimpleNamespace

import pytest
from keri.core import Blinder
from keri.core.signing import Decrypter

from heti.anchored import produce
from heti.anchored.produce import grouping, ipex, keripatch, readthrough, registries, verifying

from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)
SRC = pathlib.Path(produce.__file__).parents[2]


@pytest.fixture
async def holding(tmp_path, passcode, recovery):
    """The holder's own lockbox, open throughout, so its keys can open what it is handed."""
    with produce.Lockbox.create(path=str(tmp_path / "holding"), passcode=passcode,
                                recovery=recovery) as opened:
        yield opened, await opened.mint(**NONE)


@pytest.fixture
async def restarted(home, passcode, recovery, holding):
    """An issuer's lockbox that resolved the holder, issued to it, and was then closed and reopened.

    The precondition is asserted, not assumed: if keripy's ``.get`` ever reads through, this
    fixture fails and says the helper can go.
    """
    _, holder = holding
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        issuer = await box.mint(alias="issuer", **NONE)
        kel = b"".join(bytes(message) for message in holding[0]._hby.db.clonePreIter(pre=holder.aid))
        box._hby.psr.parse(ims=bytearray(kel))
        assert box._hby.kevers.get(holder.aid) is not None, "resolved before the restart"
        schema = box.learn_schema(raw=SCHEMA_RAW)
        issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        assert dict.get(reopened._hby.kevers, holder.aid) is None, "nothing remote in memory yet"
        assert reopened._hby.kevers.get(holder.aid) is None, "keripy's .get still misses"
        yield SimpleNamespace(box=reopened, issuer=reopened.facet(aid=issuer.aid),
                              holder=holder, issuance=issuance)


def _current(holder):
    return holder._lockbox._hby.kevers[holder.aid]


async def test_the_helper_reads_a_remote_kever_through_and_answers_none_for_a_stranger(restarted):
    kevers = restarted.box._hby.kevers
    kever = readthrough.kever(kevers, restarted.holder.aid)
    assert kever.prefixer.qb64 == restarted.holder.aid
    assert readthrough.kever(kevers, restarted.issuer.aid).prefixer.qb64 == restarted.issuer.aid
    assert readthrough.kever(kevers, "E" + "A" * 43) is None


async def test_a_grant_after_a_restart_hands_the_holder_its_sealed_salt(restarted):
    """The defect itself: the holder resolved before the restart is still sealed to."""
    grant = restarted.issuer.grant(recipient=restarted.holder.aid, issuance=restarted.issuance)
    (sealed,) = ipex._exn(grant).serder.sad["a"]["sealed"]
    hab = restarted.holder._lockbox._hby.habs[restarted.holder.aid]
    signer = hab.ks.pris.get(hab.kever.verfers[0].qb64, decrypter=hab.mgr.decrypter)
    salt = Decrypter(seed=signer.qb64b).decrypt(qb64=sealed).qb64
    derived = Blinder.blind(salt=salt, sn=1, acdc=restarted.issuance.said, state="issued")
    assert derived.qb64 == restarted.issuance.blinder


async def test_issuance_after_a_restart_still_knows_the_issuees_keys(restarted):
    """The issuance-time seal check is run, not silently skipped as for an unresolved issuee."""
    keys = tuple(verfer.qb64 for verfer in _current(restarted.holder).verfers)
    assert registries._known_keys(restarted.box, restarted.holder.aid) == keys


async def test_the_head_of_a_remote_kel_survives_a_restart(restarted):
    kever = _current(restarted.holder)
    assert restarted.box._head(restarted.holder.aid) == (kever.sn, kever.serder.said)


async def test_a_group_acts_landing_is_read_through_after_a_restart(restarted):
    """Both group predicates ask whether an event already stands in a KEL this lockbox holds."""
    landed = SimpleNamespace(gid=restarted.holder.aid, said=_current(restarted.holder).serder.said)
    assert grouping._resuming(restarted.box, landed)
    assert grouping._landed_tel(restarted.box, landed)


async def test_the_witness_list_shortcut_is_taken_after_a_restart(restarted, monkeypatch):
    """keripatch reads current witnesses off the kever rather than walking the KEL."""
    def walked(*_):
        raise AssertionError("fell back to keripy's walk")

    monkeypatch.setattr(keripatch, "ORIGINAL_WITNESS_STATE", walked)
    kevery = SimpleNamespace(kevers=restarted.box._hby.kevers)
    assert keripatch.witness_state(kevery, restarted.holder.aid, 0) == []


class _AfterRestart(dict):
    """keripy's statedict as a reopened lockbox has it: ``[]`` and ``in`` answer, ``.get`` does not."""

    def get(self, key, default=None):
        return default


def test_a_delegators_identity_is_read_through():
    database = SimpleNamespace(kevers=_AfterRestart(Edelegate=SimpleNamespace(delpre="Eboss")))
    assert verifying._delegator(database, "Edelegate") == "Eboss"
    assert verifying._delegator(database, "Enobody") is None


def test_every_stored_key_state_is_read_through(restarted):
    known = dict(readthrough.stored(restarted.box._hby.kevers))
    assert {restarted.holder.aid, restarted.issuer.aid} <= set(known)
    assert known[restarted.holder.aid].prefixer.qb64 == restarted.holder.aid


def test_a_stored_state_keripy_cannot_rebuild_is_skipped_as_in_skips_it():
    kevers = _AfterRestart(Eheld=SimpleNamespace())
    kevers.db = SimpleNamespace(states=SimpleNamespace(
        getTopItemIter=lambda: iter([(("Eheld",), None), (("Elost",), None)])))
    assert [aid for aid, _ in readthrough.stored(kevers)] == ["Eheld"]


def _misreads(tree: ast.AST, methods):
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in methods):
            owner = node.func.value
            name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", None)
            if name == "kevers":
                yield node.lineno


def test_no_source_reads_kevers_in_a_way_that_misses_after_a_restart():
    """The guard. ``.get`` misses everywhere. Iteration misses in the produce half, whose stores
    persist; the consume half replays into a scratch store, where everything is in memory."""
    found = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        produce_half = "produce" in path.relative_to(SRC).parts
        methods = {"get", "items", "values", "keys"} if produce_half else {"get"}
        found += [f"{path.relative_to(SRC)}:{line}" for line in _misreads(tree, methods)]
    assert found == [], f"read kevers through heti.anchored.produce.readthrough instead: {found}"


def test_the_guard_sees_each_spelling():
    tree = ast.parse("a.kevers.get(x)\nkevers.items()\nself.db.kevers.values()\nother.get(x)\n")
    assert list(_misreads(tree, {"get", "items", "values"})) == [1, 2, 3]
