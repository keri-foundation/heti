"""Failure isolation and input boundaries for the KERI 1.x holder."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from bakobo.errors import BakoboError
from keri import kering
from keri.core import coring, eventing, serdering, signing

from heti.anchored.interop import keri1
from heti.anchored.produce import errors


FIXTURES = json.loads(
    (Path(__file__).resolve().parents[1] / "fixtures" / "keri1"
     / "signify-salty-62a646f.json").read_text()
)
VECTORS = FIXTURES["vectors"]
WITNESSED = FIXTURES["witnessed"]


def _message(serder, signer):
    return eventing.messagize(
        serder, sigers=[signer.sign(ser=serder.raw, index=0)],
        gvrsn=kering.Vrsn_1_0,
    )


@pytest.fixture
def holder(tmp_path, passcode):
    with keri1.Holder.create(path=tmp_path / "holder", passcode=passcode) as opened:
        yield opened


@pytest.mark.parametrize("bran", [None, "!" * 21, "é" * 21])
def test_invalid_bran_shapes_are_rejected(bran):
    with pytest.raises(BakoboError) as caught:
        keri1.signify_keys(bran=bran, sxlt=VECTORS[0]["sxlt"])
    assert caught.value.code == keri1.BRAN_MALFORMED.code


@pytest.mark.parametrize("sxlt", [None, "bad", "1AAH" + "!" * 96, "x" * 1000000])
def test_malformed_sealed_salt_is_rejected(sxlt):
    with pytest.raises(BakoboError) as caught:
        keri1.signify_keys(bran=VECTORS[0]["bran"], sxlt=sxlt)
    assert caught.value.code == keri1.SEALED_SALT_UNOPENED.code


def test_create_checks_the_passcode_and_location(tmp_path, passcode):
    with pytest.raises(TypeError):
        keri1.Holder.create(path=tmp_path / "holder", passcode=None)
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=tmp_path / "holder", passcode="short")
    assert caught.value.code == errors.SHORT_PASSCODE.code
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=tmp_path / "absent" / "holder", passcode=passcode)
    assert caught.value.code == "e.state.missing.parent.f"
    with keri1.Holder.create(path=tmp_path / "holder", passcode=passcode) as holder:
        holder.close()
        holder.close()
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=tmp_path / "holder", passcode=passcode)
    assert caught.value.code == "e.state.conflict.lockbox.exists.f"


def test_open_requires_a_store_and_the_right_passcode(tmp_path, passcode):
    with pytest.raises(TypeError):
        keri1.Holder.open(path=tmp_path / "holder", passcode=None)
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.open(path=tmp_path / "holder", passcode=passcode)
    assert caught.value.code == "e.state.missing.lockbox.f"
    with keri1.Holder.create(path=tmp_path / "holder", passcode=passcode):
        pass
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.open(path=tmp_path / "holder", passcode="wrong-passcode-abcdefgh")
    assert caught.value.code == "e.id.invalid.passcode.f"
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.open(path=tmp_path / "holder", passcode="short")
    assert caught.value.code == "e.id.invalid.passcode.f"


def test_unwritable_holder_path_fails_closed(tmp_path, passcode):
    (tmp_path / "file").write_text("occupied")
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=tmp_path / "file", passcode=passcode)
    assert caught.value.code == "e.env.filesystem.f"


@pytest.mark.parametrize("link", ["keri", "keri/ks", "keri/db", "keri/cf", "keri/reg"])
def test_a_store_directory_that_is_a_symlink_is_refused(tmp_path, passcode, link):
    home = tmp_path / "holder"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (home / link).parent.mkdir(parents=True, exist_ok=True)
    (home / link).symlink_to(elsewhere, target_is_directory=True)

    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=home, passcode=passcode)

    assert caught.value.code == "e.env.filesystem.f"
    assert list(elsewhere.iterdir()) == []


@pytest.mark.parametrize("swapped", ["keri/db", "keri/reg"])
def test_a_store_directory_swapped_for_a_symlink_while_opening_is_refused(
        tmp_path, passcode, monkeypatch, swapped):
    home = tmp_path / "holder"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    makedirs = keri1.os.makedirs

    def makedirs_then_swap(path, *args, **kwargs):
        makedirs(path, *args, **kwargs)
        if Path(path).name == "cf" and not (home / swapped).is_symlink():
            (home / swapped).mkdir(parents=True, exist_ok=True)
            (home / swapped).rename(tmp_path / "moved")
            (home / swapped).symlink_to(elsewhere, target_is_directory=True)

    monkeypatch.setattr(keri1.os, "makedirs", makedirs_then_swap)
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=home, passcode=passcode)

    assert caught.value.code == "e.env.filesystem.f"


def test_a_registry_store_keripy_relocated_is_refused(tmp_path, passcode, monkeypatch):
    closed = []

    class Relocated:
        path = str(tmp_path / "unrelated" / ".keri" / "reg" / "holder")

        def __init__(self, **_):
            pass

        def close(self):
            closed.append(True)

    monkeypatch.setattr(keri1.vdr_eventing, "Reger", Relocated)
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=tmp_path / "holder", passcode=passcode)
    assert caught.value.code == "e.env.filesystem.f"
    assert closed == [True]


@pytest.mark.parametrize("store", ["ks", "db", "cf"])
def test_relocated_store_is_closed_and_rejected(tmp_path, passcode, monkeypatch, store):
    closed = []

    class Relocated:
        def __init__(self, *, headDirPath, **_):
            root = Path(headDirPath) / "keri"
            self.ks = SimpleNamespace(path=str(root / "ks" / "holder"))
            self.db = SimpleNamespace(path=str(root / "db" / "holder"))
            self.cf = SimpleNamespace(path=str(root / "cf" / "holder.json"))
            getattr(self, store).path = "/elsewhere/store"

        def close(self):
            closed.append(True)

    monkeypatch.setattr(keri1.habbing, "Habery", Relocated)
    with pytest.raises(BakoboError) as caught:
        keri1.Holder.create(path=tmp_path / "holder", passcode=passcode)
    assert caught.value.code == "e.env.filesystem.f"
    assert closed == [True]


def test_only_nontransferable_state_is_not_adoptable(holder):
    signer = signing.Signer(transferable=False)
    serder = eventing.incept(
        keys=[signer.verfer.qb64], ndigs=[], code=coring.MtrDex.Ed25519N,
        version=kering.Vrsn_1_0, kind=kering.Kinds.json,
    )
    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=VECTORS[0]["bran"], sxlt=VECTORS[0]["sxlt"],
                     kel=_message(serder, signer))
    assert caught.value.code == keri1.KEL_UNVERIFIED.code
    assert holder.aids() == ()


def test_parser_failure_is_reported_as_unverified(holder, monkeypatch):
    def fail(*_):
        raise ValueError("private parser text")

    monkeypatch.setattr(keri1, "_parse", fail)
    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=VECTORS[0]["bran"], sxlt=VECTORS[0]["sxlt"],
                     kel=VECTORS[0]["icp_raw"].encode())
    assert caught.value.code == keri1.KEL_UNVERIFIED.code
    assert holder.aids() == ()


def test_key_mismatch_names_every_established_prefix(holder):
    kel = (VECTORS[1]["icp_raw"] + VECTORS[2]["icp_raw"]).encode()
    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=VECTORS[0]["bran"], sxlt=VECTORS[0]["sxlt"], kel=kel)
    assert caught.value.code == keri1.KEYS_DO_NOT_CONTROL.code
    assert all(vector["prefix"] in str(caught.value) for vector in VECTORS[1:])
    assert holder.aids() == ()


def test_an_advanced_kel_is_refused_by_name(holder):
    vector = VECTORS[0]
    _, signer, _ = keri1._signers(vector["bran"], vector["sxlt"])
    inception = serdering.SerderKERI(raw=vector["icp_raw"].encode())
    interaction = eventing.interact(
        pre=inception.pre, dig=inception.said, sn=1,
        version=kering.Vrsn_1_0, kind=kering.Kinds.json,
    )
    kel = vector["icp_raw"].encode() + _message(interaction, signer)
    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=kel)
    assert caught.value.code == keri1.ROTATED_UNSUPPORTED.code
    assert holder.aids() == ()


def test_matching_current_key_with_wrong_next_commitment_is_refused(holder):
    vector = VECTORS[0]
    _, current, _ = keri1._signers(vector["bran"], vector["sxlt"])
    other = signing.Signer()
    inception = eventing.incept(
        keys=[current.verfer.qb64],
        ndigs=[coring.Diger(ser=other.verfer.qb64b).qb64],
        code=coring.MtrDex.Blake3_256,
        version=kering.Vrsn_1_0, kind=kering.Kinds.json,
    )
    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"],
                     kel=_message(inception, current))
    assert caught.value.code == keri1.KEYS_DO_NOT_CONTROL.code
    assert holder.aids() == ()


def test_failed_reproduction_removes_its_hab(holder, monkeypatch):
    vector = VECTORS[0]
    original = holder._hby.makeHab

    def wrong_next(**kwargs):
        kwargs["secrecies"][1] = [signing.Signer().qb64]
        return original(**kwargs)

    monkeypatch.setattr(holder._hby, "makeHab", wrong_next)
    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"],
                     kel=vector["icp_raw"].encode())
    assert caught.value.code == keri1.KEYS_DO_NOT_CONTROL.code
    assert holder.aids() == ()


def test_failed_holder_replay_removes_its_hab(holder, monkeypatch):
    vector = VECTORS[0]

    def fail(**_):
        raise ValueError("private parser text")

    monkeypatch.setattr(holder._hby.psr, "parse", fail)
    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"],
                     kel=vector["icp_raw"].encode())
    assert caught.value.code == keri1.KEL_UNVERIFIED.code
    assert holder.aids() == ()


def test_witness_receipts_are_kept_in_the_holder(holder):
    aid = holder.adopt(
        bran=WITNESSED["bran"], sxlt=WITNESSED["sxlt"],
        kel=WITNESSED["kel_cesr"].encode(),
    )
    said = holder._hby.habs[aid].kever.serder.said
    assert len(holder._hby.db.wigs.get(keys=(aid, said))) == 6
