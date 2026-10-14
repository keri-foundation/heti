"""Holding and presenting a credential Veridian holds, from heti's KERI 1.x holder (`this.i` @7sh085tq).

The fixtures under ``tests/fixtures/keri1/m2`` are a live G17 run, byte for byte: a SEDI-shaped
1.x credential issued over KERIA by a signify-ts issuer, admitted by Veridian's own core, then
exported from the holder's KERIA agent (``credential.cesr``), with the holder's KEL as a witness
served it and the bran and sealed salt Veridian kept for it (``holder.json``). The schema is the
1.x profile of the SEDI SAM core schema the run issued against. Nothing here was produced by heti,
so a test passing says heti accepts what the deployed 1.x stack emits.

The grant's oracle is the keripy fork's stock 1.x ``Exchanger``, not heti: a grant heti alone
can read would show nothing about whether a 1.x verifier can. The live counterpart, KERIA
admitting heti's grant, is the G17 harness's M3 in keri-conformance-suite.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib

import pytest
from bakobo.errors import BakoboError
from keri.app import habbing
from keri.core import parsing, serdering
from keri.kering import Vrsn_1_0
from keri.peer import exchanging

from heti.anchored.interop import keri1

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "keri1"
M2 = FIXTURES / "m2"
HOLDER = json.loads((M2 / "holder.json").read_text())
CREDENTIAL = (M2 / "credential.cesr").read_bytes()
HOLDER_KEL = (M2 / "holder-kel.cesr").read_bytes()
SCHEMA = (FIXTURES / "sedi-core-1x.schema.json").read_bytes()
SAID = "EEV6iE0GSbHV0vVk8iebw-zG877SGmfCRVjV2KRBhpFs"
ISSUER = "EAMeBT18-7V_6zJ9ODq65DB59cmsukDET5C0JQnyKhKr"
OFFLINE = json.loads((FIXTURES / "signify-salty-62a646f.json").read_text())["vectors"]
VERIFIER = OFFLINE[2]["prefix"]


@pytest.fixture
def holder(tmp_path, passcode):
    with keri1.Holder.create(path=str(tmp_path / "keri1"), passcode=passcode) as opened:
        yield opened


@pytest.fixture
def adopted(holder):
    return holder.adopt(bran=HOLDER["bran"], sxlt=HOLDER["sxlt"], kel=HOLDER_KEL)


def test_the_live_veridian_holder_is_adopted(adopted):
    assert adopted == HOLDER["aid"]


def test_heti_holds_the_credential_veridian_holds(holder, adopted):
    said = holder.ingest(aid=adopted, credential=CREDENTIAL, schema=SCHEMA)

    assert said == SAID
    assert holder.credentials(aid=adopted) == (SAID,)


def test_ingesting_twice_holds_it_once(holder, adopted):
    holder.ingest(aid=adopted, credential=CREDENTIAL, schema=SCHEMA)
    holder.ingest(aid=adopted, credential=CREDENTIAL, schema=SCHEMA)

    assert holder.credentials(aid=adopted) == (SAID,)


def test_a_credential_issued_to_someone_else_is_refused(holder, adopted):
    other = OFFLINE[0]
    stranger = holder.adopt(bran=other["bran"], sxlt=other["sxlt"], kel=other["icp_raw"].encode())

    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=stranger, credential=CREDENTIAL, schema=SCHEMA)

    assert caught.value.code == keri1.ISSUEE_MISMATCH.code
    assert holder.credentials(aid=stranger) == ()


def test_a_credential_whose_attributes_were_altered_is_refused(holder, adopted):
    tampered = CREDENTIAL.replace(b'"1990-01-01"', b'"1980-01-01"', 1)
    assert tampered != CREDENTIAL, "the fixture's birthDate moved; update the tamper"

    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=adopted, credential=tampered, schema=SCHEMA)

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code
    assert holder.credentials(aid=adopted) == ()


def test_a_schema_that_is_not_the_credentials_schema_is_refused(holder, adopted):
    other = json.loads(SCHEMA)
    other["title"] = "Something else"
    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=adopted, credential=CREDENTIAL, schema=json.dumps(other).encode())

    assert caught.value.code == keri1.SCHEMA_MISMATCH.code


def test_an_oversized_credential_stream_is_refused_before_it_is_parsed(holder, adopted):
    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=adopted, credential=b"x" * (keri1.MAX_STREAM + 1), schema=SCHEMA)

    assert caught.value.code == keri1.STREAM_TOO_LARGE.code


def test_ingest_for_an_aid_the_holder_does_not_hold_is_refused(holder):
    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=HOLDER["aid"], credential=CREDENTIAL, schema=SCHEMA)

    assert caught.value.code == keri1.NOT_HELD.code


def test_granting_a_credential_not_held_is_refused(holder, adopted):
    with pytest.raises(BakoboError) as caught:
        holder.grant(aid=adopted, said=SAID, recipient=VERIFIER)

    assert caught.value.code == keri1.CREDENTIAL_NOT_HELD.code


def test_a_held_credential_its_issuer_revoked_is_not_granted(holder, adopted, monkeypatch):
    holder.ingest(aid=adopted, credential=CREDENTIAL, schema=SCHEMA)
    tever = next(iter(holder._reger.tevers.values()))
    issued = tever.vcState(SAID)
    monkeypatch.setattr(type(tever), "vcState",
                        lambda self, vcid: dataclasses.replace(issued, et="rev"))

    with pytest.raises(BakoboError) as caught:
        holder.grant(aid=adopted, said=SAID, recipient=VERIFIER)

    assert caught.value.code == keri1.CREDENTIAL_REVOKED.code


def test_a_held_credential_whose_registry_state_is_gone_is_not_granted(
        holder, adopted, monkeypatch):
    holder.ingest(aid=adopted, credential=CREDENTIAL, schema=SCHEMA)
    tever = next(iter(holder._reger.tevers.values()))
    monkeypatch.setattr(type(tever), "vcState", lambda self, vcid: None)

    with pytest.raises(BakoboError) as caught:
        holder.grant(aid=adopted, said=SAID, recipient=VERIFIER)

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code


def test_a_held_credential_whose_registry_is_gone_is_not_granted(holder, adopted, monkeypatch):
    holder.ingest(aid=adopted, credential=CREDENTIAL, schema=SCHEMA)
    monkeypatch.setattr(type(holder._reger), "tevers", property(lambda self: {}))

    with pytest.raises(BakoboError) as caught:
        holder.grant(aid=adopted, said=SAID, recipient=VERIFIER)

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code


def _stock_exchanger_accepts(grant: bytes) -> serdering.SerderKERI:
    """Parse ``grant`` as a stock keripy 1.x verifier would, and return the exn it logged.

    The verifier knows the holder's KEL (from the same witness stream) and nothing heti made."""
    with habbing.openHby(name="g17-verifier", temp=True) as hby:
        exc = exchanging.Exchanger(hby=hby, handlers=[])
        parser = parsing.Parser(version=Vrsn_1_0)
        parser.parse(ims=bytearray(HOLDER_KEL), kvy=hby.kvy, local=False)
        parser.parse(ims=bytearray(CREDENTIAL), kvy=hby.kvy, local=False)
        hby.kvy.processEscrows()
        assert HOLDER["aid"] in hby.kvy.kevers
        parser.parse(ims=bytearray(grant), kvy=hby.kvy, exc=exc, local=False)
        exn = serdering.SerderKERI(raw=bytes(grant))
        logged = hby.db.exns.get(keys=(exn.said,))
        assert logged is not None, "keripy's Exchanger did not verify and log heti's grant"
        return logged


def test_heti_grants_the_credential_as_a_stock_1x_ipex_grant(holder, adopted):
    holder.ingest(aid=adopted, credential=CREDENTIAL, schema=SCHEMA)

    grant = holder.grant(aid=adopted, said=SAID, recipient=VERIFIER, message="G17")

    exn = _stock_exchanger_accepts(grant)
    assert exn.pvrsn.major == 1
    assert exn.ked["t"] == "exn"
    assert exn.ked["r"] == "/ipex/grant"
    assert exn.ked["i"] == adopted
    assert exn.ked["a"]["i"] == VERIFIER
    assert exn.ked["a"]["m"] == "G17"
    embeds = exn.ked["e"]
    assert embeds["acdc"]["d"] == SAID
    assert embeds["acdc"]["i"] == ISSUER
    assert embeds["acdc"]["a"]["i"] == adopted
    assert embeds["iss"]["t"] == "iss" and embeds["iss"]["i"] == SAID
    assert embeds["anc"]["t"] == "ixn" and embeds["anc"]["i"] == ISSUER


def test_a_held_credential_survives_reopening(tmp_path, passcode):
    path = str(tmp_path / "keri1")
    with keri1.Holder.create(path=path, passcode=passcode) as holder:
        aid = holder.adopt(bran=HOLDER["bran"], sxlt=HOLDER["sxlt"], kel=HOLDER_KEL)
        holder.ingest(aid=aid, credential=CREDENTIAL, schema=SCHEMA)

    with keri1.Holder.open(path=path, passcode=passcode) as holder:
        assert holder.credentials(aid=aid) == (SAID,)
        assert holder.grant(aid=aid, said=SAID, recipient=VERIFIER)


def test_a_credential_stream_carrying_a_2x_message_is_refused_not_trimmed(holder, adopted):
    """keripy's 1.x parser drops a 2.0 message silently; a dropped ``rev`` would leave a revoked
    credential looking issued, so a 2.0 version string anywhere refuses the whole stream."""
    smuggled = CREDENTIAL + b'{"v":"KERICAACAAJSONAAFp.","t":"rev"}'

    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=adopted, credential=smuggled, schema=SCHEMA)

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code
    assert holder.credentials(aid=adopted) == ()


def test_a_credential_stream_ending_in_a_cut_off_event_is_refused(holder, adopted):
    """The credential itself verifies, but a trailing event the parser could only recover from,
    which in a real stream could be a revocation, refuses the stream whole."""
    start = CREDENTIAL.index(b'{"v":"KERI10JSON', CREDENTIAL.index(b'"t":"iss"') - 40)
    cut_off = CREDENTIAL + CREDENTIAL[start:start + 60]

    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=adopted, credential=cut_off, schema=SCHEMA)

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code
    assert holder.credentials(aid=adopted) == ()
