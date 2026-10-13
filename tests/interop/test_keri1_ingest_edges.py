"""Additional boundaries for the quarantined 1.x credential import."""

import json
from pathlib import Path

import pytest
from bakobo.errors import BakoboError
from keri.core import scheming

from heti.anchored.interop import keri1

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "keri1"
M2 = FIXTURES / "m2"


@pytest.fixture
def adopted_holder(tmp_path, passcode):
    recovery = json.loads((M2 / "holder.json").read_text())
    with keri1.Holder.create(path=tmp_path / "holder", passcode=passcode) as holder:
        aid = holder.adopt(
            bran=recovery["bran"], sxlt=recovery["sxlt"],
            kel=(M2 / "holder-kel.cesr").read_bytes(),
        )
        yield holder, aid


def test_valid_but_different_schema_is_named_as_mismatch(adopted_holder):
    holder, aid = adopted_holder
    other = json.loads((FIXTURES / "sedi-core-1x.schema.json").read_bytes())
    other["title"] = "A different credential profile"
    schema = scheming.Schemer(sed=other).raw

    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=aid, credential=(M2 / "credential.cesr").read_bytes(),
                      schema=schema)

    assert caught.value.code == keri1.SCHEMA_MISMATCH.code
    assert holder.credentials(aid=aid) == ()


def test_oversized_schema_is_refused_before_parsing(adopted_holder):
    holder, aid = adopted_holder
    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=aid, credential=b"", schema=b"x" * (keri1.MAX_STREAM + 1))

    assert caught.value.code == keri1.STREAM_TOO_LARGE.code
    assert holder.credentials(aid=aid) == ()


def test_failed_holder_replay_does_not_publish_a_credential(adopted_holder, monkeypatch):
    holder, aid = adopted_holder
    original = keri1.parsing.Parser.parse
    calls = 0

    def fail_after_replay(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        result = original(self, *args, **kwargs)
        if calls == 2:
            raise ValueError("The holder replay failed after the credential was saved.")
        return result

    monkeypatch.setattr(keri1.parsing.Parser, "parse", fail_after_replay)
    with pytest.raises(BakoboError) as caught:
        holder.ingest(
            aid=aid, credential=(M2 / "credential.cesr").read_bytes(),
            schema=(FIXTURES / "sedi-core-1x.schema.json").read_bytes(),
        )

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code
    assert holder.credentials(aid=aid) == ()


def test_unadopted_aid_has_no_held_credentials(adopted_holder):
    holder, _ = adopted_holder
    assert holder.credentials(aid="E" + "A" * 43) == ()


def test_trial_parser_failure_is_a_verification_refusal(adopted_holder, monkeypatch):
    holder, aid = adopted_holder

    def fail_parse(self, *args, **kwargs):
        raise ValueError("The credential stream cannot be parsed.")

    monkeypatch.setattr(keri1.parsing.Parser, "parse", fail_parse)
    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=aid, credential=(M2 / "credential.cesr").read_bytes(),
                      schema=(FIXTURES / "sedi-core-1x.schema.json").read_bytes())

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code
    assert holder.credentials(aid=aid) == ()


def test_saved_credential_without_issued_tel_state_is_refused(adopted_holder, monkeypatch):
    holder, aid = adopted_holder
    original = keri1.verifying.Verifier.processEscrows
    changed = False

    def remove_issuance_state(self):
        nonlocal changed
        original(self)
        if not changed and self.reger.tevers:
            tever = next(iter(self.reger.tevers.values()))
            monkeypatch.setattr(type(tever), "vcState", lambda self, vcid: None)
            changed = True

    monkeypatch.setattr(keri1.verifying.Verifier, "processEscrows", remove_issuance_state)
    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=aid, credential=(M2 / "credential.cesr").read_bytes(),
                      schema=(FIXTURES / "sedi-core-1x.schema.json").read_bytes())

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code
    assert holder.credentials(aid=aid) == ()


def test_incomplete_holder_replay_does_not_publish_a_credential(adopted_holder, monkeypatch):
    holder, aid = adopted_holder
    original = keri1.parsing.Parser.parse
    calls = 0

    def skip_holder_replay(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            return None
        return original(self, *args, **kwargs)

    monkeypatch.setattr(keri1.parsing.Parser, "parse", skip_holder_replay)
    with pytest.raises(BakoboError) as caught:
        holder.ingest(aid=aid, credential=(M2 / "credential.cesr").read_bytes(),
                      schema=(FIXTURES / "sedi-core-1x.schema.json").read_bytes())

    assert caught.value.code == keri1.CREDENTIAL_UNVERIFIED.code
    assert holder.credentials(aid=aid) == ()


def test_failed_registry_open_closes_the_habery(tmp_path, passcode, monkeypatch):
    closes = []
    original_close = keri1.habbing.Habery.close

    def close_and_count(self, *args, **kwargs):
        closes.append(self)
        return original_close(self, *args, **kwargs)

    def fail_reger(*args, **kwargs):
        raise OSError("The registry store is unavailable.")

    monkeypatch.setattr(keri1.habbing.Habery, "close", close_and_count)
    monkeypatch.setattr(keri1.vdr_eventing, "Reger", fail_reger)
    with pytest.raises(OSError):
        keri1.Holder.create(path=tmp_path / "holder", passcode=passcode)

    assert len(closes) == 1
