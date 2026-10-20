"""Boundary cases for recorded TEL positions that do not need a witness server."""

from datetime import date, datetime, timezone
from types import SimpleNamespace

import pytest
from keri.kering import Ilks

from heti.anchored.produce import AT_ACT, CURRENT, HEAD, errors, verifying


def _event(sn, said, ilk):
    return SimpleNamespace(sad={"n": f"{sn:x}", "dt": f"2026-10-12T00:00:0{sn}Z"},
                           said=said, ilk=ilk)


@pytest.fixture
def chain():
    """A credential's own registry: its inception, the blinded update that issued it, and a
    later blinded update whose state is not disclosed here."""
    return (_event(0, "rip", Ilks.rip),
            [_event(1, "issued", Ilks.bup),
             _event(2, "blind", Ilks.bup)])


@pytest.mark.parametrize("as_of,error", [
    ({1: 0}, TypeError),
    ({"acdc": date(2026, 10, 12)}, errors.UNSUPPORTED_TIME_ADDRESSING),
    ({"acdc": datetime(2026, 10, 12, tzinfo=timezone.utc)},
     errors.UNSUPPORTED_TIME_ADDRESSING),
])
def test_position_input_rejects_non_said_keys_and_clocks(as_of, error, raises_code):
    context = pytest.raises(error) if error is TypeError else raises_code(error)
    with context:
        verifying._as_of_entries(as_of, None)


def test_shipped_rules_are_named_and_choose_their_documented_positions():
    assert repr(HEAD) == "HEAD"
    assert repr(AT_ACT) == "AT_ACT"
    assert repr(CURRENT) == "CURRENT"
    assert AT_ACT(said="acdc", near=True, entry=1) == 1
    assert CURRENT(said="acdc", near=False, entry=1) is HEAD


@pytest.mark.parametrize("position,error", [
    (True, TypeError), (-1, ValueError), (object(), TypeError),
    ("2026-10-12", errors.UNSUPPORTED_TIME_ADDRESSING),
    (date(2026, 10, 12), errors.UNSUPPORTED_TIME_ADDRESSING),
])
def test_a_custom_rule_cannot_return_an_invalid_position(chain, position, error,
                                                         raises_code):
    context = pytest.raises(error) if error in (TypeError, ValueError) else raises_code(error)
    with context:
        verifying._positioned("acdc", True, chain, {}, lambda **_: position)


def test_positions_include_registry_inception_and_keep_only_the_named_prefix(chain):
    assert verifying._positioned("acdc", True, chain, {}, lambda **_: 0) == ([], False)
    assert verifying._positioned("acdc", True, chain, {}, lambda **_: "issued") == (chain[1][:1], False)
    assert verifying._positioned("acdc", True, chain, {}, lambda **_: HEAD) == (chain[1], True)


@pytest.fixture
def vetted(monkeypatch):
    """The fork's vet, stubbed to accept: these rows are about reporting, not vetting."""
    calls = []
    monkeypatch.setattr(verifying.regeventing, "vet",
                        lambda rip, updates, **kwargs: calls.append((rip, updates)))
    return calls


ACDC = SimpleNamespace(said="acdc")


def test_a_link_reports_blinded_updates_without_claiming_their_state(chain, vetted):
    record = SimpleNamespace(regid="rip", sn=1, said="issued", state="issued",
                             stamp=chain[1][0].sad["dt"])
    link = verifying._link(ACDC, record, chain, database=None)
    assert vetted == [chain]
    assert link.subsequent == ((2, "blind", None, None, chain[1][1].sad["dt"]),)


def test_presented_event_order_does_not_change_the_head_or_reported_sequence(chain, vetted):
    rip, updates = chain
    reordered = (rip, list(reversed(updates)))
    assert verifying._positioned("acdc", True, reordered, {}, lambda **_: 2) == (reordered[1], False)
    record = SimpleNamespace(regid="rip", sn=0, said="rip", state=None,
                             stamp=rip.sad["dt"])
    assert [event[0] for event in verifying._link(ACDC, record, reordered,
                                                           database=None).subsequent] == [1, 2]


def test_an_as_of_entry_for_a_direct_far_link_is_unneeded(raises_code):
    prepared = ({"far": (None, None)}, {}, ("far",))
    with raises_code(errors.AS_OF_UNNEEDED):
        verifying._reject_unneeded_as_of({"far": 1}, None, prepared)


def test_a_links_dt_is_its_own_events_not_the_forks_state_bearing_stamp(chain, vetted):
    """After blinded churn the fork's record keeps the earlier binding event's stamp."""
    record = SimpleNamespace(regid="rip", sn=2, said="blind", state="issued",
                             stamp=chain[1][0].sad["dt"])
    link = verifying._link(ACDC, record, chain, database=None)
    assert link.dt == chain[1][1].sad["dt"] != record.stamp
    assert vetted == []


# --- the hostile pass on bakobo/heti#42 ---

@pytest.mark.parametrize("rd,named", (("ERegistry", True), ("", False), (None, False), (7, False)))
def test_only_a_non_empty_rd_names_a_registry(rd, named):
    sad = {"d": "acdc"} if rd is None else {"d": "acdc", "rd": rd}
    assert verifying._names_registry(SimpleNamespace(sad=sad)) is named


@pytest.mark.parametrize("n", ("z", None, "1" + "0" * 32))
def test_a_tel_event_whose_sequence_number_is_not_hex_refuses_by_name(chain, raises_code, n):
    rip, updates = chain
    broken = SimpleNamespace(sad={**updates[0].sad, "n": n}, said="broken", ilk=Ilks.bup)
    with raises_code(errors.MALFORMED_REGISTRY):
        verifying._positioned("acdc", True, (rip, [broken]), {}, CURRENT)


def test_a_position_too_large_for_any_tel_is_refused_before_it_is_formatted(chain):
    with pytest.raises(ValueError):
        verifying._as_of_entries({"acdc": 10 ** 5000}, None)
    with pytest.raises(ValueError):
        verifying._positioned("acdc", True, chain, {}, lambda **_: verifying._MAX_SN + 1)
    assert verifying._positioned("acdc", True, chain, {}, lambda **_: 2) == (chain[1], False)
