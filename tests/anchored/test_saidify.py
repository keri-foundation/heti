"""heti.anchored.consume.saidify: a SAID over a plain JSON mapping (@5gp47zn5)."""

import pytest
from keri.core.coring import Saider
from keri.kering import Kinds

from heti.anchored.consume import saidify


def _keri(sad, label="d"):
    _, done = Saider.saidify(sad=dict(sad), label=label, kind=Kinds.json)
    return done


def test_the_said_is_keripys_and_the_input_is_untouched():
    sad = {"d": "", "verifier": "EAbc", "disclose": ["givenName", "birthDate"], "n": 3}
    done = saidify(sad)
    assert done == _keri(sad)
    assert sad["d"] == "" and done is not sad
    assert list(done) == list(sad), "the mapping's own key order is what is digested"


def test_a_received_mapping_verifies_by_recomputing():
    done = saidify({"d": "", "election": "UT-2026", "packet": "PKT-1"})
    assert saidify(done) == done
    tampered = dict(done, packet="PKT-2")
    assert saidify(tampered)["d"] != tampered["d"]


def test_another_label_and_unicode_follow_keripy():
    sad = {"i": "", "name": "Zoë", "d": "kept"}
    assert saidify(sad, label="i") == _keri(sad, label="i")


@pytest.mark.parametrize("bad", [[], "x", {"no": "label"}, {"d": 1, "x": object()}])
def test_a_mapping_without_the_label_or_not_json_is_refused(bad):
    with pytest.raises((TypeError, ValueError)):
        saidify(bad)


@pytest.mark.parametrize("bad", [
    {"d": "", "x": float("nan")}, {"d": "", "x": [float("inf")]}, {"d": "", 1: "a", "1": "b"},
    {"d": "", "x": {2: "nested"}}, {"d": "", "x": b"bytes"}, {"d": "", "x": (1, 2)}])
def test_values_json_cannot_carry_exactly_are_refused(bad):
    """Codex on #27: a SAID over something that does not round-trip through JSON is useless."""
    with pytest.raises((TypeError, ValueError)):
        saidify(bad)


def test_a_top_level_v_is_refused_rather_than_read_as_a_kerI_version():
    """Codex on #27: keripy reads a top-level v as a version string; a plain mapping has none."""
    with pytest.raises(ValueError, match="version"):
        saidify({"d": "", "v": "1"})


def test_nested_plain_json_of_every_kind_is_accepted():
    done = saidify({"d": "", "n": None, "b": True, "i": 3, "f": 1.5, "l": [{"k": "v"}]})
    assert saidify(done) == done
