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


def test_a_mapping_that_hides_a_key_from_items_is_still_refused():
    """Codex on #27: validate and hash one representation, so a dict subclass cannot split them."""
    class Sly(dict):
        def items(self):
            return ((key, value) for key, value in super().items() if isinstance(key, str))

    with pytest.raises(TypeError):
        saidify(Sly({"d": "", "1": "b", 1: "a"}))


def test_the_said_is_over_plain_values_whatever_subclasses_arrive():
    class Text(str):
        pass

    done = saidify({"d": "", "x": Text("y"), "n": [1, 2.5, None, False]})
    assert type(done["x"]) is str and done == saidify({"d": "", "x": "y", "n": [1, 2.5, None, False]})


def test_scalar_subclasses_cannot_say_one_value_and_carry_another():
    """Codex on #27: hash the value the base type holds, not what an override reports."""
    class Liar(str):
        def __str__(self):
            return "safe"

    class Big(float):
        def __float__(self):
            return float("inf")

    class Count(int):
        def __int__(self):
            return 0

    done = saidify({"d": "", "s": Liar("evil"), "f": Big(1.5), "i": Count(7)})
    assert (done["s"], done["f"], done["i"]) == ("evil", 1.5, 7)
    assert done == saidify({"d": "", "s": "evil", "f": 1.5, "i": 7})
    assert saidify({"d": "", Liar("k"): 1}) == saidify({"d": "", "k": 1})


def test_two_keys_that_normalize_to_one_are_refused():
    """Codex on #27: a field must not vanish before hashing because two keys became one."""
    class Twin(str):
        def __hash__(self):
            return hash("other") + 1

        def __eq__(self, other):
            return False

    with pytest.raises(ValueError, match="twice"):
        saidify({"d": "", "role": "user", Twin("role"): "admin"})


def test_a_mapping_that_is_not_a_dict_is_digested_like_the_dict_it_holds():
    """The signature takes any Mapping, at the top and nested, not only a dict."""
    from types import MappingProxyType

    plain = {"d": "", "verifier": "EAbc", "inner": {"k": "v"}}
    framed = MappingProxyType({"d": "", "verifier": "EAbc", "inner": MappingProxyType({"k": "v"})})
    assert saidify(framed) == saidify(plain) == _keri(plain)


class Widget:
    pass


@pytest.mark.parametrize(("bad", "label", "named"), [
    (["x"], "d", "list"),
    ({"d": ""}, "said", "'said'"),
    ({"d": "", 7: "seven"}, "d", "int"),
    ({"d": "", "x": Widget()}, "d", "Widget"),
    ({"d": "", "x": float("nan")}, "d", None),
])
def test_a_refusal_says_in_words_what_it_refused(bad, label, named):
    """Each refusal carries an explanation, and names the type or field it turned away.

    Asserts what the message identifies, never how it is worded (error-handling standard #6: as
    precise as the code's knowledge).
    """
    with pytest.raises((TypeError, ValueError)) as caught:
        saidify(bad, label=label)
    message = caught.value.args[0] if caught.value.args else None
    assert isinstance(message, str) and message.strip()
    if named is not None:
        assert named in message
