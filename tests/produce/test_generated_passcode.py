"""A lockbox's passcode is generated in keripy's own format, never chosen (`this.i` @58jdqk6c).

The word passcode was chosen over password and passphrase to say exactly this: arbitrary,
generated for robustness, and no accommodation for weak human input. keripy reads 21 base64
characters and ``kli passcode generate`` makes 21 random ones, so heti generates the same thing,
hands it to keripy unchanged, and refuses anything else.
"""

import pytest
from keri.app import habbing

from heti.anchored import produce
from heti.anchored.produce import errors, lockbox


def test_a_new_passcode_is_21_characters_from_kli_s_alphabet():
    passcode = produce.new_passcode()
    assert len(passcode) == 21
    assert set(passcode) <= set(lockbox.PASSCODE_CHARS)


def test_two_new_passcodes_differ():
    assert len({produce.new_passcode() for _ in range(64)}) == 64


@pytest.mark.parametrize("chosen", [
    "correct horse battery staple",  # a passphrase, long enough for the old floor
    "0123456789abcdefghijkl",        # 22 characters: keripy would quietly read only 21
    "0123456789abcdefghij",          # 20
    "0123456789abcdefghij!",         # not base64
    "0123456789abcdefghij ",         # a space, which once failed deep inside keripy
    "",
])
def test_create_refuses_a_passcode_not_in_keripy_s_format(home, recovery, raises_code, chosen):
    with raises_code(errors.MALFORMED_PASSCODE):
        produce.Lockbox.create(path=home, passcode=chosen, recovery=recovery)


def test_a_passcode_that_is_not_a_string_is_a_type_error(home, recovery):
    with pytest.raises(TypeError):
        produce.Lockbox.create(path=home, passcode=b"0123456789abcdefghijk", recovery=recovery)


def test_a_generated_passcode_opens_what_it_built(home, recovery):
    passcode = produce.new_passcode()
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    produce.Lockbox.open(path=home, passcode=passcode).close()


def test_keripy_receives_the_passcode_unchanged(home, recovery, monkeypatch):
    passcode = produce.new_passcode()
    seen = []
    real = habbing.Habery.setup

    def recording(self, *args, **kwargs):
        seen.append(kwargs.get("bran"))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(habbing.Habery, "setup", recording)
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    assert seen and set(seen) == {passcode}


def test_open_refuses_a_malformed_passcode_by_its_format(home, passcode, recovery, raises_code):
    """The format is no secret, so saying a passcode is malformed tells a guesser nothing."""
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    with raises_code(errors.MALFORMED_PASSCODE):
        produce.Lockbox.open(path=home, passcode="correct horse battery staple")


def test_a_well_formed_wrong_passcode_is_still_the_wrong_passcode(home, passcode, recovery,
                                                                 raises_code):
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    with raises_code(errors.BAD_PASSCODE):
        produce.Lockbox.open(path=home, passcode=produce.new_passcode())


def test_back_up_refuses_a_chosen_secret_not_in_the_format(home, passcode, recovery, tmp_path,
                                                           raises_code):
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    with raises_code(errors.MALFORMED_SECRET):
        produce.Lockbox.back_up(path=home, passcode=passcode, archive=str(tmp_path / "a.zip"),
                                secret="correct horse battery staple")


def test_restore_refuses_a_secret_not_in_the_format(tmp_path, raises_code):
    with raises_code(errors.MALFORMED_SECRET):
        produce.Lockbox.restore(archive=str(tmp_path / "a.zip"), path=str(tmp_path / "r"),
                                secret="correct horse battery staple")


def test_a_generated_secret_keys_a_backup_that_restores(home, passcode, recovery, tmp_path):
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    secret = produce.new_passcode()
    archive = str(tmp_path / "a.zip")
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive, secret=secret)
    restored = str(tmp_path / "restored")
    produce.Lockbox.restore(archive=archive, path=restored, secret=secret)
    produce.Lockbox.open(path=restored, passcode=passcode).close()


class _Lying(str):
    """A string that is "a" but reports itself as 21 well-formed characters (hostile pass, #80)."""

    def __len__(self):
        return 21

    def __iter__(self):
        return iter("A" * 21)


def test_a_str_subclass_is_judged_by_what_it_holds_not_what_it_reports(home, passcode, recovery,
                                                                        tmp_path, raises_code):
    produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery).close()
    with raises_code(errors.MALFORMED_SECRET):
        produce.Lockbox.back_up(path=home, passcode=passcode, archive=str(tmp_path / "a.zip"),
                                secret=_Lying("a"))
    with raises_code(errors.MALFORMED_PASSCODE):
        produce.Lockbox.open(path=home, passcode=_Lying("a"))


def test_a_well_formed_str_subclass_is_used_as_the_plain_string_it_holds(home, recovery):
    class Tagged(str):
        pass

    passcode = produce.new_passcode()
    produce.Lockbox.create(path=home, passcode=Tagged(passcode), recovery=recovery).close()
    produce.Lockbox.open(path=home, passcode=passcode).close()
