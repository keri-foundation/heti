"""Which language this lockbox writes its aliases in (`this.i` @8t5uez4y).

One setting per lockbox rather than one per entry. An alias is composed from three answers and a
template, and the template is per-language; a person who writes their notes in Portuguese writes
all of them in Portuguese, so asking once and remembering is the whole of it.

It lives in the same file the standing witness set does, on the same terms (@7trt3us8): the
application file is the template a new lockbox is made from, the lockbox's own copy is the only
thing consulted afterwards, and heti reads that file and never writes one. So this is a setting a
person states, not one a screen quietly acquires.

The value is checked against the localizations heti actually carries, and checked *here*, when the
file is read. COIA §4.2 requires a generator to reject a language it does not support rather than
falling back to another — an alias in a language its creator did not choose reads as though they
had — and the useful moment to say so is when the person writes the file, not the first time they
try to name something.
"""

from __future__ import annotations

import os

import pytest

from heti.tui import config


def written(directory, body: str) -> str:
    """An application config at ``directory``, and the path to it."""
    folder = os.path.join(str(directory), "heti")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, config.FILE)
    with open(path, "w", encoding="utf-8") as sink:
        sink.write(body)
    return path


def test_a_file_that_says_nothing_about_language_writes_english(tmp_path) -> None:
    """The default is a value rather than a silence, because every alias needs a language and
    English is the one heti ships."""
    settings = config.read(written(tmp_path, "[witnesses]\noobis = []\n"))
    assert settings.language == config.DEFAULT_LANGUAGE == "en"


def test_a_file_with_no_tables_at_all_still_answers_english(tmp_path) -> None:
    settings = config.read(written(tmp_path, "# nothing decided yet\n"))
    assert settings.language == "en"


def test_a_language_a_person_chose_is_what_comes_back(tmp_path) -> None:
    settings = config.read(written(tmp_path, '[alias]\nlanguage = "en"\n'))
    assert settings.language == "en"


def test_a_language_heti_does_not_write_aliases_in_is_refused_by_name(tmp_path, raises_code) -> None:
    """§4.2's rule, applied at the moment it is cheap to act on. Naming the codes heti does have
    is the point of the refusal: the person's next move is to pick one of them.

    ``kl`` rather than ``fr``, which this test used while heti shipped English alone: Appendix A.1
    tabulates twelve languages and heti now carries all twelve, so French is accepted and the
    refusal has to be provoked by a code the appendix does not list.
    """
    from heti.tui import errors

    path = written(tmp_path, '[alias]\nlanguage = "kl"\n')
    with raises_code(errors.CONFIG_MALFORMED) as caught:
        config.read(path)
    assert "kl" in str(caught.value)
    assert "en" in str(caught.value), "the refusal names what it would have accepted"


def test_every_language_appendix_a_lists_is_accepted(tmp_path) -> None:
    """The other half of the same rule, and the one that would have gone unnoticed: a config
    reader with a stale table refuses a language the convention says heti generates in."""
    from heti import coia

    for code in sorted(coia.PRONOUNS):
        settings = config.read(written(tmp_path, f'[alias]\nlanguage = "{code}"\n'))
        assert settings.language == code


@pytest.mark.parametrize(
    ("body", "why"),
    [
        ('[alias]\nlanguage = 7\n', "a number where a language code belongs"),
        ('[alias]\nlanguage = true\n', "a boolean where a language code belongs"),
        ('[alias]\nlangauge = "en"\n', "a misspelled key, which would otherwise be ignored"),
        ('[alias]\nlanguage = "en"\nextra = 1\n', "a key this build does not read"),
        ('[alias]\n', "a table that decides nothing"),
        ('alias = "en"\n', "a value where the table belongs, which is the shorthand a person "
                           "reaches for who has not read the example"),
    ],
    ids=lambda value: value if isinstance(value, str) and " " in value else "",
)
def test_a_mistyped_alias_table_is_refused_and_says_which_file(tmp_path, raises_code, body,
                                                               why) -> None:
    """The same posture the witness table has, for the same reason: a key heti skipped would
    take a person's decision with it, and nothing on any screen would ever say so."""
    from heti.tui import errors

    path = written(tmp_path, body)
    with raises_code(errors.CONFIG_MALFORMED) as caught:
        config.read(path)
    assert str(caught.value).startswith(path[:60]), why


def test_the_two_tables_are_read_from_one_file(tmp_path) -> None:
    """A person states their notaries and their language in the same place, and neither table
    is required for the other to be read."""
    body = ('[witnesses]\noobis = ["http://a/oobi/B/controller"]\ntoad = 1\n'
            '\n[alias]\nlanguage = "en"\n')
    settings = config.read(written(tmp_path, body))

    assert settings.oobis == ("http://a/oobi/B/controller",)
    assert settings.toad == 1
    assert settings.language == "en"
    assert settings.raw == body.encode("utf-8"), "the bytes create copies are still verbatim"


def test_a_lockbox_with_no_config_at_all_still_has_a_language(tmp_path) -> None:
    """``read`` answers ``None`` for a lockbox that has no copy, which is not the same as
    having no language — so the default is reachable without a file."""
    assert config.read(str(tmp_path / "absent.toml")) is None
    assert config.language_of(None) == "en"
    assert config.language_of(config.read(written(tmp_path, '[alias]\nlanguage = "en"\n'))) == "en"
