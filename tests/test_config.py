"""heti.config: the application configuration, read by the library only when a caller asks.

`this.i` @5lz940sh. A library user embedding heti could not share the TUI's standing witness set
without parsing ``~/.config/heti/config.toml`` themselves, so the reader moved to library level and
gained ``load``. These tests hold what that decision promises: the same file, the same answers and
the same coded refusals the TUI has always given, reachable without the ``tui`` extra. That nothing
under ``heti.anchored`` calls it is ``tests/test_config_quarantine.py``'s job.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from tui.test_standing_witnesses import MALFORMED

from heti import config
from heti.tui import config as tui_config
from heti.tui import errors as tui_errors

STANDING = ('[witnesses]\noobis = ["http://a/oobi/B/controller", '
            '"http://b/oobi/C/controller"]\ntoad = 2\n')


def written(path, body: str) -> str:
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as sink:
        sink.write(body)
    return str(path)


def test_a_file_that_is_not_there_loads_as_nothing(tmp_path):
    assert config.load(tmp_path / "absent.toml") is None


def test_a_standing_set_loads_its_oobis_and_its_toad(tmp_path):
    path = written(tmp_path / "config.toml", STANDING)

    settings = config.load(path)

    assert isinstance(settings, config.Settings)
    assert settings.oobis == ("http://a/oobi/B/controller", "http://b/oobi/C/controller")
    assert settings.toad == 2
    assert settings.source == path


def test_with_no_path_it_reads_the_application_file_the_tui_reads(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    written(tmp_path / "heti" / "config.toml", STANDING)

    settings = config.load()

    assert settings.source == config.application_file() == str(tmp_path / "heti" / "config.toml")
    assert settings.toad == 2


def test_with_no_path_and_no_application_file_it_loads_as_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "nowhere"))
    assert config.load() is None


@pytest.mark.parametrize(("body", "why"), MALFORMED, ids=[why for _, why in MALFORMED])
def test_every_witness_table_the_tui_refuses_is_refused_with_the_same_code(tmp_path, raises_code,
                                                                           body, why):
    path = written(tmp_path / "config.toml", body)
    with raises_code(tui_errors.CONFIG_MALFORMED) as caught:
        config.load(path)
    assert str(caught.value).startswith(path[:60]), why


@pytest.mark.parametrize("body", ['[alias]\nlanguage = "kl"\n', "[fitness]\nmin_witnesses = -1\n"])
def test_the_other_tables_are_checked_by_the_same_reader(tmp_path, raises_code, body):
    with raises_code(tui_errors.CONFIG_MALFORMED):
        config.load(written(tmp_path / "config.toml", body))


def test_a_file_that_is_not_toml_is_refused_with_the_same_code(tmp_path, raises_code):
    path = written(tmp_path / "config.toml", "[witnesses\n")
    with raises_code(tui_errors.CONFIG_UNREADABLE):
        config.load(path)


def test_the_codes_did_not_change_when_they_moved():
    """Dependents and tests match on these strings; moving them is not renaming them."""
    assert config.CONFIG_UNREADABLE.code == "e.input.format.config.f"
    assert config.CONFIG_MALFORMED.code == "e.input.format.config.witnesses.f"
    assert tui_errors.CONFIG_UNREADABLE is config.CONFIG_UNREADABLE
    assert tui_errors.CONFIG_MALFORMED is config.CONFIG_MALFORMED


def test_the_tui_reads_through_the_library_reader_rather_than_a_copy_of_it():
    assert tui_config.read is config.read
    assert tui_config.Settings is config.Settings
    assert tui_config.application_file is config.application_file


def test_the_library_reader_imports_nothing_from_the_tui():
    """Importable from a base install: a fresh interpreter that loads ``heti.config`` must not
    have loaded anything under ``heti.tui``, nor the extra's own ``prompt_toolkit`` or
    ``entviz``. ``rich`` is left out because it proves nothing either way: ``httpx`` imports it
    whenever it happens to be installed, which in a development environment it always is."""
    probe = ("import sys, heti.config, heti.testing; "
             "print(sorted(m for m in sys.modules if m == 'heti.tui' or m.startswith('heti.tui.')"
             " or m.split('.')[0] in ('prompt_toolkit', 'entviz')))")
    loaded = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                            check=True).stdout.strip()
    assert loaded == "[]"
