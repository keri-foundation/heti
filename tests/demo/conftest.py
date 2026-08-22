"""Fixtures the demo's own suite shares.

The demo has two modes and the seam between them is a :class:`~heti.tui.console.Console`, so
almost everything here is a console over ``StringIO`` with its prompts scripted — the same seam
``tests/tui`` uses, kept locally because the two suites answer different questions and a shared
fixture would drag the TUI suite's own sweeps in with it.
"""

import io

import pytest


class Recording(io.StringIO):
    """A stream that remembers when it was flushed.

    Streaming is not only *what* was written but *when* it left the process: Python block-buffers
    a pipe, so a run that wrote every line and flushed none would still arrive all at once, which
    is the defect performance mode exists to fix.
    """

    def __init__(self) -> None:
        super().__init__()
        self.flushes: list[str] = []

    def flush(self) -> None:
        self.flushes.append(self.getvalue())


@pytest.fixture
def console_factory():
    """Consoles over recording streams, with scripted answers and a log of what was asked."""
    from heti.tui.console import Console

    def _make(color=False, answers=(), asked=None):
        feed = iter(answers)

        def ask(prompt):
            if asked is not None:
                asked.append(prompt)
            answer = next(feed)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        return Console(out=Recording(), err=Recording(), color=color, ask=ask)

    return _make
