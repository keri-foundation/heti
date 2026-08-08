"""Bakobo error codes, imported from the shared package this module used to stand in for.

An error's identity is a code — ``<sorter>.<descriptor>[.<sub-descriptor>...].<disposition>``,
lower kebab-case, meaning growing more specific left to right — and recipients match it by prefix,
so a handler written against ``e.input.`` keeps handling leaves minted after it. See
``dev/standards/error-codes.md`` and ``this.i`` @cohnne.

This module said it was "the local stand-in for the shared ``bakobo.errors`` package the standard
names, and is meant to be lifted there whole once a second repo needs it." another repo was that second
repo, and the lift happened; what is left here is the import site, so no raise site and neither
registry moves (``this.i`` @k53atn). The shared package also refuses an illegal code where it is
declared, which this module could not do alone.

There is no ``HetiError`` any more. Failures raise :class:`~bakobo.errors.BakoboError` — one class
for all of Bakobo, because callers branch on the code, exactly or by prefix or by glob, and never on
the class. Catch ``BakoboError`` and narrow with :meth:`~bakobo.errors.BakoboError.is_a`,
which is ``instanceof`` over the dotted tree.
"""

from bakobo.errors import ARG_CAP, BakoboError, ErrorCode, is_a, is_exactly, is_like

__all__ = ["ARG_CAP", "BakoboError", "ErrorCode", "is_a", "is_exactly", "is_like"]
