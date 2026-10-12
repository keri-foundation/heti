"""The offline transport's error registry (@0d2clccd).

Codes classify by meaning, as everywhere in heti: a malformed engagement or envelope is
``input.format``, and a presentation that will not open under the engagement's key is a ``proof``
failure, because the most likely reason is that it was sealed for some other engagement.
"""

from __future__ import annotations

from heti.errors import ErrorCode

ENGAGEMENT_MALFORMED = ErrorCode(
    "e.input.format.engagement.f",
    "That is not an offline engagement I can answer, so I did not present anything.",
    detail="The engagement is malformed: {cause}.", args=("cause",),
)

PRESENTATION_MALFORMED = ErrorCode(
    "e.input.format.presentation.f",
    "That presentation opened, but its contents are not a grant and a key history.",
    detail="The presentation is malformed: {cause}.", args=("cause",),
)

PRESENTATION_UNSEALED = ErrorCode(
    "e.proof.seal.presentation.f",
    "That presentation does not open with this engagement's key, so I cannot read it.",
    hint="A presentation is sealed to the one-time key in the engagement it answers "
         "(@0d2clccd). One that will not open was sealed for another engagement, or was damaged "
         "on the way. Show a fresh engagement and ask the holder to present again.",
)
