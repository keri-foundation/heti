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

ENGAGEMENT_SPENT = ErrorCode(
    "e.state.conflict.engagement.spent.f",
    "This engagement has already been answered, or is being answered now, so I won't admit "
    "another presentation under it.",
    hint="An engagement is one-time: its challenge is answered by one successful admit "
         "(@0d2clccd). Another presentation under it is a replay or a second holder. Show a "
         "fresh engagement.",
)

PRESENTATION_UNSEALED = ErrorCode(
    "e.proof.seal.presentation.f",
    "That presentation does not open with this engagement's key, so I cannot read it.",
    hint="A presentation is sealed to the one-time key in the engagement it answers "
         "(@0d2clccd). One that will not open was sealed for another engagement, or was damaged "
         "on the way. Show a fresh engagement and ask the holder to present again.",
)

QR_PART_MALFORMED = ErrorCode(
    "e.input.format.qr-part.f",
    "That is not a QR presentation part I can read.",
    detail="The QR part is malformed: {cause}.", args=("cause",),
)

QR_PART_INCONSISTENT = ErrorCode(
    "e.input.conflict.qr-part.f",
    "That QR part belongs to a different presentation.",
)

QR_MESSAGE_OVERSIZE = ErrorCode(
    "e.input.range.qr-message.f",
    "That QR presentation declares a message over the size limit.",
)

QR_MESSAGE_CORRUPT = ErrorCode(
    "e.proof.checksum.qr-message.f",
    "The assembled QR presentation does not match its checksum.",
)

BLE_CHUNK_MALFORMED = ErrorCode(
    "e.input.format.ble-chunk.f",
    "That is not a BLE presentation chunk I can read.",
    detail="The BLE chunk is malformed: {cause}.", args=("cause",),
)

BLE_MESSAGE_OVERSIZE = ErrorCode(
    "e.input.range.ble-message.f",
    "That BLE presentation exceeds the message size limit.",
)

BLE_REPLY_MALFORMED = ErrorCode(
    "e.input.format.ble-reply.f",
    "That is not a BLE presentation reply I can read.",
    detail="The BLE reply is malformed: {cause}.", args=("cause",),
)

BLE_VERIFIER_NOT_FOUND = ErrorCode(
    "e.env.ble.absent.r",
    "No verifier advertised this engagement's BLE service before the timeout.",
)

BLE_REPLY_TIMEOUT = ErrorCode(
    "e.env.ble.timeout.r",
    "The verifier did not reply to this BLE presentation before the timeout.",
)
