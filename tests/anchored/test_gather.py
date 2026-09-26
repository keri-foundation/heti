"""Gathering evidence from a set of sources.

A watcher is a **materials source with a threshold, never an answer source** (`this.i` @lg5q7y).
heti verifies everything it returns, so what pooling buys is not a second opinion — it is the only
defence against *omission*, which replay can never catch because the materials a silent source
hands over agree with themselves.
"""

import pytest

from heti.anchored import errors
from heti.anchored.consume import Watcher, gather, resolve_key_state
from heti.testing import Baseline, FakeWatcher


@pytest.fixture(scope="module")
def kel():
    return Baseline.inception(witnesses=3, tally=2).interact().rotate()


def test_a_fake_watcher_satisfies_the_port(kel):
    assert isinstance(FakeWatcher(aid="BOne", material=kel), Watcher)


@pytest.mark.asyncio
async def test_gathering_from_one_source_yields_one_segment(kel):
    evidence = await gather(aid=kel.aid, watchers=[FakeWatcher(aid="BOne", material=kel)])
    assert len(evidence.parts) == 1
    assert evidence.parts[0].source.aid == "BOne"


@pytest.mark.asyncio
async def test_what_a_watcher_supplies_is_first_hand_because_heti_asked_it_directly(kel):
    evidence = await gather(aid=kel.aid, watchers=[FakeWatcher(aid="BOne", material=kel)])
    assert evidence.parts[0].source.first_hand is True, (
        "heti observed this delivery, so attribution needs no signature (@hba6o7)"
    )


@pytest.mark.asyncio
async def test_gathering_from_several_sources_keeps_them_separate(kel):
    evidence = await gather(aid=kel.aid, watchers=[
        FakeWatcher(aid="BOne", material=kel), FakeWatcher(aid="BTwo", material=kel),
    ])
    assert [part.source.aid for part in evidence.parts] == ["BOne", "BTwo"]


# --- W1 and W5: a source that does not answer ---

@pytest.mark.asyncio
async def test_a_silent_source_is_recorded_rather_than_fatal(kel):
    """Silence must not deny service, or any one unavailable source could.

    Recording it is what lets the caller's threshold decide, which is where that judgment belongs.
    """
    evidence = await gather(aid=kel.aid, watchers=[
        FakeWatcher(aid="BAnswers", material=kel), FakeWatcher(aid="BSilent", silent=True),
    ])
    assert [part.source.aid for part in evidence.parts] == ["BAnswers"]
    assert evidence.silent == ("BSilent",)


@pytest.mark.asyncio
async def test_a_source_that_hangs_is_silence_with_a_deadline(kel):
    evidence = await gather(
        aid=kel.aid, timeout=0.05,
        watchers=[FakeWatcher(aid="BAnswers", material=kel), FakeWatcher(aid="BHangs", delay=5)],
    )
    assert evidence.silent == ("BHangs",)
    assert len(evidence.parts) == 1


@pytest.mark.asyncio
async def test_when_nobody_answers_at_all_there_is_nothing_to_judge(kel):
    with pytest.raises(Exception) as caught:
        await gather(aid=kel.aid, timeout=0.05, watchers=[
            FakeWatcher(aid="BOne", silent=True), FakeWatcher(aid="BTwo", delay=5),
        ])
    assert caught.value.code == errors.WATCHER_TIMEOUT.code
    assert caught.value.retryable is True


# --- W2: a source behind the others ---

@pytest.mark.asyncio
async def test_a_lagging_source_still_contributes_what_it_has(kel):
    from heti.testing.mutations import truncate

    evidence = await gather(aid=kel.aid, watchers=[
        FakeWatcher(aid="BAhead", material=kel),
        FakeWatcher(aid="BBehind", material=kel.mutate(truncate())),
    ])
    verdict = resolve_key_state(aid=kel.aid, evidence=evidence)
    assert verdict.key_state.sn == 2
    assert verdict.agreement.agreed == ("BAhead",)
    assert verdict.agreement.lagging == ("BBehind",)


# --- W4: the case that proves pooling earns its keep ---

@pytest.mark.asyncio
async def test_omission_is_invisible_from_one_source_and_caught_by_two(kel):
    """A withheld rotation is undetectable from the source that withheld it.

    The materials it hands over are perfectly consistent with themselves, which is why replay can
    never catch this and only an independent source can. A suite that made omission detectable
    from one source would be encoding a guarantee KERI does not offer.
    """
    from heti.testing.mutations import truncate

    withholding = FakeWatcher(aid="BWithholds", material=kel.mutate(truncate()))

    alone = await gather(aid=kel.aid, watchers=[withholding])
    assert resolve_key_state(aid=kel.aid, evidence=alone).key_state.sn == 0, (
        "from this source alone the truncated log is simply the whole story"
    )

    pooled = await gather(aid=kel.aid, watchers=[withholding, FakeWatcher(aid="BHonest", material=kel)])
    verdict = resolve_key_state(aid=kel.aid, evidence=pooled)
    assert verdict.key_state.sn == 2, "the second source supplies what the first withheld"
    assert verdict.agreement.lagging == ("BWithholds",), "and names who was behind"


@pytest.mark.asyncio
async def test_silence_is_recorded_when_the_watchers_arrive_as_a_one_shot_iterable(kel):
    """``gather`` walked ``watchers`` twice — once to ask, once to name who stayed quiet — so a
    generator was exhausted by the first walk and every silence vanished from the evidence
    (codex, 2026-09-26 health review)."""
    watchers = (w for w in [FakeWatcher(aid="BOne", material=kel),
                            FakeWatcher(aid="BSilent", silent=True)])
    evidence = await gather(aid=kel.aid, watchers=watchers)
    assert evidence.silent == ("BSilent",)


# --- W6: a threshold the set cannot meet ---

@pytest.mark.asyncio
async def test_a_threshold_more_sources_than_answered_is_refused(kel):
    evidence = await gather(aid=kel.aid, watchers=[
        FakeWatcher(aid="BOne", material=kel), FakeWatcher(aid="BSilent", silent=True),
    ])
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=evidence, threshold=2)
    assert caught.value.code == errors.PENDING_AGREEMENT.code


@pytest.mark.asyncio
async def test_who_stayed_silent_survives_into_the_verdict(kel):
    evidence = await gather(aid=kel.aid, watchers=[
        FakeWatcher(aid="BOne", material=kel), FakeWatcher(aid="BSilent", silent=True),
    ])
    verdict = resolve_key_state(aid=kel.aid, evidence=evidence)
    assert verdict.agreement.silent == ("BSilent",), (
        "silence is the omission tell, so it has to reach the caller (@oiuds2)"
    )
