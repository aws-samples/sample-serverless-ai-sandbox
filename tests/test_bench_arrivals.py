# kiro-classification: public
"""Arrival schedules: the shape each one claims to produce, and the arguments it refuses.

A schedule is pure data computed before a run, so every property here is checkable without a
clock, a network or a deployed stack.
"""

from __future__ import annotations

from itertools import pairwise
from typing import Final

import pytest

from bench.arrivals import burst, closed_loop, constant, poisson, ramp

TOLERANCE_MS: Final = 1


def _gaps(due_ms: list[int]) -> list[int]:
    return [b - a for a, b in pairwise(due_ms)]


def test_constant_is_evenly_spaced_at_the_requested_rate() -> None:
    schedule = constant(rate_per_s=4, duration_s=5)

    assert len(schedule) == 20
    assert schedule.is_open_loop
    assert schedule.arrivals[0].due_ms == 0
    assert all(
        abs(gap - 250) <= TOLERANCE_MS
        for gap in _gaps([a.due_ms for a in schedule.arrivals])
    )


def test_arrival_indices_are_dense_and_ordered() -> None:
    schedule = constant(rate_per_s=10, duration_s=2)

    assert [a.index for a in schedule.arrivals] == list(range(len(schedule)))


def test_poisson_is_reproducible_from_its_seed() -> None:
    first = poisson(rate_per_s=5, duration_s=10, seed=7)
    again = poisson(rate_per_s=5, duration_s=10, seed=7)
    other = poisson(rate_per_s=5, duration_s=10, seed=8)

    assert first == again
    assert first != other


def test_poisson_arrivals_rise_and_stay_inside_the_run() -> None:
    schedule = poisson(rate_per_s=20, duration_s=5, seed=3)
    due = [a.due_ms for a in schedule.arrivals]

    assert due == sorted(due)
    assert all(ms < 5_000 for ms in due)
    # 20/s for 5s is 100 in expectation. The band is wide because the point of this test is
    # that the rate parameter is used at all, not that one seed lands near the mean.
    assert 50 <= len(schedule) <= 150


def test_burst_puts_its_whole_cohort_on_one_instant() -> None:
    schedule = burst(size=5, every_s=10, duration_s=30)
    due = [a.due_ms for a in schedule.arrivals]

    assert len(schedule) == 15
    assert due.count(0) == 5
    assert sorted(set(due)) == [0, 10_000, 20_000]


def test_ramp_accelerates_and_stays_inside_the_run() -> None:
    schedule = ramp(start_rate_per_s=1, end_rate_per_s=10, duration_s=20)
    due = [a.due_ms for a in schedule.arrivals]
    gaps = _gaps(due)

    assert due == sorted(due)
    assert all(ms < 20_000 for ms in due)
    # The closing rate is ten times the opening one, so the last gap must be far shorter
    # than the first. Comparing the extremes avoids asserting on a particular curve.
    assert gaps[-1] < gaps[0] / 2


def test_ramp_with_an_unchanging_rate_matches_constant() -> None:
    # The quadratic inversion degenerates when the two rates are equal; it must not divide
    # by the zero slope.
    ramped = [
        a.due_ms
        for a in ramp(start_rate_per_s=4, end_rate_per_s=4, duration_s=5).arrivals
    ]
    flat = [a.due_ms for a in constant(rate_per_s=4, duration_s=5).arrivals]

    assert len(ramped) == len(flat)
    assert all(abs(a - b) <= TOLERANCE_MS for a, b in zip(ramped, flat, strict=True))


def test_closed_loop_gates_arrival_on_completion_rather_than_the_clock() -> None:
    schedule = closed_loop(concurrency=4, sessions=10)

    assert len(schedule) == 10
    assert schedule.concurrency == 4
    assert not schedule.is_open_loop
    assert {a.due_ms for a in schedule.arrivals} == {0}


@pytest.mark.parametrize(
    "call",
    [
        lambda: constant(0, 10),
        lambda: constant(1, 0),
        lambda: poisson(-1, 10, seed=1),
        lambda: burst(0, 1, 10),
        lambda: burst(1, 0, 10),
        lambda: ramp(0, 5, 10),
        lambda: ramp(1, 5, 0),
        lambda: closed_loop(0, 10),
        lambda: closed_loop(1, 0),
    ],
)
def test_a_schedule_that_could_not_run_is_refused(call: object) -> None:
    with pytest.raises(ValueError):
        call()  # type: ignore[operator]
