# kiro-classification: public
"""Arrival schedules for the session throughput harness.

A schedule is computed before a run starts: it is a list of due times, in milliseconds from
the start of the run, and nothing else. Keeping *when* a session is requested separate from
*what happens once it is* keeps the two sources of delay apart. Because the due times are
fixed in advance, any gap between a due time and the moment the request actually left is the
harness falling behind, not the platform being slow, and `bench.record.summarize` reports
that gap instead of folding it into the latency figures.

Two families, and the distinction matters when reading the results:

* **Open loop** (`constant`, `poisson`, `burst`, `ramp`) — due times are independent of how
  fast sessions complete, so a platform that slows down shows up as a growing backlog. This
  is the shape that answers "what happens at N sessions per second".
* **Closed loop** (`closed_loop`) — a fixed number of workers, each starting its next session
  only when the previous one finishes. Due times are all zero because arrival is gated by
  completion. This is the shape that answers "what is the ceiling", and it cannot show a
  backlog, by construction.
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Arrival:
    """One session request and the time it is due, in ms from the start of the run."""

    index: int
    due_ms: int


@dataclass(frozen=True)
class Schedule:
    """A sequence of arrivals, and how the runner should pace them.

    `concurrency` is the closed-loop worker count, or None for an open-loop schedule whose
    pacing comes from the due times alone. `is_open_loop` is what the runner and the summary
    branch on, so neither has to re-derive the distinction from `kind`.
    """

    kind: str
    arrivals: tuple[Arrival, ...]
    concurrency: int | None = None

    @property
    def is_open_loop(self) -> bool:
        return self.concurrency is None

    def __len__(self) -> int:
        return len(self.arrivals)


def _require_positive(name: str, value: float) -> None:
    if value <= 0:
        raise ValueError(f"{name} must be positive, got {value!r}")


def _schedule(kind: str, due_times_s: Sequence[float]) -> Schedule:
    """Build an open-loop schedule from due times in seconds."""
    return Schedule(
        kind=kind,
        arrivals=tuple(
            Arrival(index=i, due_ms=round(t * 1000)) for i, t in enumerate(due_times_s)
        ),
    )


def constant(rate_per_s: float, duration_s: float) -> Schedule:
    """Evenly spaced arrivals at `rate_per_s` for `duration_s`.

    The most readable shape for a first measurement, and the least representative of real
    agent traffic: evenly spaced arrivals never collide, so a platform that only struggles
    with simultaneity will look fine here. Use `burst` to probe that.
    """
    _require_positive("rate_per_s", rate_per_s)
    _require_positive("duration_s", duration_s)
    gap = 1.0 / rate_per_s
    count = int(duration_s * rate_per_s)
    return _schedule("constant", [i * gap for i in range(count)])


def poisson(rate_per_s: float, duration_s: float, *, seed: int) -> Schedule:
    """Poisson arrivals at mean `rate_per_s`, drawn from `seed`.

    Exponential gaps, so arrivals clump the way independent callers do. `seed` is required
    rather than defaulted: a throughput figure that cannot be re-run against the same
    arrival pattern is not comparable with the next one, and leaving the seed implicit is
    the easiest way to lose that.
    """
    _require_positive("rate_per_s", rate_per_s)
    _require_positive("duration_s", duration_s)
    rng = random.Random(seed)  # nosec B311 — load shaping, not security
    due: list[float] = []
    t = 0.0
    while True:
        t += rng.expovariate(rate_per_s)
        if t >= duration_s:
            break
        due.append(t)
    return _schedule("poisson", due)


def burst(size: int, every_s: float, duration_s: float) -> Schedule:
    """`size` simultaneous arrivals every `every_s`, for `duration_s`.

    The shape an interactive agent product actually produces: a cohort of users arriving
    together, then quiet. Simultaneous arrivals are what expose per-call admission limits
    and cold-start cliffs, neither of which a smooth rate reaches.
    """
    if size <= 0:
        raise ValueError(f"size must be positive, got {size!r}")
    _require_positive("every_s", every_s)
    _require_positive("duration_s", duration_s)
    due: list[float] = []
    t = 0.0
    while t < duration_s:
        due.extend([t] * size)
        t += every_s
    return _schedule("burst", due)


def ramp(start_rate_per_s: float, end_rate_per_s: float, duration_s: float) -> Schedule:
    """Arrivals whose rate moves linearly from `start_rate_per_s` to `end_rate_per_s`.

    Finds the rate at which a platform stops keeping up, in one run, without the operator
    having to guess a ceiling first. Read it together with the skew series in the summary:
    the knee is where the backlog starts growing and never recovers.
    """
    _require_positive("start_rate_per_s", start_rate_per_s)
    _require_positive("end_rate_per_s", end_rate_per_s)
    _require_positive("duration_s", duration_s)
    # Integrating a linear rate r(t) = a + (b - a) * t / T gives a cumulative count
    # N(t) = a*t + (b - a)*t^2 / (2T). Inverting N for each whole arrival places the nth
    # due time exactly, which stepping a clock forward by 1/r(t) only approximates.
    a, b, total_s = start_rate_per_s, end_rate_per_s, duration_s
    total = a * total_s + (b - a) * total_s / 2.0
    due: list[float] = []
    for n in range(int(total)):
        target = float(n)
        if abs(b - a) < 1e-12:
            due.append(target / a)
            continue
        # Solve (b - a)/(2T) * t^2 + a*t - target = 0 for its positive root.
        qa = (b - a) / (2.0 * total_s)
        disc = a * a + 4.0 * qa * target
        if disc < 0:
            break
        due.append((-a + disc**0.5) / (2.0 * qa))
    return _schedule("ramp", [t for t in due if t < duration_s])


def closed_loop(concurrency: int, sessions: int) -> Schedule:
    """`sessions` requests run by `concurrency` workers, each starting the next on completion.

    Every due time is zero: arrival is gated by completion, not by the clock. The resulting
    figure is a saturation ceiling, and the summary omits the skew statistics for it, because
    a worker waiting for a free slot is the design of the experiment rather than a finding.
    """
    if concurrency <= 0:
        raise ValueError(f"concurrency must be positive, got {concurrency!r}")
    if sessions <= 0:
        raise ValueError(f"sessions must be positive, got {sessions!r}")
    return Schedule(
        kind="closed_loop",
        arrivals=tuple(Arrival(index=i, due_ms=0) for i in range(sessions)),
        concurrency=concurrency,
    )
