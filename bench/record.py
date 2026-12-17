# kiro-classification: public
"""The per-session record and the summary derived from a run.

Every timestamp is milliseconds from the start of the run, taken from a monotonic clock, so
the records of one run are comparable with each other and nothing in them depends on the wall
clock. A field left as None means the run never reached that point, which is why a failed
session still produces a record: where it stopped is the finding.

The summary is deliberately split into a throughput figure, a per-phase latency breakdown,
and a backlog section. A single sessions-per-second number says whether a platform kept up but
not where the time went, and a latency breakdown says where the time went but not whether the
offered rate was ever reached. Reporting one without the other is how a benchmark ends up
describing its own harness.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

#: Phase name -> (start field, end field). The order is the order a session moves through,
#: and `total` deliberately spans from the request leaving to the terminate being acknowledged
#: rather than to the last phase that happens to be populated.
PHASES: tuple[tuple[str, str, str], ...] = (
    ("skew", "due_ms", "create_sent_ms"),
    ("control_plane", "create_sent_ms", "create_ok_ms"),
    ("start", "create_ok_ms", "serving_ms"),
    ("suspend", "suspend_sent_ms", "suspend_ok_ms"),
    ("resume", "resume_sent_ms", "resume_ok_ms"),
    ("exec", "exec_sent_ms", "exec_ok_ms"),
    ("terminate", "terminate_sent_ms", "terminate_ok_ms"),
    ("total", "create_sent_ms", "terminate_ok_ms"),
)

#: A backlog this large means the harness, not the platform, set the pace: the offered rate
#: was never actually offered. Runs over this threshold are flagged rather than discarded,
#: because the rate at which the harness itself saturates is worth knowing once.
_KEPT_UP_SKEW_P99_MS = 1000

#: Fraction of a run taken as its head and tail when testing whether the backlog grew. A
#: tenth is small enough to sit inside one scaling step and large enough to hold a few
#: sessions at the rates this harness is used at.
_TREND_FRACTION = 0.1


@dataclass
class SessionRecord:
    """One session's lifecycle, as timestamps and an outcome."""

    index: int
    due_ms: int
    create_sent_ms: int | None = None
    create_ok_ms: int | None = None
    serving_ms: int | None = None
    suspend_sent_ms: int | None = None
    suspend_ok_ms: int | None = None
    resume_sent_ms: int | None = None
    resume_ok_ms: int | None = None
    exec_sent_ms: int | None = None
    exec_ok_ms: int | None = None
    terminate_sent_ms: int | None = None
    terminate_ok_ms: int | None = None
    session_id: str | None = None
    #: The command's exit status, where the platform reported one. A sandbox that served but
    #: could not run the command is recorded as a failure, so this is kept for diagnosis
    #: rather than as the signal.
    exec_exit_code: int | None = None
    ok: bool = False
    #: A coarse class, not a message: `http_429`, `timeout`, or the exception type name.
    #: Counted in the summary, where the distribution is the point.
    error_class: str | None = None
    #: The message, kept for the record file only. A throughput run that fails is usually
    #: failing for one reason, and reading it should not require a second run with logging on.
    error: str | None = None
    #: The phase the session was in when it failed, so a failure is placeable without
    #: re-deriving it from which timestamps are missing.
    failed_phase: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def phase_ms(self, name: str) -> int | None:
        """The duration of one named phase, or None if the session never completed it."""
        for phase, start_field, end_field in PHASES:
            if phase != name:
                continue
            start = getattr(self, start_field)
            end = getattr(self, end_field)
            if start is None or end is None:
                return None
            return int(end) - int(start)
        raise KeyError(f"unknown phase {name!r}")


def percentile(values: Sequence[float], q: float) -> float | None:
    """Nearest-rank percentile of `values` at `q` in [0, 1], or None when empty.

    Nearest-rank rather than interpolated: at the sample sizes a throughput run produces,
    an interpolated p99 is a number no single session ever experienced.
    """
    if not 0.0 <= q <= 1.0:
        raise ValueError(f"q must be in [0, 1], got {q!r}")
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(q * len(ordered)))
    return float(ordered[rank - 1])


def _phase_stats(durations: Sequence[int]) -> dict[str, Any]:
    return {
        "n": len(durations),
        "p50_ms": percentile(durations, 0.5),
        "p95_ms": percentile(durations, 0.95),
        "max_ms": max(durations) if durations else None,
    }


def _backlog(records: Sequence[SessionRecord]) -> dict[str, Any]:
    """How far behind its own schedule the harness ran, and whether that gap grew."""
    skews = [r.phase_ms("skew") for r in records]
    present = [s for s in skews if s is not None]
    if not present:
        return {"n": 0, "kept_up": None}

    head_tail = max(1, int(len(present) * _TREND_FRACTION))
    head = percentile(present[:head_tail], 0.5)
    tail = percentile(present[-head_tail:], 0.5)
    p99 = percentile(present, 0.99)
    return {
        "n": len(present),
        "skew_p50_ms": percentile(present, 0.5),
        "skew_p99_ms": p99,
        # A growing gap is the signal that the offered rate exceeded what the platform (or
        # the harness) could absorb. The absolute p99 alone cannot tell a slow start from a
        # backlog that never recovered.
        "skew_trend_ms": None if head is None or tail is None else tail - head,
        "kept_up": p99 is not None and p99 <= _KEPT_UP_SKEW_P99_MS,
    }


def summarize(
    records: Sequence[SessionRecord],
    *,
    schedule_kind: str,
    is_open_loop: bool,
    warmup: int = 0,
) -> dict[str, Any]:
    """Reduce a run's records to a throughput figure, a latency breakdown and a backlog.

    `warmup` drops that many of the earliest records from the throughput and latency figures.
    The first sessions of a run pay for whatever the platform had not yet allocated, and a
    rate computed across them describes the start of the run rather than its steady state.
    The dropped records stay in the record file; only the summary excludes them.
    """
    if warmup < 0:
        raise ValueError(f"warmup must not be negative, got {warmup!r}")

    attempted = list(records)
    considered = attempted[warmup:]
    completed = [r for r in considered if r.ok]

    failures: dict[str, int] = {}
    for record in considered:
        if record.ok:
            continue
        failures[record.error_class or "unknown"] = (
            failures.get(record.error_class or "unknown", 0) + 1
        )

    # The window is bounded by the sessions counted in it: first request out to last
    # acknowledgement in. Measuring instead from the start of the run would charge the rate
    # for the warmup that was just excluded.
    starts = [r.create_sent_ms for r in completed if r.create_sent_ms is not None]
    ends = [r.terminate_ok_ms for r in completed if r.terminate_ok_ms is not None]
    window_ms = (max(ends) - min(starts)) if starts and ends else None
    sessions_per_s = (
        round(len(completed) * 1000 / window_ms, 3)
        if window_ms and window_ms > 0
        else None
    )

    phase_ms: dict[str, dict[str, Any]] = {}
    for phase, _, _ in PHASES:
        # Skew is a property of an open-loop schedule. Under a closed loop every arrival is
        # due at zero and the "gap" is just the worker waiting its turn, so reporting it
        # would read as a finding about the platform.
        if phase == "skew" and not is_open_loop:
            continue
        durations = [d for d in (r.phase_ms(phase) for r in completed) if d is not None]
        if durations:
            phase_ms[phase] = _phase_stats(durations)

    summary: dict[str, Any] = {
        "schedule": schedule_kind,
        "open_loop": is_open_loop,
        "attempted": len(attempted),
        "warmup_excluded": min(warmup, len(attempted)),
        "completed": len(completed),
        "failed": len(considered) - len(completed),
        "failures": failures,
        "window_ms": window_ms,
        "sessions_per_s": sessions_per_s,
        "phase_ms": phase_ms,
    }
    if is_open_loop:
        summary["backlog"] = _backlog(completed)
    return summary
