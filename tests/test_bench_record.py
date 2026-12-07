# kiro-classification: public
"""The record and its summary: what each phase measures, and what the summary refuses to claim.

The figures a throughput run reports are only as honest as their boundaries, so the cases
below pin the ones that are easy to get wrong: a rate computed over the window of the sessions
it counts, warmup excluded from the figures but not from the record, and no backlog claim for a
schedule whose arrivals are gated by completion.
"""

from __future__ import annotations

from typing import Final

import pytest

from bench.record import SessionRecord, percentile, summarize

PHASE_STEP_MS: Final = 100


def _complete(
    index: int, *, start_ms: int, step_ms: int = PHASE_STEP_MS
) -> SessionRecord:
    """A record that ran cleanly, one step per phase, beginning at `start_ms`."""
    t = start_ms
    return SessionRecord(
        index=index,
        due_ms=start_ms,
        create_sent_ms=t,
        create_ok_ms=t + step_ms,
        serving_ms=t + 2 * step_ms,
        exec_sent_ms=t + 2 * step_ms,
        exec_ok_ms=t + 3 * step_ms,
        terminate_sent_ms=t + 3 * step_ms,
        terminate_ok_ms=t + 4 * step_ms,
        session_id=f"s-{index}",
        exec_exit_code=0,
        ok=True,
    )


def test_a_phase_the_session_never_reached_has_no_duration() -> None:
    record = SessionRecord(index=0, due_ms=0, create_sent_ms=10, create_ok_ms=60)

    assert record.phase_ms("control_plane") == 50
    assert record.phase_ms("start") is None
    assert record.phase_ms("total") is None


def test_an_unknown_phase_is_a_programming_error() -> None:
    with pytest.raises(KeyError):
        SessionRecord(index=0, due_ms=0).phase_ms("warmup")


def test_skew_is_the_gap_between_due_and_sent() -> None:
    record = SessionRecord(index=0, due_ms=1_000, create_sent_ms=1_250)

    assert record.phase_ms("skew") == 250


def test_percentile_reports_a_value_someone_actually_saw() -> None:
    values = [10, 20, 30, 40]

    assert percentile(values, 0.5) == 20
    assert percentile(values, 0.95) == 40
    assert percentile(values, 0.0) == 10
    assert percentile([], 0.5) is None


def test_percentile_refuses_a_quantile_outside_the_unit_interval() -> None:
    with pytest.raises(ValueError):
        percentile([1, 2], 1.5)


def test_throughput_is_measured_over_the_window_of_the_sessions_counted() -> None:
    # Four sessions, one per second, each taking 400ms: first request out at 0, last
    # acknowledgement in at 3400.
    records = [_complete(i, start_ms=i * 1000) for i in range(4)]

    summary = summarize(records, schedule_kind="constant", is_open_loop=True)

    assert summary["completed"] == 4
    assert summary["window_ms"] == 3_400
    assert summary["sessions_per_s"] == pytest.approx(1.176, abs=0.001)


def test_warmup_leaves_the_record_alone_and_the_figures_without_it() -> None:
    records = [_complete(i, start_ms=i * 1000) for i in range(4)]

    summary = summarize(records, schedule_kind="constant", is_open_loop=True, warmup=2)

    assert summary["attempted"] == 4
    assert summary["warmup_excluded"] == 2
    assert summary["completed"] == 2
    # Window now spans the last two only: 2000 out to 3400 in.
    assert summary["window_ms"] == 1_400


def test_failures_are_counted_by_class_and_never_counted_as_throughput() -> None:
    throttled = SessionRecord(
        index=0,
        due_ms=0,
        create_sent_ms=0,
        error_class="http_429",
        failed_phase="create",
    )
    timed_out = SessionRecord(
        index=1, due_ms=0, create_sent_ms=0, error_class="timeout", failed_phase="start"
    )
    records = [throttled, timed_out, _complete(2, start_ms=0)]

    summary = summarize(records, schedule_kind="burst", is_open_loop=True)

    assert summary["completed"] == 1
    assert summary["failed"] == 2
    assert summary["failures"] == {"http_429": 1, "timeout": 1}


def test_a_failure_without_a_class_is_still_counted() -> None:
    records = [SessionRecord(index=0, due_ms=0, create_sent_ms=0)]

    summary = summarize(records, schedule_kind="constant", is_open_loop=True)

    assert summary["failures"] == {"unknown": 1}
    assert summary["sessions_per_s"] is None


def test_a_closed_loop_run_makes_no_claim_about_backlog() -> None:
    # Every arrival is due at zero, so a worker waiting its turn would read as skew.
    records = [_complete(i, start_ms=i * 400) for i in range(4)]

    summary = summarize(records, schedule_kind="closed_loop", is_open_loop=False)

    assert "backlog" not in summary
    assert "skew" not in summary["phase_ms"]
    assert summary["phase_ms"]["total"]["p50_ms"] == 400


def test_an_open_loop_run_reports_whether_the_harness_kept_up() -> None:
    on_time = [_complete(i, start_ms=i * 1000) for i in range(10)]

    summary = summarize(on_time, schedule_kind="constant", is_open_loop=True)

    assert summary["backlog"]["kept_up"] is True
    assert summary["backlog"]["skew_p50_ms"] == 0
    assert summary["phase_ms"]["skew"]["p50_ms"] == 0


def test_a_backlog_that_grows_is_reported_as_not_keeping_up() -> None:
    # All ten were due at the start of the run, but went out a second apart: by the last one
    # the harness is nine seconds behind its own schedule.
    records = []
    for i in range(10):
        record = _complete(i, start_ms=i * 1000)
        record.due_ms = 0
        records.append(record)

    summary = summarize(records, schedule_kind="constant", is_open_loop=True)
    backlog = summary["backlog"]

    assert backlog["kept_up"] is False
    assert backlog["skew_trend_ms"] is not None
    assert backlog["skew_trend_ms"] > 0


def test_warmup_cannot_be_negative() -> None:
    with pytest.raises(ValueError):
        summarize([], schedule_kind="constant", is_open_loop=True, warmup=-1)


def test_a_run_with_nothing_to_report_reports_nothing_rather_than_zero() -> None:
    summary = summarize([], schedule_kind="constant", is_open_loop=True)

    assert summary["completed"] == 0
    assert summary["window_ms"] is None
    assert summary["sessions_per_s"] is None
    assert summary["phase_ms"] == {}
    assert summary["backlog"] == {"n": 0, "kept_up": None}
