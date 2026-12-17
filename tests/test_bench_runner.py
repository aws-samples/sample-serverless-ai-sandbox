# kiro-classification: public
"""The runner, driven against a fake client: bookkeeping, failure handling and pacing.

The runner reaches the platform through two protocols the async Client_SDK already satisfies,
so everything except those call sites is exercised here with no network and no deployed stack.
Two things matter more than the timestamps: a session is released even when its measurement
fails, and a failure anywhere is recorded rather than allowed to end the run.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Final

import pytest

from bench.arrivals import Schedule, closed_loop, constant
from bench.runner import BenchClient, BenchSession, RunConfig, classify_error, run

STEP_MS: Final = 100
NO_COMMAND: Final = RunConfig(command=())


class FakeClock:
    """A clock that moves only when a fake operation says it did."""

    def __init__(self) -> None:
        self.seconds = 0.0

    def __call__(self) -> float:
        return self.seconds

    def advance_ms(self, milliseconds: int) -> None:
        self.seconds += milliseconds / 1000


@dataclass
class FakeResult:
    exit_code: int


@dataclass
class FakeResponse:
    status_code: int


class FakeHttpError(Exception):
    """Carries a response with a status code, the way an HTTP client's error does."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"HTTP {status_code}")
        self.response = FakeResponse(status_code)


class FakeSession:
    def __init__(self, session_id: str, client: FakeClient) -> None:
        self.session_id = session_id
        self._client = client
        self.terminated = 0

    def _tick(self, operation: str) -> None:
        self._client.clock.advance_ms(STEP_MS)
        self._client.calls.append(f"{self.session_id}:{operation}")
        failure = self._client.fail_on.get(operation)
        if failure is not None:
            raise failure

    async def wait_ready(self, *, timeout: float = 120.0) -> None:
        await asyncio.sleep(0)
        self._tick("wait_ready")

    async def execute(self, command: list[str], *, timeout_seconds: int = 60) -> Any:
        await asyncio.sleep(0)
        self._tick("execute")
        return FakeResult(self._client.exit_code)

    async def suspend(self) -> dict[str, Any]:
        await asyncio.sleep(0)
        self._tick("suspend")
        return {}

    async def resume(self) -> dict[str, Any]:
        await asyncio.sleep(0)
        self._tick("resume")
        return {}

    async def terminate(self) -> dict[str, Any]:
        await asyncio.sleep(0)
        # Only the first termination releases the slot: the runner may call this again on
        # the way out of a failure, and a second decrement would understate concurrency.
        if self.terminated == 0:
            self._client.in_flight -= 1
        self.terminated += 1
        self._tick("terminate")
        return {}


class FakeClient:
    """A client whose every operation costs one step of the fake clock."""

    def __init__(
        self, *, fail_on: dict[str, Exception] | None = None, exit_code: int = 0
    ) -> None:
        self.clock = FakeClock()
        self.calls: list[str] = []
        self.fail_on = fail_on or {}
        self.exit_code = exit_code
        self.sessions: list[FakeSession] = []
        self.in_flight = 0
        self.peak_in_flight = 0

    async def create_session(self) -> BenchSession:
        await asyncio.sleep(0)
        session = FakeSession(f"s{len(self.sessions)}", self)
        self.sessions.append(session)
        self.clock.advance_ms(STEP_MS)
        self.calls.append(f"{session.session_id}:create")
        failure = self.fail_on.get("create")
        if failure is not None:
            raise failure
        self.in_flight += 1
        self.peak_in_flight = max(self.peak_in_flight, self.in_flight)
        return session


def _operations(client: FakeClient, session_id: str) -> list[str]:
    return [
        call.split(":", 1)[1]
        for call in client.calls
        if call.startswith(f"{session_id}:")
    ]


def _run(
    client: FakeClient, schedule: Schedule, config: RunConfig | None = None
) -> Any:
    """Run on the fake clock, so no real time passes and the timestamps are exact."""
    return asyncio.run(run(client, schedule, config, clock=client.clock))


def test_the_fake_satisfies_the_protocol_the_runner_depends_on() -> None:
    # If this fails, the runner's contract has drifted from the SDK surface it is written
    # against, and the rest of this file would be testing a shape nothing implements.
    assert isinstance(FakeClient(), BenchClient)


def test_every_boundary_of_a_clean_session_is_timestamped() -> None:
    client = FakeClient()

    (record,) = _run(client, closed_loop(concurrency=1, sessions=1))

    assert record.ok
    assert record.session_id == "s0"
    assert record.exec_exit_code == 0
    assert _operations(client, "s0") == ["create", "wait_ready", "execute", "terminate"]
    # One step per operation, and the request itself leaves before the first of them.
    assert record.create_sent_ms == 0
    assert record.phase_ms("control_plane") == STEP_MS
    assert record.phase_ms("start") == STEP_MS
    assert record.phase_ms("exec") == STEP_MS
    assert record.phase_ms("terminate") == STEP_MS
    assert record.phase_ms("total") == 4 * STEP_MS


def test_suspend_and_resume_are_timed_through_to_serving_again() -> None:
    client = FakeClient()

    (record,) = _run(
        client, closed_loop(concurrency=1, sessions=1), RunConfig(suspend_resume=True)
    )

    assert record.ok
    assert _operations(client, "s0") == [
        "create",
        "wait_ready",
        "suspend",
        "resume",
        "wait_ready",
        "execute",
        "terminate",
    ]
    assert record.phase_ms("suspend") == STEP_MS
    # Resume covers the call and the second readiness wait, because the useful quantity is
    # how long until the session can be used again.
    assert record.phase_ms("resume") == 2 * STEP_MS


def test_no_command_is_run_when_none_was_asked_for() -> None:
    client = FakeClient()

    (record,) = _run(client, closed_loop(concurrency=1, sessions=1), NO_COMMAND)

    assert record.ok
    assert "execute" not in _operations(client, "s0")
    assert record.exec_sent_ms is None


def test_a_session_whose_measurement_fails_is_still_released() -> None:
    client = FakeClient(fail_on={"execute": FakeHttpError(503)})

    (record,) = _run(client, closed_loop(concurrency=1, sessions=1))

    assert not record.ok
    assert record.failed_phase == "exec"
    assert record.error_class == "http_503"
    # The run lost the measurement; it must not also leak a billable sandbox.
    assert client.sessions[0].terminated == 1


def test_a_failure_to_create_leaves_no_session_to_release() -> None:
    client = FakeClient(fail_on={"create": FakeHttpError(429)})

    records = _run(client, closed_loop(concurrency=1, sessions=2))

    assert [r.error_class for r in records] == ["http_429", "http_429"]
    assert all(r.failed_phase == "create" for r in records)
    assert all(r.create_ok_ms is None for r in records)
    assert all(session.terminated == 0 for session in client.sessions)


def test_a_command_that_exits_non_zero_is_not_counted_as_work_done() -> None:
    client = FakeClient(exit_code=2)

    (record,) = _run(client, closed_loop(concurrency=1, sessions=1))

    assert not record.ok
    assert record.failed_phase == "exec"
    assert record.exec_exit_code == 2
    assert record.error_class == "RuntimeError"
    assert client.sessions[0].terminated == 1


def test_one_failed_session_does_not_end_the_run() -> None:
    client = FakeClient(fail_on={"wait_ready": TimeoutError("not serving")})

    records = _run(client, closed_loop(concurrency=2, sessions=6))

    assert len(records) == 6
    assert {r.error_class for r in records} == {"timeout"}
    assert [r.index for r in records] == list(range(6))


def test_records_come_back_in_arrival_order_whatever_order_they_finished_in() -> None:
    client = FakeClient()

    records = _run(client, closed_loop(concurrency=4, sessions=12), NO_COMMAND)

    assert [r.index for r in records] == list(range(12))


def test_each_record_is_handed_over_as_it_lands() -> None:
    client = FakeClient()
    seen: list[int] = []

    records = asyncio.run(
        run(
            client,
            closed_loop(concurrency=2, sessions=5),
            NO_COMMAND,
            on_record=lambda record: seen.append(record.index),
            clock=client.clock,
        )
    )

    # Streaming is what lets an interrupted run keep its data, so every record must have
    # been offered exactly once.
    assert sorted(seen) == [r.index for r in records]


def test_a_closed_loop_run_keeps_its_worker_count() -> None:
    client = FakeClient()

    _run(client, closed_loop(concurrency=3, sessions=9), NO_COMMAND)

    assert client.peak_in_flight <= 3


def test_an_open_loop_run_respects_the_in_flight_cap() -> None:
    client = FakeClient()
    # Twenty arrivals offered as fast as the schedule allows, with only two slots. Real time
    # is used here, because pacing is what is under test.
    schedule = constant(rate_per_s=200, duration_s=0.1)

    records = asyncio.run(run(client, schedule, RunConfig(command=(), max_in_flight=2)))

    assert len(records) == 20
    assert client.peak_in_flight <= 2


def test_an_open_loop_arrival_is_never_sent_early() -> None:
    client = FakeClient()
    schedule = constant(rate_per_s=20, duration_s=0.5)

    records = asyncio.run(run(client, schedule, NO_COMMAND))

    assert len(records) == 10
    # Real time again, so the only safe assertion is the direction: a request may be late,
    # never early.
    skews = [r.phase_ms("skew") for r in records]
    assert all(skew is not None and skew >= 0 for skew in skews)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (FakeHttpError(429), "http_429"),
        (FakeHttpError(502), "http_502"),
        (TimeoutError("slow"), "timeout"),
        (RuntimeError("boom"), "RuntimeError"),
        (ValueError("nope"), "ValueError"),
    ],
)
def test_errors_are_classified_by_what_a_reader_would_act_on(
    error: Exception, expected: str
) -> None:
    assert classify_error(error) == expected


def test_a_long_error_is_truncated_in_the_record() -> None:
    client = FakeClient(fail_on={"create": RuntimeError("x" * 2_000)})

    (record,) = _run(client, closed_loop(concurrency=1, sessions=1))

    assert record.error is not None
    assert len(record.error) == 500


def test_an_empty_schedule_runs_nothing() -> None:
    client = FakeClient()

    records = _run(client, Schedule(kind="constant", arrivals=()))

    assert records == []
    assert client.calls == []
