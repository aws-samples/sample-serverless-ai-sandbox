# kiro-classification: public
"""The driver: turns a schedule into sessions and records what each one cost.

The runner talks to the platform only through the two protocols below, which the async
Client_SDK satisfies as it stands. That is what lets the offline suite exercise the pacing,
the bookkeeping and the failure handling against a fake, with no network and no deployed
stack: everything here except the SDK call sites is testable, and the parts that are not
testable offline are one method each.

A session is always released. If a measurement fails midway the runner still terminates the
session it created, because a leaked sandbox keeps billing and competes with every later
arrival for the same capacity — which would show up as the platform slowing down.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from bench.arrivals import Arrival, Schedule
from bench.record import SessionRecord

#: Enough of a command to prove the sandbox ran something, and little enough that the figure
#: is the platform's overhead rather than the payload's. Override with --command to measure a
#: real workload instead.
DEFAULT_COMMAND: tuple[str, ...] = ("python3", "-c", "pass")


@runtime_checkable
class BenchSession(Protocol):
    """The session surface the runner needs. `AsyncSandboxSession` satisfies it."""

    session_id: str

    async def wait_ready(self, *, timeout: float = ...) -> None: ...

    async def execute(
        self, command: list[str], *, timeout_seconds: int = ...
    ) -> Any: ...

    async def suspend(self) -> dict[str, Any]: ...

    async def resume(self) -> dict[str, Any]: ...

    async def terminate(self) -> dict[str, Any]: ...


@runtime_checkable
class BenchClient(Protocol):
    """The client surface the runner needs. `AsyncSandboxClient` satisfies it."""

    async def create_session(self) -> BenchSession: ...


@dataclass(frozen=True)
class RunConfig:
    """What to do with each session, and the limits the run is held to."""

    command: tuple[str, ...] = DEFAULT_COMMAND
    exec_timeout_s: int = 60
    #: Generous by default: a readiness timeout shorter than a cold start turns a slow start
    #: into a failed session, which is the one error this harness must not manufacture.
    ready_timeout_s: float = 180.0
    #: Suspend and resume each session before running the command, so the cost of restoring
    #: a session is measured in the same run as the cost of creating one.
    suspend_resume: bool = False
    #: A ceiling on concurrent sessions under an open-loop schedule. It bounds spend and
    #: local file descriptors; reaching it is itself a result, and shows up as backlog.
    max_in_flight: int = 64


@dataclass
class _Run:
    """Mutable state shared by the sessions of one run."""

    records: list[SessionRecord] = field(default_factory=list)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def classify_error(exc: BaseException) -> str:
    """A coarse class for an exception: HTTP status if it carries one, else timeout or type.

    Structural rather than isinstance-based, so this module does not import the SDK's HTTP
    client to name the status code of a throttle — which is the single most likely reason a
    throughput run stops scaling.
    """
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    if isinstance(status, int):
        return f"http_{status}"
    if isinstance(exc, TimeoutError):
        return "timeout"
    return type(exc).__name__


async def _one_session(
    client: BenchClient,
    arrival: Arrival,
    config: RunConfig,
    now_ms: Callable[[], int],
) -> SessionRecord:
    """Take one session through its lifecycle, timestamping each boundary."""
    record = SessionRecord(index=arrival.index, due_ms=arrival.due_ms)
    session: BenchSession | None = None
    phase = "create"

    try:
        record.create_sent_ms = now_ms()
        session = await client.create_session()
        record.create_ok_ms = now_ms()
        record.session_id = session.session_id or None

        phase = "start"
        await session.wait_ready(timeout=config.ready_timeout_s)
        record.serving_ms = now_ms()

        if config.suspend_resume:
            phase = "suspend"
            record.suspend_sent_ms = now_ms()
            await session.suspend()
            record.suspend_ok_ms = now_ms()

            # Resume is timed through to the endpoint serving again, not to the call
            # returning. The useful quantity is how long until the session can be used.
            phase = "resume"
            record.resume_sent_ms = now_ms()
            await session.resume()
            await session.wait_ready(timeout=config.ready_timeout_s)
            record.resume_ok_ms = now_ms()

        if config.command:
            phase = "exec"
            record.exec_sent_ms = now_ms()
            result = await session.execute(
                list(config.command), timeout_seconds=config.exec_timeout_s
            )
            record.exec_ok_ms = now_ms()
            exit_code = getattr(result, "exit_code", None)
            if isinstance(exit_code, int):
                record.exec_exit_code = exit_code
                if exit_code != 0:
                    # A sandbox that served but could not run the command has not done the
                    # work the rate is supposed to count.
                    raise RuntimeError(f"command exited {exit_code}")

        phase = "terminate"
        record.terminate_sent_ms = now_ms()
        await session.terminate()
        record.terminate_ok_ms = now_ms()
        record.ok = True

    except Exception as exc:  # noqa: BLE001 — every failure is data; none should stop the run
        record.error_class = classify_error(exc)
        record.error = str(exc)[:500]
        record.failed_phase = phase
        if session is not None and record.terminate_ok_ms is None:
            # Best effort, and untimed: the measurement is already lost, but the session
            # must not outlive it.
            with contextlib.suppress(Exception):
                await session.terminate()

    return record


async def _sleep_until(due_ms: int, now_ms: Callable[[], int]) -> None:
    delay_ms = due_ms - now_ms()
    if delay_ms > 0:
        await asyncio.sleep(delay_ms / 1000)


async def _bounded_session(
    semaphore: asyncio.Semaphore,
    client: BenchClient,
    arrival: Arrival,
    config: RunConfig,
    now_ms: Callable[[], int],
    finish: Callable[[SessionRecord], Awaitable[None]],
) -> None:
    """Run one session with the caller's semaphore slot, and release it on the way out."""
    try:
        record = await _one_session(client, arrival, config, now_ms)
    finally:
        semaphore.release()
    await finish(record)


async def run(
    client: BenchClient,
    schedule: Schedule,
    config: RunConfig | None = None,
    *,
    on_record: Callable[[SessionRecord], None] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> list[SessionRecord]:
    """Execute `schedule` against `client` and return one record per arrival.

    `on_record` is called as each session finishes, under the run's lock, so a caller can
    stream records to a file and keep the results of a run that is interrupted. `clock` is
    injected so a test can drive a run without real time passing.
    """
    config = config or RunConfig()
    started = clock()
    state = _Run()

    def now_ms() -> int:
        return round((clock() - started) * 1000)

    async def finish(record: SessionRecord) -> None:
        async with state.lock:
            state.records.append(record)
            if on_record is not None:
                on_record(record)

    if schedule.is_open_loop:
        # Pacing is the schedule's; the semaphore only caps how many sessions may be in
        # flight. Waiting for a slot delays the next arrival too, so a run that hits the cap
        # reports a growing backlog rather than silently reshaping its own load.
        semaphore = asyncio.Semaphore(config.max_in_flight)
        tasks: list[asyncio.Task[None]] = []
        for arrival in schedule.arrivals:
            await _sleep_until(arrival.due_ms, now_ms)
            await semaphore.acquire()
            tasks.append(
                asyncio.create_task(
                    _bounded_session(semaphore, client, arrival, config, now_ms, finish)
                )
            )
        if tasks:
            await asyncio.gather(*tasks)
    else:
        queue: asyncio.Queue[Arrival] = asyncio.Queue()
        for arrival in schedule.arrivals:
            queue.put_nowait(arrival)

        async def worker() -> None:
            while True:
                try:
                    arrival = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                await finish(await _one_session(client, arrival, config, now_ms))

        await asyncio.gather(*(worker() for _ in range(schedule.concurrency or 1)))

    state.records.sort(key=lambda record: record.index)
    return state.records
