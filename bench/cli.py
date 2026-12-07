# kiro-classification: public
"""Command line entry point for the session throughput harness.

Schedule construction is a pure function of the parsed arguments, and `--dry-run` stops
after it. A run costs money and takes minutes, so the shape and the session count are worth
seeing before anything is created; a dry run needs no credentials, no deployed stack and no
network.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shlex
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from bench.arrivals import Schedule, burst, closed_loop, constant, poisson, ramp
from bench.record import SessionRecord, summarize
from bench.runner import DEFAULT_COMMAND, BenchClient, RunConfig, run

_SCHEDULES = ("constant", "poisson", "burst", "ramp", "closed-loop")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m bench",
        description="Measure how many sandbox sessions per second a deployment sustains.",
    )

    target = parser.add_argument_group("target")
    target.add_argument(
        "--api-url", help="Control plane API URL. Required unless --dry-run is given."
    )
    target.add_argument(
        "--region", default="us-east-1", help="AWS region (default us-east-1)."
    )
    target.add_argument(
        "--token", default=None, help="Bearer token for a multi-tenant deployment."
    )

    shape = parser.add_argument_group("load shape")
    shape.add_argument("--schedule", choices=_SCHEDULES, default="constant")
    shape.add_argument(
        "--rate",
        type=float,
        default=1.0,
        help="Sessions per second for constant and poisson.",
    )
    shape.add_argument(
        "--duration", type=float, default=60.0, help="Run length in seconds."
    )
    shape.add_argument(
        "--seed", type=int, default=0, help="Seed for poisson arrivals (default 0)."
    )
    shape.add_argument("--burst-size", type=int, default=10, help="Arrivals per burst.")
    shape.add_argument(
        "--every", type=float, default=30.0, help="Seconds between bursts."
    )
    shape.add_argument(
        "--start-rate", type=float, default=0.5, help="Opening rate for ramp."
    )
    shape.add_argument(
        "--end-rate", type=float, default=5.0, help="Closing rate for ramp."
    )
    shape.add_argument(
        "--concurrency",
        type=int,
        default=4,
        help="Workers for the closed-loop schedule.",
    )
    shape.add_argument(
        "--sessions",
        type=int,
        default=50,
        help="Total sessions for the closed-loop schedule.",
    )

    work = parser.add_argument_group("per-session work")
    work.add_argument(
        "--command",
        default=shlex.join(DEFAULT_COMMAND),
        help=f"Command to run inside each sandbox (default {shlex.join(DEFAULT_COMMAND)!r}).",
    )
    work.add_argument(
        "--no-exec",
        action="store_true",
        help="Create, wait for serving, and terminate without running a command.",
    )
    work.add_argument(
        "--suspend-resume",
        action="store_true",
        help="Suspend and resume each session before the command, and time both.",
    )
    work.add_argument(
        "--exec-timeout", type=int, default=60, help="Command timeout, seconds."
    )
    work.add_argument(
        "--ready-timeout", type=float, default=180.0, help="Readiness timeout, seconds."
    )

    limits = parser.add_argument_group("limits and output")
    limits.add_argument(
        "--max-in-flight",
        type=int,
        default=64,
        help="Cap on concurrent sessions for an open-loop schedule (default 64).",
    )
    limits.add_argument(
        "--warmup",
        type=int,
        default=0,
        help="Exclude this many of the earliest sessions from the summary.",
    )
    limits.add_argument(
        "--out",
        default="bench-runs",
        help="Directory for run output (default bench-runs).",
    )
    limits.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the schedule and exit without creating anything.",
    )
    return parser


def schedule_from_args(args: argparse.Namespace) -> Schedule:
    """Build the schedule named by `--schedule` from the shape arguments."""
    if args.schedule == "constant":
        return constant(args.rate, args.duration)
    if args.schedule == "poisson":
        return poisson(args.rate, args.duration, seed=args.seed)
    if args.schedule == "burst":
        return burst(args.burst_size, args.every, args.duration)
    if args.schedule == "ramp":
        return ramp(args.start_rate, args.end_rate, args.duration)
    if args.schedule == "closed-loop":
        return closed_loop(args.concurrency, args.sessions)
    raise ValueError(f"unknown schedule {args.schedule!r}")


def config_from_args(args: argparse.Namespace) -> RunConfig:
    command: tuple[str, ...] = () if args.no_exec else tuple(shlex.split(args.command))
    return RunConfig(
        command=command,
        exec_timeout_s=args.exec_timeout,
        ready_timeout_s=args.ready_timeout,
        suspend_resume=args.suspend_resume,
        max_in_flight=args.max_in_flight,
    )


def describe(schedule: Schedule, config: RunConfig) -> str:
    """A one-screen account of what a run will do, for --dry-run and for the run header."""
    lines = [
        f"schedule       {schedule.kind} ({'open loop' if schedule.is_open_loop else 'closed loop'})",
        f"sessions       {len(schedule)}",
    ]
    if schedule.arrivals:
        span_s = schedule.arrivals[-1].due_ms / 1000
        lines.append(f"arrival span   {span_s:.1f}s")
        if schedule.is_open_loop and span_s > 0 and len(schedule) > 1:
            # n arrivals span n-1 gaps. Dividing by n instead overstates the offered rate,
            # which is the one number in this block a reader is likely to quote.
            lines.append(
                f"offered rate   {(len(schedule) - 1) / span_s:.2f} sessions/s"
            )
    if schedule.concurrency is not None:
        lines.append(f"workers        {schedule.concurrency}")
    else:
        lines.append(f"max in flight  {config.max_in_flight}")
    lines.append(
        f"command        {shlex.join(config.command) if config.command else '(none)'}"
    )
    lines.append(f"suspend/resume {'yes' if config.suspend_resume else 'no'}")
    return "\n".join(lines)


def _make_client(args: argparse.Namespace) -> BenchClient:
    """Build the real client. Imported here so --dry-run needs no SDK or credentials."""
    # The module rather than the name: the SDK ships no py.typed marker, and a wrapped
    # `from ... import (name)` would carry the ignore on the name instead of the import.
    from agent_sandbox import async_client  # type: ignore[import-untyped]

    return async_client.AsyncSandboxClient(
        api_url=args.api_url, region=args.region, token=args.token
    )


async def _run_and_write(
    args: argparse.Namespace, schedule: Schedule, config: RunConfig
) -> int:
    run_dir = Path(args.out) / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    run_dir.mkdir(parents=True, exist_ok=True)
    records_path = run_dir / "sessions.jsonl"

    client = _make_client(args)
    print(describe(schedule, config))
    print(f"output         {run_dir}\n", flush=True)

    # Records are streamed as they land, so an interrupted run still leaves its data behind.
    with records_path.open("w", encoding="utf-8") as handle:

        def write(record: SessionRecord) -> None:
            handle.write(json.dumps(record.to_dict()) + "\n")
            handle.flush()
            state = (
                "ok"
                if record.ok
                else f"FAIL {record.failed_phase}:{record.error_class}"
            )
            total = record.phase_ms("total")
            print(f"  session {record.index:5d} {state} total={total}ms", flush=True)

        try:
            records = await run(client, schedule, config, on_record=write)
        finally:
            closer = getattr(client, "close", None)
            if closer is not None:
                await closer()

    summary: dict[str, Any] = summarize(
        records,
        schedule_kind=schedule.kind,
        is_open_loop=schedule.is_open_loop,
        warmup=args.warmup,
    )
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print("\n" + json.dumps(summary, indent=2))
    # A run in which nothing completed is a failed run, not a rate of zero.
    return 0 if summary["completed"] else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    schedule = schedule_from_args(args)
    config = config_from_args(args)

    if args.dry_run:
        print(describe(schedule, config))
        return 0
    if not args.api_url:
        parser.error("--api-url is required unless --dry-run is given")
    if not len(schedule):
        parser.error("the schedule is empty; raise --duration or --rate")

    return asyncio.run(_run_and_write(args, schedule, config))


if __name__ == "__main__":
    sys.exit(main())
