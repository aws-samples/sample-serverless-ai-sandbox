# kiro-classification: public
"""The harness command line: schedule construction, and the runs it refuses to start.

Schedule construction is a pure function of the parsed arguments, so the mapping from flags
to load shape is checkable offline. `--dry-run` is covered here too, because its whole purpose
is to answer "what would this run do" without credentials, a stack, or a bill.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from bench import cli
from bench.cli import build_parser, config_from_args, describe, main, schedule_from_args
from bench.runner import DEFAULT_COMMAND


def _argv(command_line: str) -> list[str]:
    """Split a command line written the way it would be typed."""
    return command_line.split()


def _args(command_line: str = "") -> argparse.Namespace:
    return build_parser().parse_args(_argv(command_line))


def test_the_default_run_is_a_modest_constant_rate() -> None:
    schedule = schedule_from_args(_args())

    assert schedule.kind == "constant"
    assert schedule.is_open_loop
    assert len(schedule) == 60


def test_each_schedule_flag_builds_the_shape_it_names() -> None:
    poisson = schedule_from_args(_args("--schedule poisson --rate 5 --seed 2"))
    bursty = schedule_from_args(
        _args("--schedule burst --burst-size 4 --every 10 --duration 30")
    )
    ramped = schedule_from_args(
        _args("--schedule ramp --start-rate 1 --end-rate 4 --duration 10")
    )
    closed = schedule_from_args(
        _args("--schedule closed-loop --concurrency 8 --sessions 40")
    )

    assert poisson.kind == "poisson"
    assert len(bursty) == 12
    assert ramped.kind == "ramp"
    assert closed.concurrency == 8
    assert not closed.is_open_loop


def test_a_schedule_name_the_parser_would_not_accept_is_a_programming_error() -> None:
    with pytest.raises(ValueError):
        schedule_from_args(argparse.Namespace(schedule="sawtooth"))


def test_the_command_is_split_the_way_a_shell_would() -> None:
    config = config_from_args(
        build_parser().parse_args(["--command", "python3 -c 'print(1)'"])
    )

    assert config.command == ("python3", "-c", "print(1)")


def test_the_default_command_is_the_one_the_runner_documents() -> None:
    assert config_from_args(_args()).command == DEFAULT_COMMAND


def test_no_exec_leaves_the_session_with_nothing_to_run() -> None:
    config = config_from_args(_args("--no-exec --command pass"))

    assert config.command == ()


def test_the_description_states_the_shape_the_rate_and_the_work() -> None:
    args = _args("--schedule constant --rate 2 --duration 10")
    text = describe(schedule_from_args(args), config_from_args(args))

    assert "constant" in text
    assert "open loop" in text
    assert "sessions       20" in text
    # The offered rate is the number a reader came for; it must not be left to arithmetic,
    # and it must be the rate that was asked for rather than one inflated by a gap count.
    assert "offered rate   2.00 sessions/s" in text


def test_a_closed_loop_description_names_its_workers_rather_than_a_rate() -> None:
    args = _args("--schedule closed-loop --concurrency 6 --sessions 12")
    text = describe(schedule_from_args(args), config_from_args(args))

    assert "closed loop" in text
    assert "workers        6" in text
    assert "offered rate" not in text


def test_a_dry_run_describes_the_run_without_a_target(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # No --api-url, no credentials, no network: a dry run must still succeed.
    exit_code = main(_argv("--dry-run --schedule burst --burst-size 3 --every 5"))

    assert exit_code == 0
    assert "burst" in capsys.readouterr().out


def test_a_real_run_without_a_target_is_refused() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([])

    assert exit_info.value.code == 2


def test_a_run_whose_schedule_is_empty_is_refused_before_anything_is_created() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(_argv("--api-url https://example.invalid --rate 1 --duration 0.5"))

    assert exit_info.value.code == 2


def test_a_run_writes_its_records_and_its_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The fake client lives with the runner's tests, where its behaviour is specified; this
    # test is about what the command line does with the records, not how they were produced.
    from tests.test_bench_runner import FakeClient

    client = FakeClient()
    monkeypatch.setattr(cli, "_make_client", lambda args: client)
    monkeypatch.chdir(tmp_path)

    exit_code = main(
        _argv("--api-url https://example.invalid --schedule closed-loop")
        + _argv("--concurrency 2 --sessions 4 --no-exec --out runs")
    )
    capsys.readouterr()

    assert exit_code == 0
    (run_dir,) = list((tmp_path / "runs").iterdir())
    records = [
        json.loads(line)
        for line in (run_dir / "sessions.jsonl").read_text().splitlines()
    ]
    summary = json.loads((run_dir / "summary.json").read_text())

    assert len(records) == 4
    assert all(record["ok"] for record in records)
    assert summary["completed"] == 4
    assert summary["schedule"] == "closed_loop"
    # The stub's operations consume no real time, so the window is zero and no rate is
    # claimed for it. A rate from a zero-length window would be an artefact of the clock.
    assert summary["window_ms"] == 0
    assert summary["sessions_per_s"] is None


def test_a_run_in_which_nothing_completed_exits_non_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from tests.test_bench_runner import FakeClient, FakeHttpError

    monkeypatch.setattr(
        cli,
        "_make_client",
        lambda args: FakeClient(fail_on={"create": FakeHttpError(429)}),
    )
    monkeypatch.chdir(tmp_path)

    exit_code = main(
        _argv("--api-url https://example.invalid --schedule closed-loop")
        + _argv("--concurrency 1 --sessions 2 --out runs")
    )
    capsys.readouterr()

    # A run that created nothing is a failed run, not a throughput of zero.
    assert exit_code == 1
    (run_dir,) = list((tmp_path / "runs").iterdir())
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["failures"] == {"http_429": 2}
