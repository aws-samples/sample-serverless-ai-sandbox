# kiro-classification: public
"""Session throughput harness for a deployed sandbox.

The repository prices a session per hour and documents how long one takes to start. This
package measures the quantity neither of those gives: how many sessions per second a
deployment sustains, under a named arrival shape, and where the time goes when it stops
keeping up.

Quick start, against a deployed control plane::

    python -m bench --api-url https://xxx.execute-api.us-east-1.amazonaws.com \\
        --schedule poisson --rate 2 --duration 120 --seed 1

See `bench/README.md` for what each phase covers and how to read the summary.
"""

from bench.arrivals import (
    Arrival,
    Schedule,
    burst,
    closed_loop,
    constant,
    poisson,
    ramp,
)
from bench.record import PHASES, SessionRecord, percentile, summarize
from bench.runner import BenchClient, BenchSession, RunConfig, classify_error, run

__all__ = [
    "PHASES",
    "Arrival",
    "BenchClient",
    "BenchSession",
    "RunConfig",
    "Schedule",
    "SessionRecord",
    "burst",
    "classify_error",
    "closed_loop",
    "constant",
    "percentile",
    "poisson",
    "ramp",
    "run",
    "summarize",
]
