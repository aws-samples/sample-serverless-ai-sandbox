<!-- kiro-classification: public -->

# Session throughput harness

How many sandbox sessions per second does a deployment sustain, and where does the time go
when it stops keeping up?

The repository already answers two neighbouring questions. [Cost Model](../docs/cost-model.md)
prices a session per hour, and the [Python SDK reference](../docs/python-sdk.md) documents how
long one takes to start (~2-4 s warm, ~11 s cold). Neither gives a rate, and a rate is what
turns the per-hour price into the number a capacity plan needs: cost per thousand sessions at
the rate a product actually produces.

This harness measures that rate against a deployment you point it at, under a named arrival
shape, and reports the phase breakdown alongside it so a figure that got worse can be
attributed rather than guessed at.

## Run it

```bash
# See what a run would do. No credentials, no stack, no spend.
python -m bench --schedule poisson --rate 2 --duration 120 --dry-run

# Measure it.
python -m bench --api-url https://xxx.execute-api.us-east-1.amazonaws.com \
    --region us-east-1 --schedule poisson --rate 2 --duration 120 --seed 1
```

Each run writes `sessions.jsonl` (one record per arrival, streamed as it lands) and
`summary.json` to `bench-runs/<timestamp>/`.

> **This costs money and creates real sandboxes.** Every arrival is a session in the account
> the credentials belong to. Start with `--dry-run` to see the session count, keep
> `--max-in-flight` where you want it, and point it at a deployment you are willing to load.

## Load shapes

| `--schedule` | Arrivals | Use it to find |
|---|---|---|
| `constant` | Evenly spaced at `--rate` | A baseline. Evenly spaced arrivals never collide, so this is the kindest shape. |
| `poisson` | Exponential gaps at mean `--rate`, from `--seed` | What independent callers look like. Clumps, so it reaches admission limits `constant` does not. |
| `burst` | `--burst-size` together every `--every` | Cold-start cliffs and per-call limits. The shape an interactive product with a login spike produces. |
| `ramp` | Rate moving from `--start-rate` to `--end-rate` | The rate at which the deployment stops keeping up, in one run. |
| `closed-loop` | `--concurrency` workers, each starting the next on completion | The saturation ceiling. |

The first four are **open loop**: arrivals are due at times fixed before the run starts, so a
platform that slows down produces a growing backlog rather than a lower offered rate.
`closed-loop` is the exception and reports no backlog, because there arrival is gated by
completion — a worker waiting its turn is the design of the experiment, not a finding.

## Reading the summary

`sessions_per_s` counts only sessions that completed every step asked of them, over the window
from the first request leaving to the last acknowledgement arriving. `--warmup N` excludes the
earliest N sessions from the figures while leaving them in the record file; the first sessions
of a run pay for capacity the platform had not yet allocated.

`phase_ms` holds p50, p95 and max for each phase:

| Phase | From | To | Covers |
|---|---|---|---|
| `skew` | arrival due | request sent | The harness falling behind its own schedule. Open loop only. |
| `control_plane` | request sent | session id returned | The create call itself. |
| `start` | session id returned | endpoint serving | Allocation, MicroVM boot, the in-guest `/run` hook, and the first probe that succeeds. |
| `suspend` | suspend sent | suspend returned | Snapshotting memory and disk. `--suspend-resume` only. |
| `resume` | resume sent | endpoint serving again | Restore **and** the wait until the session is usable. `--suspend-resume` only. |
| `exec` | command sent | command returned | One command round trip, including the protocol. |
| `terminate` | terminate sent | terminate returned | Releasing the session. |
| `total` | request sent | terminate returned | The whole lifecycle. |

`failures` counts what went wrong by class — `http_429`, `http_503`, `timeout`, or the
exception type — and `failed_phase` on each record says where. A throttled control plane and a
MicroVM that never served are both "slower", and only the first is a quota away from being
fixed.

`backlog` is the honesty check on an open-loop run:

```json
"backlog": { "n": 240, "skew_p50_ms": 12, "skew_p99_ms": 410, "skew_trend_ms": 38, "kept_up": true }
```

`kept_up` is false when p99 skew exceeds a second, and `skew_trend_ms` compares the first tenth
of the run with the last. A growing gap means the offered rate was never actually offered: the
requests went out late, so the latency figures describe a lighter load than the one named on the
command line. Raise `--max-in-flight`, or read the run as the rate at which something stopped
keeping up — which is a result, as long as it is not reported as a latency.

## Caveats

- **It measures a deployment, not a platform.** Quotas, region, the image, the proxy tier and
  whatever else shares the account all land in the number. A figure is comparable with another
  figure from the same stack, and with nothing else.
- **Sessions are released, even on failure.** If a measurement fails midway the runner still
  terminates the session it created: a leaked sandbox keeps billing and competes with later
  arrivals for the same capacity, which would read as the platform slowing down.
- **A non-zero exit from the command is a failed session,** not a fast one. The default command
  is `python3 -c pass`, so the figure is the platform's overhead; pass `--command` to measure a
  real workload, or `--no-exec` to measure provisioning alone.
- **Cost is not converted here.** The per-component prices in
  [Cost Model](../docs/cost-model.md) plus a measured rate give cost per thousand sessions;
  wiring that together is left to a follow-up rather than hard-coded against prices that move.
