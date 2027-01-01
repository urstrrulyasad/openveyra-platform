# Local runtime profiling and benchmark evidence

## Local attach policy

Use **openveyra diagnose --pid self** for management JVM counters without
attach. For another JVM, prefer the authenticated telemetry view. The
installed Linux systemd collector and Windows Studio launcher disable the
HotSpot attach mechanism at process startup. This does not modify customer
JVM options or enforce operating system access controls.

**Behavior change:** for authorized diagnostics outside Banking Mode only,
the local diagnostic process must already have OPENVEYRA_BANKING_MODE=false.
Missing or unrecognized values default to refusal. The operator must also
explicitly consent at each invocation. For example, on an authorized
development system, **openveyra diagnose --pid 12345 --allow-attach --json**
requests the target VM version only. The Python capture tool below requires
its own acknowledgement. Neither tool infers policy from a remote collector
or enables attach on a disabled target. The environment guard assumes a
trusted local account; it cannot stop another OS program from attaching.
Do not relax production controls to obtain diagnostics.

## Controlled JVM capture
Use a full JDK (17 or later), Python 3 and the same OS user/namespace as your own target HotSpot process. Attach may be forbidden by OS policy, container policy, or JVM options. Do not change security policy to bypass restrictions. Run only against an authorized JVM, at a quiet time; JFR profile settings and thread dumps can affect latency.

    python3 tools/runtime_capture.py --pid 12345 --seconds 10 --acknowledge-local-capture

The tool creates a uniquely named recording, limits duration to 1–60 seconds, configures 16 MiB JFR retention, bounds command output, stops only its own recording and uses an owner-only temporary directory. Only allowlisted event counts, GC pause aggregates, platform thread-state counts and detected deadlocks appear in the report. Raw recording is removed on normal exit/error; abrupt machine termination can leave sensitive temporary data. A recording can exceed its configured size by a JFR chunk, and the parser rejects files larger than 32 MiB. No file is uploaded. No stack trace, thread name, arbitrary JFR event data or raw dump is included. Remote capture, fleet alert persistence, virtual-thread completeness, and automated repair are not supported.

Optional pool saturation detection takes explicitly supplied JSON from an independently authorized pool metric provider, e.g. `{"active":5,"maximum":5,"queued":2}`, with `--pool-json metrics.json`. It alerts on a full pool with queued work; it cannot establish a root cause. GC alert threshold is 100 ms for a single recorded pause, not a workload-specific SLO. Redaction test, real JFR reader fixture and live deadlock/JFR attachment test:

    python3 tests/test_runtime_capture.py

Where local attachment is technically unavailable, `OPENVEYRA_SKIP_ATTACH=1` skips only the live attach test. CI must not skip it.

## Benchmark suite
Requires full JDK and Maven. Build local agent and collector plus shaded JMH runner:

    mvn -B clean verify
    bash scripts/build-local.sh
    python3 tools/benchmark.py
    python3 tools/service_load.py

JMH uses warmup, repeated measurements, two forks, GC profiler and both throughput and sample-time modes with the same stock JVM/heap, comparing an uninstrumented synthetic ledger workload against the same workload using a live telemetry agent. JSON includes JMH percentiles (including p99), distribution, GC metrics and environment metadata. CI uses `--smoke` (one warmup and one measurement, one fork) and uploads raw evidence; it is not a performance qualification. The service test warms up and repeats 80 bounded loopback ingests, records per-request duration/status, p99 and Linux process CPU/RSS before and after each batch where available. It is not a production-scale SLO test. Use dedicated hardware, compare repeatable runs, and account for variance and process isolation before drawing conclusions. No performance superiority claim is made.
