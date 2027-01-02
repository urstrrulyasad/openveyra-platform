# Repeated GC, agent overhead and warm-up experiments

Run `python3 tools/benchmark.py --gc G1` (same stock HotSpot runtime with/without the monitoring agent), and repeat for `Z` and `Shenandoah` where supported by that build. Each condition records JMH throughput and sample-mode percentiles with GC profile, three warmup and five measured iterations, two forks, fixed 128 MiB heap. An unavailable GC is explicitly reported, never treated as a measurement. Run on dedicated hardware for deployment qualification. CI evidence is synthetic and is not production SLO proof.

Run `python3 tools/aot_experiment.py` with JDK 21/25. It packages a bounded fixture, creates an AppCDS archive, then compares fresh process-to-readiness and in-process throughput with default CDS and forced AppCDS. JDK 25 also uses the [JEP 514 cache workflow](https://openjdk.org/jeps/514) and forces cache use. Each run alternates ordering and records all samples and medians; no cold OS cache guarantee. Archives are created from the exact local JDK and classpath, never reused across builds or stale application versions. Neither CDS nor AOT settings are applied automatically.

## Safe tuning decision procedure
1. Establish baseline with actual workload CPU, memory, allocation rate, latency percentiles, pause distribution and container limit.
2. Use JFR evidence to distinguish live-set growth, short-lived objects, blocked threads and pool pressure. Cumulative GC time is not p99 pause.
3. Consider one change at a time: G1 is the common baseline; ZGC may help pause-sensitive workloads but must be checked against CPU/memory; evaluate Shenandoah only if supported by the exact JDK. No universal faster collector.
4. Keep heap below actual container budget, reserving space for native JVM memory, stacks, direct buffers and application native allocations. No automatic flag generation or heap increases.
5. Compare repeated tests with predefined error/latency/throughput and memory budgets. If the candidate regresses or evidence is insufficient, retain prior settings. Preserve the exact prior JVM image, flags and deployment manifest; rollback by redeploying the prior known-good image/configuration and verify health and SLO. Never auto-mutate a running production JVM.

Advanced compiler/distributed compilation research remains gated on workload evidence and licensing review. No Azul proprietary compiler, C4, Falcon or performance parity claim.

## Compare repeated measurements offline

Studio → Performance → Local tuning experiment worksheet creates a local
experiment.json. Enter **3–20 matched pairs**; run both configurations against
the same data, workload, JDK build and process limits, alternating run order
and using equal warm-up and measurement periods. Keep an independent record
of the exact previous/candidate configuration and measurements. The worksheet
does not collect benchmarks or send values to a collector. Leaving the tab
clears the draft. Keep downloaded files private; do not enter secrets.

A saved experiment can also be reopened under **Reopen a saved experiment**
for editing. Select its local JSON, then explicitly choose **Replace worksheet
with imported experiment**. File selection alone does not discard current
measurements; cancel or reject the import to keep the existing draft. Files
with unexpected fields, duplicate keys, invalid measurements or invalid UTF-8
are refused.

    openveyra optimize --compare experiment.json --json > tuning-review.json

The optional **Offline CLI tuning review** section accepts the bounded
`openveyra.tuning-review.v1` result (2 KiB maximum). It displays the reported
outcome, reasons, paired-run counts, activation guidance and rollback advice.
The report stays separate from the worksheet: it has no experiment identity,
is not authenticated and does not prove that the displayed draft produced it.
Neither import uploads any data, runs commands or authorizes deployment.
Leaving Performance or disconnecting clears both imports; downloaded files
remain on your device. Use your installed version-specific launcher
(e.g. `openveyra-21` on Debian).


Without Studio, copy the [synthetic example](../console/tests/fixtures/tuning.json)
and replace all measurements. The format is openveyra.tuning.v1. The local
file must be regular, UTF-8, at most 64 KiB and contain exactly the fields
shown. No flags, credentials, executable commands, paths or model responses
belong in the document. The workload label starts with an ASCII letter or
digit and may use letters, digits, dots, hyphens and underscores (48 characters
maximum). JDK majors: 8, 11, 17, 21, 25. One change per experiment:

- HEAP_LIMIT or COLLECTOR: compare separate starts, restart required.
- UNIFIED_LOGGING (11+ here): dynamic only where supported by the specific
  JVM and management policy. This tool does not probe or change that JVM.

All measurements are integers: throughput (requests/second) and p99Micros
(1–1,000,000,000), errorPpm (0–1,000,000), rssMiB (peak resident memory,
1–16,777,216). Set maximum p99, error and memory budgets **before** measuring,
in the same units and bounds. Index i in baseline pairs with index i in
candidate. Keep all measurements, not just the best outcomes.

This is a conservative review rule, not statistical significance or production
qualification. The CLI compares each pair using exact integer arithmetic:

1. Any candidate budget breach, error-rate increase, throughput loss of at
   least 5%, or p99 increase of at least 5% returns ROLLBACK_RECOMMENDED.
2. Otherwise, an out-of-budget baseline returns INCONCLUSIVE_BASELINE.
3. At least two thirds of pairs must improve the **same** measure (throughput
   up at least 5%, or p99 down at least 5%). Otherwise: NO_CLEAR_GAIN.
4. A repeatable gain without a veto returns REVIEW_REQUIRED, never approval.

Exit 0 means ready for human review only; 3 means hold or roll back; 2 means
invalid input or refused comparison. The CLI checks a process-local single-use
Sentinel PROPOSE_TUNING capability before evaluating the pairs. It does not
verify who produced the input or persist policy state across processes. There
is no deployment, external approval, automatic rollback or JVM attachment.
On regression keep the last known-good configuration, or restore it through
the approved deployment process and recheck service budgets.
