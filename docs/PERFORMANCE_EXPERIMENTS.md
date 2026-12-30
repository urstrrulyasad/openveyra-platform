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
