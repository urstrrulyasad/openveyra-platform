# Community test handoff: release build on hold

A successful PR is not a release qualification. Keep the candidate workflow
undispatched until every in-scope Community/shared functional requirement is
accounted for, the test environment is ready and a release build is authorized.
An unpublished draft from another revision is not evidence for this revision.

## Before handing off a test candidate

- Pin the reviewed main SHA and the exact installer checksums. Map each
  Community requirement to its user entry point, test, observed result and
  remaining limitation. Do not count a disabled path, placeholder, skipped
  job or an unexercised operating system as covered. Record external legal,
  signing and certification gates separately.
- Verify independent Windows EXE/MSI and Linux DEB installation, repair,
  coexistence, upgrade, data recovery and selective removal for JDK 8, 11,
  17, 21 and 25. Record Java identity, management runtime, embedded H2 and
  Studio health. Retain the expected source pins and matching software bills
  of materials. Never send customer data or credentials in a handoff.
- Record supported operating systems, service identities, default-off
  integrations, local/admin role separation, dependency inventory and
  expected outbound connections. Document any residual functional gaps.
- Reserve isolated, non-production test hosts and synthetic accounts. Establish
  backup and reset ownership. Obtain written assessment scope, authorized
  window, stop conditions, reporting contact and evidence handling agreement
  from the owner and independent VAPT team. No external assessment is initiated
  by this checklist. Keep findings private, assign owners and require retest
  evidence for fixes. Never publish an installer solely because CI passed.

## Continuous stability profile

Use the installed binaries, a private output directory and Python 3.11+
on the QA host. The product does not require Python. The harness never
downloads, builds, installs or publishes anything. Use only trusted builds.
It creates a new temporary embedded H2 store, fresh per-run credentials, a
loopback-only Banking Mode collector and one synthetic instrumented JVM.
It never targets another service. No passwords, HTTP bodies or process
environment are logged. Test only one profile per output file.

    python3 tools/community_stability.py --home /opt/openveyra/jdk-21 \
      --revision FULL_REVIEWED_GIT_SHA --profile smoke --out preflight.jsonl

Smoke is 10 seconds of sampling after startup; its result is SMOKE_ONLY.
Only after formal readiness and approval, run the continuous profile on
a dedicated machine that will stay powered on and awake:

    python3 tools/community_stability.py --home /opt/openveyra/jdk-21 \
      --revision FULL_REVIEWED_GIT_SHA --profile 72h --out stability-72h.jsonl

On Windows use the actual installed JDK directory and Python 3.11+.
The revision is operator-supplied; corroborate it with installer provenance.
The harness separately hashes both Java launchers, javac, the management
archive and the agent before and after the run. Preserve the JSONL alongside
the exact OS, hardware, runtime identity, host monitoring, build manifest,
test window and any interruption or incident record.

- Require the initial reading plus 4,320 one-minute intervals, spanning at
  least 259,200 monotonic seconds. A missing final completion record, clock
  gap over 10 seconds beyond an expected checkpoint, restarted JVM, failed
  health/policy check, stale/non-advancing telemetry, missing database, low
  free space, oversized response or changed binary is not a pass.
- A restart requires a fresh run and new evidence. Never splice partial files.
  Separately review heap, threads, disk, database growth and host resources
  for sustained degradation. This is a small continuous service workload,
  not a throughput benchmark or proof of leak freedom. Repeat across the
  agreed platform matrix; one result cannot certify other variants.
- The separate 168-hour synthetic banking requirement in OV-QA-001 is not
  waived by this 72-hour test. The 168h timing profile can be used alongside
  that work, but it does not generate a banking transaction workload.
  A profile pass is not VAPT, certification, production readiness or permission
  to publish.
