# Untrusted agent process isolation

Ordinary Java and built-in read-only controls need no external sandbox.
Untrusted custom-agent execution is disabled when there is no verified
native boundary. A caller-provided backend enum or environment flag cannot
authorize a raw process. Generic untrusted Windows execution remains disabled pending
further platform qualification.

Linux installed packages include a root-owned wrapper and a small compiled
x86-64 seccomp policy generator. The host additionally needs a trusted
bubblewrap (0.8+) and prlimit installation and kernel policy permitting
unprivileged namespaces. No OS security setting is modified by OpenVeyra.
An unavailable or blocked backend fails closed; normal Java remains usable.

Each Linux worker receives a private, dedicated, bounded **read-only** workspace
under the selected JDK's data root, a new isolated root, read-only system
executables and libraries, a fresh PID/user/network/IPC/UTS namespace,
private /proc and synthetic /dev, no capabilities or inherited environment,
and a bounded tmpfs. The seccomp layer denies socket creation, namespace
creation, mount changes, ptrace, io_uring and other high-risk syscalls.
Resource rlimits, a wall-clock deadline and bounded concurrent output capture
apply. The caller's retained output cap is separate from the fixed 8 MiB
combined stdout/stderr drain budget. Output below the drain budget may be
truncated at the retained cap; exceeding the drain budget refuses the entire
operation and cancels the worker instead of spending the full deadline
draining output. Timeout is reported as termination only after the local
wrapper confirms exit. Unconfirmed termination or reader cleanup is a
failure, not a successful advisory. On cancellation or a pipe failure,
monitor cleanup requests forced termination when needed, waits up to five
seconds for confirmed wrapper exit and up to two seconds for its output
reader to finish. Repeated interruptions do not skip these bounded checks;
the caller's interrupted status and original failure are preserved, with
unconfirmed cleanup recorded as an additional failure. No advisory or partial
output is returned on cancellation. The native die-with-parent boundary
remains necessary for descendant containment. Filesystem inputs are checked for symlinks, hardlinks and special files.
Agent outputs are untrusted data, not authority to execute further tools.

The runner qualification checks host file denial, read-only inputs, network
syscall denial, no inherited credentials, bounded output, timeout, and
symbolic-link rejection. Tests must run under a non-root user. This design
is not a general kernel-exploit defense, not a VM sandbox, and does not
provide cgroup-wide memory or CPU quotas; additional isolation/escape testing
and platform qualification are required before enterprise certification.


## Executed evidence (2026-12-31)

[Actions run 52919116947](https://github.com/urstrrulyasad/openveyra-platform/actions/runs/52919116947)
passed both full Maven integration jobs. The Ubuntu 22.04 fixture used pinned,
non-setuid bubblewrap 0.11.0 built only for CI and actually ran the confined
worker; its file, network, secret, output, timeout and link tests passed.
Ubuntu 24.04's host denied loopback setup, and the worker did not start.
The negative-host result is **not** successful isolation on that host.
OpenVeyra does not weaken host security to permit execution.

## Windows native boundary check

The Windows CI job compiles a fixed-purpose C++17 qualification executable
with the Windows SDK. It creates a fresh per-user AppContainer profile with
no capabilities and attaches a one-process, memory-limited, kill-on-close
Job Object at process creation. No inherited handles or caller environment
are supplied. A fixed child checks its token, reads a synthetic input,
asserts denial of write access and owner-only file access, verifies the
environment marker is absent, and checks that a child cannot start.
A separate wait fixture exercises termination at the deadline.

This check never accepts an arbitrary program or a workspace path. It is
not a shipping launcher. It does not grant third-party code execution or
change the fail-closed Java backend. Network enforcement, installed worker
identity, path validation and package integration remain separate gates.

## Fixed local heap diagnostic

    openveyra diagnose --isolated-heap 94371840 104857600 --json

On Windows use the installed openveyra.cmd. The two positional arguments are
**used bytes** and **maximum heap bytes** from one operator-provided sample,
not a PID or a live measurement of the management JVM. Supply decimal
integers without signs or leading zeros, with 0 ≤ used ≤ maximum ≤
9,007,199,254,740,991 and a positive maximum. The numbers appear on the
command line. Never pass secrets. The report uses integer percentages:
NORMAL below 75%, ELEVATED from 75% to 89%, HIGH at 90% and above. This is
an advisory, not evidence of a leak or permission to adjust JVM settings.

Alternatively, select a retained measurement from your authenticated local
collector instead of copying numeric fields by hand:

    openveyra diagnose --isolated-heap --instance INSTANCE_UUID --port 18021 --json

Use the exact lowercase UUID from Studio and the port of a **trusted**
collector on 127.0.0.1. Verify the local service before entering a read
token. The management CLI prompts without terminal echo and reads the
bounded /api/v1/instances snapshot directly over loopback, without proxies
or redirects. It requires exactly one matching instance, a receive time
no more than 15 minutes old, consistent counters and a known positive heap
limit. It never selects a different JVM, the CLI process or a guessed limit.
This is a retained measurement, not a fresh sample or a JVM attach operation.

**Keep the measurement you saw in Studio.** On a trusted local collector
opened as HTTP on 127.0.0.1 with an explicit port, select a JVM on the Fleet
tab and choose **Prepare heap command**. Studio displays a command, never
runs it. Use the installed launcher in a separate terminal on that machine
(for example, openveyra-21 on Debian). Verify the collector identity and port
before entering the read token at the hidden terminal prompt.

    openveyra diagnose --isolated-heap --instance INSTANCE_UUID --port 18021 --received-at EPOCH_MS --json

The timestamp selects the collector's receipt time, not the JVM clock.
The UUID and time can appear in shell history. The CLI fetches the
authenticated snapshot again, requiring one matching instance and one
matching history row, at most 60 rows, and a consistent latest row.
A missing, expired, ambiguous or malformed selection fails without switching
to the latest sample. The rolling history may evict a sample before the
15-minute limit. Select a fresh sample if that happens. Without the
optional --received-at argument, the instance command still selects the
latest sample. A receipt time is a selector, not a signed identity or proof
of the telemetry's origin.

Only the two byte counters enter the confined calculation. Neither the
collector token, UUID nor snapshot is a worker argument. A successful
selected-sample JSON result uses source tenant-telemetry and includes
receivedAtEpochMs. Both modes require the installed worker; see the OS
requirements below. A read token grants access to the collector, not
permission to run general commands or inspect arbitrary processes.

The Java API requires a trusted SentinelEngine and an authorized
READ_TELEMETRY token. The local CLI creates one short-lived, one-call token
in Banking Mode with an in-memory ledger for the calculation. Only the
selected-instance mode reads telemetry. Neither mode can attach, tune,
delegate privileges or contact a model. The management process
validates the returned number against the original operands. Unavailable
confinement, rejected authorization, malformed data, or native failure return
exit 2 without a diagnostic or unconfined fallback.

* **Linux amd64:** run under the non-root identity that owns the selected
  JDK's private agent-workspaces directory. The verified namespace/seccomp
  backend executes only the fixed system /usr/bin/expr calculation with
  validated numeric operands, no shell, in a new empty workspace. Hosts
  that deny namespace creation cannot run the diagnostic.
* **Windows x64 bundled development installer:** the private management JVM
  checks the physical installation layout and both executable hashes from
  its installed security-core JAR. The JAR is part of the trusted local
  installation; the digests do not certify a publisher or replace signing.
  The heap-only build launches its fixed sibling in a fresh no-capability
  AppContainer, with a memory-limited one-process Job Object, child-process
  restrictions, no inherited handles and a deadline. Only a bounded exit
  code is accepted. On timeout, interrupted wait or pipe failure, Java
  requests forced termination of the fixed launcher and waits up to five
  seconds for confirmed exit before releasing its image handles. If exit
  cannot be confirmed, the original failure retains a cleanup failure; no
  report is returned. The native Job Object is still necessary for child
  cleanup. No self-test command, third-party executable, script or
  workspace path is available in this mode. The installed smoke gate is
  separate from the synthetic qualification program.

This dedicated worker does **not** enable generic Windows agent execution.
Native platform verification remains required; other distributions without
the helper and embedded identity metadata refuse this command.
