# Untrusted agent process isolation

Ordinary Java and built-in read-only controls need no external sandbox.
Untrusted custom-agent execution is disabled when there is no verified
native boundary. A caller-provided backend enum or environment flag cannot
authorize a raw process. Windows execution remains disabled until a genuine
AppContainer/restricted-token boundary and process-tree escape tests exist.

Linux installed packages include a root-owned wrapper and a small compiled
x86-64 seccomp policy generator. The host additionally needs a trusted
bubblewrap (0.8+) and prlimit installation and kernel policy permitting
unprivileged namespaces. No OS security setting is modified by OpenVeyra.
An unavailable or blocked backend fails closed; normal Java remains usable.

Each worker receives a private, dedicated, bounded **read-only** workspace
under the selected JDK's data root, a new isolated root, read-only system
executables and libraries, a fresh PID/user/network/IPC/UTS namespace,
private /proc and synthetic /dev, no capabilities or inherited environment,
and a bounded tmpfs. The seccomp layer denies socket creation, namespace
creation, mount changes, ptrace, io_uring and other high-risk syscalls.
Resource rlimits, a wall-clock deadline and bounded concurrent output capture
apply. Filesystem inputs are checked for symlinks, hardlinks and special files.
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
