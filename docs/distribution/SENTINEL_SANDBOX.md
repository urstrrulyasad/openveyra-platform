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
