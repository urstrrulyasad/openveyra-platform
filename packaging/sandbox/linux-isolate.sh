#!/usr/bin/env bash
# OpenVeyra Sentinel Linux OS-isolation wrapper for untrusted agent/MCP workers.
# Fails closed if unshare/prlimit are unavailable. Never falls back to unrestricted execution.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: linux-isolate.sh <workspace-dir> <command> [args...]" >&2
  exit 2
fi

WORKSPACE="$1"
shift

command -v unshare >/dev/null 2>&1 || { echo "FAIL-CLOSED: unshare unavailable" >&2; exit 126; }
command -v prlimit >/dev/null 2>&1 || { echo "FAIL-CLOSED: prlimit unavailable" >&2; exit 126; }

mkdir -p "$WORKSPACE"
MAX_MEM_BYTES="${OPENVEYRA_SANDBOX_MAX_MEM_BYTES:-268435456}"   # 256 MiB default
MAX_PROCS="${OPENVEYRA_SANDBOX_MAX_PROCS:-32}"
MAX_NOFILE="${OPENVEYRA_SANDBOX_MAX_NOFILE:-64}"
MAX_CPU_SEC="${OPENVEYRA_SANDBOX_MAX_CPU_SEC:-30}"

# Isolate user, mount, PID, IPC, UTS, and network namespaces; strip all inherited env secrets.
exec env -i \
  HOME="$WORKSPACE" \
  TMPDIR="$WORKSPACE" \
  PATH="/usr/bin:/bin" \
  OPENVEYRA_SANDBOX="1" \
  unshare --user --map-root-user --net --pid --fork --ipc --uts \
  prlimit --as="$MAX_MEM_BYTES" --nproc="$MAX_PROCS" --nofile="$MAX_NOFILE" --cpu="$MAX_CPU_SEC" \
  -- "$@"
