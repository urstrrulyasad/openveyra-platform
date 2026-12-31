#!/bin/bash
# Installed under the root-owned per-major /opt/openveyra tree.
# No user-controlled flags, credentials, network or write access to host inputs.
set -euo pipefail
export PATH=/usr/bin:/bin
deny() { echo 'FAIL-CLOSED: required agent isolation unavailable or invalid input' >&2; exit 126; }
[[ "$#" -ge 2 && "$#" -le 64 && "$(uname -m)" == x86_64 && "$(id -u)" != 0 ]] || deny
[[ -x /usr/bin/bwrap && -x /usr/bin/prlimit ]] || deny
base="$(realpath -e "$(dirname "$0")")"
[[ "$base" =~ ^/opt/openveyra/jdk-(8|11|17|21|25)/bin$ ]] || deny
major="${BASH_REMATCH[1]}"
filter="$base/openveyra-seccomp-filter"
[[ -f "$filter" && ! -L "$filter" && -x "$filter" && "$(stat -c %u "$filter")" == 0 ]] || deny
workspace="$(realpath -e "$1")" || deny
[[ "$workspace" == "$1" && "$workspace" =~ ^/var/lib/openveyra/jdk-${major}/agent-workspaces/[A-Za-z0-9_-]{1,100}$ ]] || deny
[[ -d "$workspace" && ! -L "$workspace" && "$(stat -c %a "$workspace")" == 700 && "$(stat -c %u "$workspace")" == "$(id -u)" ]] || deny
bad="$(find "$workspace" -xdev \( ! -type f ! -type d -o -type f -links +1 \) -print -quit)" || deny
[[ -z "$bad" ]] || deny
shift
case "$1" in /usr/bin/*|/bin/*|/workspace/*) ;; *) deny;; esac
# Filter bytes must be generated successfully before bwrap is started.
umask 077
policy="$(mktemp /tmp/openveyra-seccomp.XXXXXXXX)"
trap 'rm -f -- "$policy"' EXIT
"$filter" > "$policy" || deny
[[ -s "$policy" ]] || deny
exec 3< "$policy"
rm -f -- "$policy"
trap - EXIT
# The root is a new empty tmpfs. Never bind /, /etc, /home, /opt, /var, or host /proc.
# Reject unsupported bwrap configurations rather than silently degrading isolation.
exec /usr/bin/prlimit --as=4294967296:4294967296 --nproc=128:128 --nofile=128:128 --cpu=30:30 --fsize=16777216:16777216 --core=0:0 -- \
  /usr/bin/bwrap --unshare-user --unshare-pid --unshare-net --unshare-ipc --unshare-uts \
  --die-with-parent --new-session --cap-drop ALL --clearenv \
  --ro-bind /usr/bin /usr/bin --ro-bind /usr/lib /usr/lib --ro-bind /usr/lib64 /usr/lib64 \
  --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache --proc /proc --dev /dev \
  --size 67108864 --tmpfs /tmp --dir /home --dir /home/agent \
  --ro-bind "$workspace" /workspace --chdir /workspace \
  --setenv HOME /home/agent --setenv TMPDIR /tmp --setenv PATH /usr/bin:/bin \
  --setenv OPENVEYRA_SANDBOX 1 --remount-ro / --seccomp 3 -- "$@"
