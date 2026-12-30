#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
major="${1:-}"; mode="${2:-}"
case "$major" in 21|25);; *) echo "Usage: $0 21|25 resolve|build [output] [expected-commit]" >&2; exit 2;; esac
IFS=$'\t' read -r version remote tag pinned < <(awk -F '\t' -v v="$major" '$1==v {print; exit}' "$root/runtime/sources.tsv")
[[ "$version" == "$major" && "$remote" == "https://github.com/openjdk/jdk${major}u.git" && "$tag" =~ ^jdk-${major}\.[0-9.]+\+[0-9]+$ ]]
resolve() {
  local refs commit
  refs="$(git ls-remote --exit-code "$remote" "refs/tags/$tag" "refs/tags/$tag^{}")"
  commit="$(awk -v r="refs/tags/$tag^{}" '$2==r {print $1}' <<<"$refs")"
  if [[ -z "$commit" ]]; then commit="$(awk -v r="refs/tags/$tag" '$2==r {print $1}' <<<"$refs")"; fi
  [[ "$commit" =~ ^[0-9a-f]{40}$ && "$commit" == "$pinned" ]] || { echo "Tag does not match checked-in upstream commit pin" >&2; exit 1; }
  printf '%s\n' "$commit"
}
if [[ "$mode" == resolve ]]; then resolve; exit; fi
[[ "$mode" == build && $# == 4 ]] || { echo "Build requires exact SHA resolved and reviewed beforehand." >&2; exit 2; }
out="$(mkdir -p "$3" && cd "$3" && pwd)"
expected="$4"
[[ "$expected" =~ ^[0-9a-f]{40}$ && "$(resolve)" == "$expected" ]] || { echo 'Upstream tag changed or pin invalid' >&2; exit 1; }
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Only Linux x64 currently qualified for this pipeline' >&2; exit 1; }
: "${JAVA_HOME:?Set JAVA_HOME to compatible full boot JDK}"
[[ -x "$JAVA_HOME/bin/javac" ]]
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init --quiet
git -C "$tmp" remote add origin "$remote"
git -C "$tmp" fetch --depth=1 origin "refs/tags/$tag"
git -C "$tmp" checkout --detach FETCH_HEAD
[[ "$(git -C "$tmp" rev-parse HEAD)" == "$expected" ]]
epoch="$(git -C "$tmp" show -s --format=%ct HEAD)"
export SOURCE_DATE_EPOCH="$epoch"
(
  cd "$tmp"
  bash configure --with-boot-jdk="$JAVA_HOME" --with-debug-level=release --disable-warnings-as-errors --with-jvm-variants=server
  make images JOBS="${OPENVEYRA_BUILD_JOBS:-2}"
)
shopt -s nullglob
images=("$tmp"/build/*/images/jdk)
[[ "${#images[@]}" == 1 ]]
jdk="${images[0]}"
"$jdk/bin/java" -version 2>&1 | tee "$out/java-version.txt"
"$jdk/bin/javac" -version 2>&1 | tee "$out/javac-version.txt"
test -d "$jdk/legal";test -f "$tmp/LICENSE"
cat > "$tmp/Smoke.java" <<'JAVA'
class Smoke { public static void main(String[] args) { if (Runtime.version().feature() < 21 || !jdk.jfr.FlightRecorder.isAvailable()) throw new AssertionError(); System.out.println("OpenJDK smoke passed"); } }
JAVA
"$jdk/bin/javac" "$tmp/Smoke.java"
"$jdk/bin/java" -cp "$tmp" Smoke | tee "$out/smoke.txt"
git -C "$tmp" archive --format=tar --prefix="openjdk-source/" "$expected" | gzip -n > "$out/openjdk-${major}-source.tar.gz"
tar --sort=name --mtime="@${epoch}" --owner=0 --group=0 --numeric-owner -C "$(dirname "$jdk")" -cf - "$(basename "$jdk")" | gzip -n > "$out/openjdk-${major}-linux-x64.tar.gz"
cp "$tmp/LICENSE" "$out/UPSTREAM-LICENSE"
printf 'repository=%s\ntag=%s\ncommit=%s\nsource_date_epoch=%s\nrunner=%s\n' "$remote" "$tag" "$expected" "$epoch" "$(uname -a)" > "$out/provenance.txt"
"$JAVA_HOME/bin/java" -version >> "$out/provenance.txt" 2>&1
gcc --version | head -1 >> "$out/provenance.txt"
(cd "$out";sha256sum openjdk-*.tar.gz UPSTREAM-LICENSE provenance.txt > SHA256SUMS)
