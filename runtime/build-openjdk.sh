#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
major="${1:-}"; mode="${2:-}"
case "$major" in 8|11|17|21|25);; *) echo "Usage: $0 8|11|17|21|25 resolve | build <output-dir> <exact-sha>" >&2; exit 2;; esac
IFS=$'\t' read -r version remote tag pinned < <(awk -F '\t' -v v="$major" '$1==v {print; exit}' "$root/runtime/sources.tsv")
# Accept exact upstream GA tags as well as numbered release-build tags.
# Keep the repository and commit allowlist checks independent of tag syntax.
if [[ "$major" == 8 ]]; then
  tag_pattern='^jdk8u[0-9]+(-ga|-b[0-9]+)$'
else
  tag_pattern="^jdk-${major}\.[0-9]+(\.[0-9]+)*(-ga|\+[0-9]+)$"
fi
if [[ "$version" != "$major" || "$remote" != "https://github.com/openjdk/jdk${major}u.git" || ! "$tag" =~ $tag_pattern || ! "$pinned" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Invalid OpenJDK source manifest entry for JDK $major" >&2
  exit 1
fi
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
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Native build entry point supports Linux x64 only; qualification is separate' >&2; exit 1; }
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
  configure_args=(--with-boot-jdk="$JAVA_HOME" --with-debug-level=release --with-jvm-variants=server)
  # OpenJDK 8's configure does not implement the modern warnings-as-errors flag.
  if [[ "$major" != 8 ]]; then configure_args+=(--disable-warnings-as-errors); fi
  bash configure "${configure_args[@]}"
  make images JOBS="${OPENVEYRA_BUILD_JOBS:-2}"
)
shopt -s nullglob
if [[ "$major" == 8 ]]; then
  images=("$tmp"/build/*/images/j2sdk-image)
  if [[ "${#images[@]}" == 0 ]]; then images=("$tmp"/build/*/images/jdk); fi
else
  images=("$tmp"/build/*/images/jdk)
fi
[[ "${#images[@]}" == 1 ]]
jdk="${images[0]}"
"$jdk/bin/java" -version 2>&1 | tee "$out/java-version.txt"
"$jdk/bin/javac" -version 2>&1 | tee "$out/javac-version.txt"
if [[ "$major" == 8 ]]; then
  test -f "$jdk/LICENSE"
else
  test -d "$jdk/legal"
fi
test -f "$tmp/LICENSE"
cat > "$tmp/Smoke.java" <<'JAVA'
class Smoke {
    public static void main(String[] args) throws Exception {
        String v = System.getProperty("java.specification.version");
        int major = Integer.parseInt(v.startsWith("1.") ? v.substring(2) : v);
        if (major != Integer.parseInt(args[0])) throw new AssertionError("Unexpected major: " + major);
        if (major >= 11) {
            Class<?> recorder = Class.forName("jdk.jfr.FlightRecorder");
            if (!Boolean.TRUE.equals(recorder.getMethod("isAvailable").invoke(null))) {
                throw new AssertionError("JFR unavailable");
            }
        }
        System.out.println("OpenJDK smoke passed: " + major);
    }
}
JAVA
"$jdk/bin/javac" "$tmp/Smoke.java"
"$jdk/bin/java" -cp "$tmp" Smoke "$major" | tee "$out/smoke.txt"
git -C "$tmp" archive --format=tar --prefix="openjdk-source/" "$expected" | gzip -n > "$out/openjdk-${major}-source.tar.gz"
tar --sort=name --mtime="@${epoch}" --owner=0 --group=0 --numeric-owner -C "$(dirname "$jdk")" -cf - "$(basename "$jdk")" | gzip -n > "$out/openjdk-${major}-linux-x64.tar.gz"
cp "$tmp/LICENSE" "$out/UPSTREAM-LICENSE"
printf 'major=%s\nrepository=%s\ntag=%s\ncommit=%s\nsource_date_epoch=%s\nrunner=%s\n' "$major" "$remote" "$tag" "$expected" "$epoch" "$(uname -a)" > "$out/provenance.txt"
"$JAVA_HOME/bin/java" -version >> "$out/provenance.txt" 2>&1
gcc --version | head -1 >> "$out/provenance.txt"
(cd "$out";sha256sum openjdk-*.tar.gz UPSTREAM-LICENSE provenance.txt java-version.txt javac-version.txt smoke.txt > SHA256SUMS)
