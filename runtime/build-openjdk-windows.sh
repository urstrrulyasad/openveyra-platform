#!/usr/bin/env bash
# Experimental native Windows x64 source build. No vendor application JDK fallback.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
major="${1:-}"; destination="${2:-}"; expected="${3:-}"
case "$major" in 8|11|17|21|25) ;; *) echo 'Unsupported JDK major' >&2; exit 2;; esac
[[ "$#" == 3 && -n "$destination" && "$expected" =~ ^[0-9a-f]{40}$ ]] || {
  echo 'Usage: build-openjdk-windows.sh <major> <output-dir> <resolved-exact-sha>' >&2; exit 2;
}
[[ "$(uname -s)" == CYGWIN_NT-* && "$(uname -m)" == x86_64 ]] || {
  echo 'Native Windows x64 Cygwin and Visual Studio 2022 required' >&2; exit 1;
}
: "${JAVA_HOME:?Set full Windows boot JDK}"
boot="$(cygpath -u "$JAVA_HOME")"
[[ -x "$boot/bin/java.exe" && -x "$boot/bin/javac.exe" ]] || { echo 'Invalid boot JDK' >&2; exit 1; }
# Resolve validates the allowlisted upstream repository, GA tag and checked-in SHA.
[[ "$(bash "$root/runtime/build-openjdk.sh" "$major" resolve)" == "$expected" ]] || {
  echo 'Source pin mismatch' >&2; exit 1;
}
IFS=$'\t' read -r version remote tag pinned < <(awk -F '\t' -v v="$major" '$1==v {print; exit}' "$root/runtime/sources.tsv")
[[ "$version" == "$major" && "$pinned" == "$expected" ]]
[[ ! -e "$destination" && ! -L "$destination" ]] || { echo 'Output must be a fresh directory' >&2; exit 1; }
out="$(mkdir -p "$destination" && cd "$destination" && pwd)"
# Use a short NTFS path outside the Cygwin home, with native Cygwin Git.
tmp="$(mktemp -d /cygdrive/c/ovjdk-src.XXXXXXXX)"
trap 'rm -rf -- "$tmp"' EXIT
git -C "$tmp" init --quiet
git -C "$tmp" config core.autocrlf false
git -C "$tmp" remote add origin "$remote"
git -C "$tmp" fetch --depth=1 origin "refs/tags/$tag"
git -C "$tmp" checkout --detach FETCH_HEAD
[[ "$(git -C "$tmp" rev-parse HEAD)" == "$expected" ]]
epoch="$(git -C "$tmp" show -s --format=%ct HEAD)"
export SOURCE_DATE_EPOCH="$epoch"
(
  cd "$tmp"
  args=(--with-boot-jdk="$boot" --with-debug-level=release --with-jvm-variants=server --with-toolchain-version=2022)
  if [[ "$major" != 8 ]]; then args+=(--disable-warnings-as-errors); fi
  bash configure "${args[@]}"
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
[[ -x "$jdk/bin/java.exe" && -x "$jdk/bin/javac.exe" ]]
"$jdk/bin/java.exe" -version 2>&1 | tee "$out/java-version.txt"
"$jdk/bin/javac.exe" -version 2>&1 | tee "$out/javac-version.txt"
if [[ "$major" == 8 ]]; then test -f "$jdk/LICENSE"; else test -d "$jdk/legal"; fi
test -f "$tmp/LICENSE"
cat > "$tmp/Smoke.java" <<'JAVA'
class Smoke {
    public static void main(String[] args) throws Exception {
        String v = System.getProperty("java.specification.version");
        int major = Integer.parseInt(v.startsWith("1.") ? v.substring(2) : v);
        if (major != Integer.parseInt(args[0])) throw new AssertionError("Wrong application JDK");
        if (!System.getProperty("os.name").startsWith("Windows"))
            throw new AssertionError("Not a native Windows JVM");
        if (!"amd64".equals(System.getProperty("os.arch")))
            throw new AssertionError("Not Windows x64");
        if (major >= 11 && !Boolean.TRUE.equals(Class.forName("jdk.jfr.FlightRecorder")
                .getMethod("isAvailable").invoke(null)))
            throw new AssertionError("JFR unavailable");
        System.out.println("OpenJDK smoke passed: " + major);
    }
}
JAVA
"$jdk/bin/javac.exe" "$(cygpath -w "$tmp/Smoke.java")"
"$jdk/bin/java.exe" -cp "$(cygpath -w "$tmp")" Smoke "$major" | tee "$out/smoke.txt"
git -C "$tmp" archive --format=tar --prefix=openjdk-source/ "$expected" | gzip -n > "$out/openjdk-${major}-source.tar.gz"
tar --sort=name --mtime="@${epoch}" --owner=0 --group=0 --numeric-owner -C "$(dirname "$jdk")" -cf - "$(basename "$jdk")" | gzip -n > "$out/openjdk-${major}-windows-x64.tar.gz"
cp "$tmp/LICENSE" "$out/UPSTREAM-LICENSE"
printf 'major=%s\nrepository=%s\ntag=%s\ncommit=%s\nplatform=windows-x64\nsource_date_epoch=%s\nrunner=%s\ntoolchain=Visual Studio 2022, Cygwin\n' \
  "$major" "$remote" "$tag" "$expected" "$epoch" "$(uname -a)" > "$out/provenance.txt"
"$boot/bin/java.exe" -version >> "$out/provenance.txt" 2>&1
(cd "$out"; sha256sum openjdk-*.tar.gz UPSTREAM-LICENSE provenance.txt java-version.txt javac-version.txt smoke.txt > SHA256SUMS)
