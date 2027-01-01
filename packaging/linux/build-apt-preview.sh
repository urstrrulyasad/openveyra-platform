#!/usr/bin/env bash
# Assemble a local preview snapshot. Supply only reviewed, trusted DEBs.
set -euo pipefail
export LC_ALL=C
umask 022
if (( $# < 3 )) || [[ ! $2 =~ ^[a-fA-F0-9]{40}$ ]]; then
  echo "Usage: $0 NEW_DIRECTORY SIGNING_KEY_FINGERPRINT PACKAGE.deb [...]" >&2
  exit 2
fi
out=$1
fingerprint=$2
shift 2
[[ ! -e "$out" && ! -L "$out" ]] || { echo "Output already exists" >&2; exit 2; }
work="$(mktemp -d -- "${out}.tmp.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/pool"
for package in "$@"; do
  [[ -f "$package" && ! -L "$package" ]] || { echo "Expected a regular package" >&2; exit 2; }
  # Inspect the copied bytes, not a source path that may subsequently change.
  cp -- "$package" "$work/input.deb"
  name="$(dpkg-deb -f "$work/input.deb" Package)"
  [[ "$name" =~ ^openveyra-(8|11|17|21|25)$ && "$(dpkg-deb -f "$work/input.deb" Architecture)" == amd64 ]] ||
    { echo "Unsupported package" >&2; exit 2; }
  [[ ! -e "$work/pool/$name.deb" ]] || { echo "Duplicate major" >&2; exit 2; }
  chmod 0644 "$work/input.deb"
  mv -- "$work/input.deb" "$work/pool/$name.deb"
done
(
  cd -- "$work"
  dpkg-scanpackages --hash sha256 pool /dev/null > Packages
  [[ "$(grep -c '^SHA256: ' Packages)" == "$#" ]]
  gzip -n -9 -c Packages > Packages.gz
  {
    echo "Origin: OpenVeyra"
    echo "Label: OpenVeyra Community engineering preview"
    echo "Architectures: amd64"
    echo "Date: $(date -Ru)"
    echo "Valid-Until: $(date -Ru -d '+14 days')"
    echo "NotAutomatic: yes"
    echo "SHA256:"
    for file in Packages Packages.gz; do
      printf ' %s %16s %s\n' "$(sha256sum "$file" | cut -d' ' -f1)" "$(stat -c %s "$file")" "$file"
    done
  } > Release
  for kind in InRelease Release.gpg; do
    if [[ $kind == InRelease ]]; then mode=(--clearsign); else mode=(--armor --detach-sign); fi
    gpg --no-options --batch --no-tty --local-user "$fingerprint" --digest-algo SHA256 \
      --output "$kind" "${mode[@]}" Release
  done
  gpg --no-options --batch --verify InRelease
  gpg --no-options --batch --verify Release.gpg Release
)
chmod 0755 "$work"
mv -Tn -- "$work" "$out"
[[ ! -d "$work" ]] || { echo "Output collision" >&2; exit 2; }
trap - EXIT
