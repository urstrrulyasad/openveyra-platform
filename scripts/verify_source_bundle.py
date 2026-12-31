#!/usr/bin/env python3
"""Verify same-workflow native source artifacts before extracting a candidate JDK.

Checksums and the checked-in pin establish consistency, not a detached signature
or certification. Only the release workflow's own source-build output is used.
"""
import argparse
import hashlib
import pathlib
import re
import tarfile
import tempfile
import shutil

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAJORS = {8, 11, 17, 21, 25}


def source_pin(major, manifest=ROOT / "runtime/sources.tsv"):
    rows = [line.split("\t") for line in manifest.read_text().splitlines() if line and not line.startswith("#")]
    matches = [row for row in rows if row[0] == str(major)]
    if len(matches) != 1 or len(matches[0]) != 4:
        raise ValueError("source pin is not unique")
    _, remote, tag, sha = matches[0]
    if remote != f"https://github.com/openjdk/jdk{major}u.git" or not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("source pin is not valid")
    return remote, tag, sha


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(bundle, major, manifest=ROOT / "runtime/sources.tsv", platform="linux-x64"):
    if major not in MAJORS or platform not in {"linux-x64", "windows-x64"}:
        raise ValueError("unsupported application JDK or platform")
    bundle = bundle.resolve(strict=True)
    if not bundle.is_dir():
        raise ValueError("artifact bundle is not a directory")
    binary = f"openjdk-{major}-{platform}.tar.gz"
    required = {binary, f"openjdk-{major}-source.tar.gz", "UPSTREAM-LICENSE", "provenance.txt",
                "java-version.txt", "javac-version.txt", "smoke.txt"}
    recorded = {}
    for line in (bundle / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9._-]+)", line)
        if not match or match[2] in recorded or match[2] not in required:
            raise ValueError("invalid checksum manifest member")
        recorded[match[2]] = match[1]
    if set(recorded) != required:
        raise ValueError("source artifact checksums are incomplete")
    for name, expected in recorded.items():
        file = bundle / name
        if file.is_symlink() or not file.is_file() or sha256(file) != expected:
            raise ValueError(f"source artifact hash mismatch: {name}")
    remote, tag, pin = source_pin(major, manifest)
    # Only the metadata keys from the controlled source script are authoritative.
    provenance = {}
    for line in (bundle / "provenance.txt").read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"major", "repository", "tag", "commit", "platform"}:
            if key in provenance:
                raise ValueError("duplicate provenance key")
            provenance[key] = value
    declared_platform = provenance.pop("platform", None)
    if (platform == "windows-x64" and declared_platform != platform) or (declared_platform is not None and declared_platform != platform):
        raise ValueError("source artifact platform mismatch")
    if provenance != {"major": str(major), "repository": remote, "tag": tag, "commit": pin}:
        raise ValueError("source artifact does not match checked-in source pin")
    if ("OpenJDK smoke passed: " + str(major)) not in (bundle / "smoke.txt").read_text().splitlines():
        raise ValueError("selected-major native smoke evidence missing")
    return bundle / binary, pin


def validate_windows_members(tar):
    """Windows extraction prohibits links, device names, ADS, and path aliases."""
    names = set()
    for member in tar.getmembers():
        path = pathlib.PurePosixPath(member.name)
        if path.is_absolute() or not path.parts or not (member.isdir() or member.isfile()):
            raise ValueError("unsafe Windows archive member")
        for part in path.parts:
            if (part in (".", "..") or part.endswith((".", " "))
                    or re.search(r'[<>:"/\\|?*\x00-\x1f]', part)
                    or re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part)):
                raise ValueError("unsafe Windows archive path")
        canonical = "/".join(path.parts).casefold()
        if canonical in names:
            raise ValueError("duplicate Windows archive path")
        names.add(canonical)


def extract(bundle, major, destination, manifest=ROOT / "runtime/sources.tsv", platform="linux-x64"):
    archive, pin = verify(bundle, major, manifest, platform)
    if destination.exists() or destination.is_symlink():
        raise ValueError("destination already exists")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        root = pathlib.Path(temp)
        with tarfile.open(archive, "r:gz") as tar:
            if platform == "windows-x64":
                validate_windows_members(tar)
            tar.extractall(root, filter="data")
        children = list(root.iterdir())
        if len(children) != 1 or not children[0].is_dir() or children[0].is_symlink():
            raise ValueError("native artifact must contain one JDK tree")
        tree = children[0]
        suffix = ".exe" if platform == "windows-x64" else ""
        if not (tree / f"bin/java{suffix}").is_file() or not (tree / f"bin/javac{suffix}").is_file():
            raise ValueError("artifact does not contain a full JDK")
        shutil.move(str(tree), destination)
    print(f"Verified source-bundle consistency for JDK {major} at upstream {pin}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle", required=True, type=pathlib.Path)
    p.add_argument("--major", required=True, type=int)
    p.add_argument("--dest", required=True, type=pathlib.Path)
    p.add_argument("--platform", choices=("linux-x64", "windows-x64"), default="linux-x64")
    args = p.parse_args()
    extract(args.bundle, args.major, args.dest, platform=args.platform)
