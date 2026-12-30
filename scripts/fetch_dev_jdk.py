#!/usr/bin/env python3
"""Fetch a pristine Temurin archive for CI development fixtures, not OpenVeyra releases."""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import tarfile
import tempfile
import urllib.request

MAJORS = {8, 11, 17, 21, 25}
MAX_BYTES = 600 * 1024 * 1024


def select_package(records, major):
    prefix = f"https://github.com/adoptium/temurin{major}-binaries/releases/download/"
    if not isinstance(records, list) or not records:
        raise ValueError("no matching Temurin release")
    for row in records:
        binary = row.get("binary", {})
        package = binary.get("package", {})
        link, checksum = package.get("link", ""), package.get("checksum", "")
        if (binary.get("os") == "linux" and binary.get("architecture") == "x64"
                and binary.get("image_type") == "jdk" and link.startswith(prefix)
                and re.fullmatch(r"[0-9a-fA-F]{64}", checksum)):
            return link, checksum.lower()
    raise ValueError("no matching official archive with checksum")


def fetch(major, destination):
    if major not in MAJORS:
        raise ValueError("unsupported JDK")
    if destination.exists():
        raise ValueError("destination must not exist")
    api = (f"https://api.adoptium.net/v3/assets/latest/{major}/hotspot"
           "?architecture=x64&image_type=jdk&os=linux&vendor=eclipse")
    with urllib.request.urlopen(api, timeout=60) as response:
        metadata = response.read(2 * 1024 * 1024 + 1)
    if len(metadata) > 2 * 1024 * 1024:
        raise ValueError("metadata too large")
    link, expected = select_package(json.loads(metadata), major)
    with tempfile.TemporaryDirectory() as temporary:
        archive = pathlib.Path(temporary) / "jdk.tar.gz"
        sha = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(link, timeout=120) as source, archive.open("wb") as target:
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise ValueError("archive exceeds bound")
                sha.update(chunk)
                target.write(chunk)
        if sha.hexdigest() != expected:
            raise ValueError("vendor archive checksum mismatch")
        unpacked = pathlib.Path(temporary) / "unpacked"
        unpacked.mkdir()
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(unpacked, filter="data")
        roots = [path for path in unpacked.iterdir() if path.is_dir() and (path / "bin/java").is_file()]
        if len(roots) != 1 or not (roots[0] / "bin/javac").is_file():
            raise ValueError("archive does not contain exactly one full JDK")
        shutil.move(str(roots[0]), destination)
    print(f"Temurin development fixture JDK {major}: SHA256 {expected}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("major", type=int)
    parser.add_argument("destination", type=pathlib.Path)
    args = parser.parse_args()
    fetch(args.major, args.destination)
