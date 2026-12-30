#!/usr/bin/env python3
"""Fetch a pristine Temurin archive for CI development fixtures, not OpenVeyra releases."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import tarfile
import tempfile
import urllib.request

MAJORS = {8, 11, 17, 21, 25}
MAX_BYTES = 600 * 1024 * 1024


def select_package(release, major):
    prefix = f"https://github.com/adoptium/temurin{major}-binaries/releases/download/"
    assets = release.get("assets", [])
    pattern = re.compile(rf"OpenJDK{major}U-jdk_x64_linux_hotspot_[A-Za-z0-9._+~-]+\.tar\.gz")
    matching = [a for a in assets if pattern.fullmatch(a.get("name", ""))]
    if len(matching) != 1:
        raise ValueError("no unique official Linux x64 JDK archive")
    asset = matching[0]
    link = asset.get("browser_download_url", "")
    companion = [a for a in assets if a.get("name") == asset["name"] + ".sha256.txt"]
    if not link.startswith(prefix) or len(companion) != 1:
        raise ValueError("vendor archive or checksum asset missing")
    checksum_link = companion[0].get("browser_download_url", "")
    if not checksum_link.startswith(prefix):
        raise ValueError("unexpected checksum origin")
    return link, checksum_link


def open_url(url, timeout, accept="application/octet-stream"):
    request = urllib.request.Request(url, headers={"User-Agent": "OpenVeyra-development-CI/1.0",
                                                  "Accept": accept})
    # Use the read-only CI token only for the fixed GitHub metadata endpoint.
    # Unredirected headers prevent forwarding it to any redirected asset host.
    if re.fullmatch(r"https://api\.github\.com/repos/adoptium/temurin(?:8|11|17|21|25)-binaries/releases/latest", url):
        token = os.environ.get("OV_GITHUB_METADATA_TOKEN")
        if token:
            request.add_unredirected_header("Authorization", f"Bearer {token}")
    return urllib.request.urlopen(request, timeout=timeout)


def fetch(major, destination):
    if major not in MAJORS:
        raise ValueError("unsupported JDK")
    if destination.exists():
        raise ValueError("destination must not exist")
    api = f"https://api.github.com/repos/adoptium/temurin{major}-binaries/releases/latest"
    with open_url(api, timeout=60, accept="application/vnd.github+json") as response:
        metadata = response.read(8 * 1024 * 1024 + 1)
    if len(metadata) > 8 * 1024 * 1024:
        raise ValueError("metadata too large")
    link, checksum_link = select_package(json.loads(metadata), major)
    with open_url(checksum_link, timeout=60) as response:
        checksum_text = response.read(4096).decode("ascii")
    expected = checksum_text.split()[0].lower() if checksum_text.split() else ""
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("invalid vendor SHA256 file")
    with tempfile.TemporaryDirectory() as temporary:
        archive = pathlib.Path(temporary) / "jdk.tar.gz"
        sha = hashlib.sha256()
        size = 0
        with open_url(link, timeout=120) as source, archive.open("wb") as target:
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
