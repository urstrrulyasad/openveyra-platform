#!/usr/bin/env python3
"""Translate a release candidate to monotonically ordered native package versions.

Debian revision 0rcN is newer than legacy unrevisioned previews and older than
the eventual revision 1. Windows Installer compares only three integer fields;
reserve 1..998 per patch for candidates, and 999 for the eventual stable release.
This bounded encoding deliberately rejects values that cannot be ordered safely.
"""
import argparse
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def versions(candidate, base=None):
    match = re.fullmatch(r"(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]?)-rc\.([1-9][0-9]{0,2})", candidate)
    if not match:
        raise ValueError("invalid candidate format")
    major, minor, patch, rc = map(int, match.groups())
    if major > 255 or minor > 255 or patch > 64 or rc > 998:
        raise ValueError("candidate outside supported MSI encoding bounds")
    platform = f"{major}.{minor}.{patch}"
    if base is not None and platform != base:
        raise ValueError("candidate must match platform base version")
    return {"deb": f"{platform}-0rc{rc}", "msi": f"{major}.{minor}.{patch * 1000 + rc}"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--format", choices=("deb", "msi"), required=True)
    args = parser.parse_args()
    pom = Path(__file__).resolve().parents[1] / "pom.xml"
    base = ET.parse(pom).getroot().find("{*}version").text.removesuffix("-SNAPSHOT")
    try:
        print(versions(args.candidate, base)[args.format])
    except ValueError as error:
        parser.error(str(error))
