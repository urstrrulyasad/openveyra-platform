"""Emit unsigned review bytes for one independently inspected offline Burn bundle.

Build engineer helper only. Never extract, launch, register or sign any input.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import sys
import uuid


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected an ordinary artifact")
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            size += len(block)
            if size > 8 * 1024**3:
                raise ValueError("Oversized artifact")
            h.update(block)
    if not size:
        raise ValueError("Empty artifact")
    return h.hexdigest()


def canonical_id(text):
    value = uuid.UUID(text)
    if not value.int:
        raise ValueError("Empty ID")
    return "{" + str(value).upper() + "}"


def record(directory, major, version, bundle_id, product_code):
    if directory.is_symlink() or not directory.is_dir() or major not in (8, 11, 17, 21, 25):
        raise ValueError("Invalid staging directory or major")
    parts = version.split(".")
    if len(parts) != 3 or any(not re.fullmatch(r"0|[1-9][0-9]{0,4}", p) or int(p) > limit
                              for p, limit in zip(parts, (255, 255, 65535))):
        raise ValueError("Invalid three-part version")
    suffix = "-5A18-4F6D-9B72-3C8C4E12%04d}" % major
    ids = ("{D4B2C9A1" + suffix, "{D4B2C9A0" + suffix, canonical_id(bundle_id), canonical_id(product_code))
    if len(set(ids)) != len(ids):
        raise ValueError("Ambiguous identity")
    hashes = [digest(directory / name) for name in ("bundle.exe", "engine.exe", "embedded.msi")]
    if len(set(hashes)) != len(hashes):
        raise ValueError("Artifacts must be distinct")
    return ("OPENVEYRA_BURN_V1\njdkMajor=%d\nversion=%s\nbundleUpgradeCode=%s\nmsiUpgradeCode=%s\n"
            "bundleId=%s\nproductCode=%s\nbundleSha256=%s\nengineSha256=%s\nmsiSha256=%s\n"
            % (major, version, *ids, *hashes)).encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("major", type=int)
    parser.add_argument("version")
    parser.add_argument("bundle_id")
    parser.add_argument("product_code")
    args = parser.parse_args()
    try:
        raw = record(**vars(args))
        # Never replace a reviewed record, including a symlink or interrupted attempt.
        with open(args.directory / "payload.bin", "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
            output.write(raw)
    except (OSError, ValueError):
        parser.error("Check the reviewed artifacts, identifiers and unused payload.bin path.")
    print("Unsigned record created. Protect its permissions and independently review before signing.")


if __name__ == "__main__":
    main()
