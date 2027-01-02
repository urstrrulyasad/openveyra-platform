"""Emit unsigned review bytes for one independently inspected offline Burn bundle.

Build engineer helper only. Never extract, launch, register or sign any input.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import uuid
import xml.etree.ElementTree as ET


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


def verify_chain(manifest, msi, major, version, bundle_id, product_code):
    """Cross-check trusted WiX 5 build output. Never interpret XML values as paths."""
    if manifest.is_symlink() or not manifest.is_file() or msi.is_symlink() or not msi.is_file():
        raise ValueError("Expected ordinary build files")
    with manifest.open("rb") as source:
        raw = source.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024 or b"<!" in raw or b"\x00" in raw:
        raise ValueError("Unsupported manifest")
    try:
        root = ET.fromstring(raw.decode("utf-8-sig"))
    except ET.ParseError as error:
        raise ValueError("Invalid manifest") from error
    ns = "{http://wixtoolset.org/schemas/v4/2008/Burn}"

    def one(parent, name):
        nodes = parent.findall(ns + name)
        if len(nodes) != 1:
            raise ValueError("Missing or ambiguous WiX record")
        return nodes[0]

    if root.tag != ns + "BurnManifest":
        raise ValueError("Unknown manifest")
    registration = one(root, "Registration")
    related = one(root, "RelatedBundle")
    chain = one(root, "Chain")
    package = one(chain, "MsiPackage")
    container = one(root, "Container")
    payload = one(root, "Payload")
    ref = one(package, "PayloadRef")
    suffix = "-5A18-4F6D-9B72-3C8C4E12%04d}" % major
    if (len(chain) != 1 or chain.get("DisableRollback", "no") != "no"
            or registration.get("PerMachine") != "yes" or package.get("PerMachine") != "yes"
            or package.get("Vital") != "yes" or package.get("Permanent", "no") != "no"
            or registration.get("Version") not in (version, version + ".0")
            or package.get("Version") != version
            or registration.get("Id", "").upper() != canonical_id(bundle_id)
            or related.get("Action", "").lower() != "upgrade"
            or related.get("Id", "").upper() != "{D4B2C9A1" + suffix
            or package.get("ProductCode", "").upper() != canonical_id(product_code)
            or package.get("UpgradeCode", "").upper() != "{D4B2C9A0" + suffix
            or not container.get("Id") or container.get("Attached") != "yes"
            or payload.get("Container") != container.get("Id") or payload.get("Packaging") != "embedded"
            or not payload.get("Id") or ref.get("Id") != payload.get("Id")
            or "DownloadUrl" in payload.attrib or "DownloadUrl" in container.attrib):
        raise ValueError("Unexpected bundle identity or MSI chain")
    size = msi.stat().st_size
    if not 0 < size <= 8 * 1024**3 or payload.get("FileSize") != str(size):
        raise ValueError("Invalid MSI size")
    checksum = hashlib.sha512()
    with msi.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            checksum.update(block)
    if payload.get("Hash", "").lower() != checksum.hexdigest():
        raise ValueError("MSI differs from the embedded payload")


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
    parser.add_argument("--manifest", type=Path, help="Cross-check the trusted WiX 5 extracted manifest.xml")
    args = parser.parse_args()
    try:
        raw = record(args.directory, args.major, args.version, args.bundle_id, args.product_code)
        if args.manifest is not None:
            verify_chain(args.manifest, args.directory / "embedded.msi", args.major, args.version,
                         args.bundle_id, args.product_code)
        # Never replace a reviewed record, including a symlink or interrupted attempt.
        with open(args.directory / "payload.bin", "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
            output.write(raw)
    except (OSError, ValueError):
        parser.error("Check the reviewed artifacts, identifiers and unused payload.bin path.")
    print("Unsigned record created. Protect its permissions and independently review before signing.")


if __name__ == "__main__":
    main()
