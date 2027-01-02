#!/usr/bin/env python3
"""Validate build/config/jdk-versions.yaml (pure stdlib) and query a JDK entry as JSON."""
import argparse, json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "build/config/jdk-versions.yaml"
REQUIRED_KEYS = {
    "major", "repository", "tag", "pinnedCommit", "securityUpdate",
    "bootJdkMajor", "altBootJdkMajor", "supportedOs", "patchDir",
    "agentArtifact", "debPackageName", "windowsUpgradeCode", "defaultPort",
    "lifecycle", "capabilities", "limitations",
}


def parse_registry(path=REGISTRY):
    entries = []
    current = None
    in_jdks = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "jdks:":
            in_jdks = True
            continue
        if not in_jdks:
            continue
        if stripped.startswith("- "):
            if current:
                entries.append(current)
            current = {}
            rest = stripped[2:].strip()
            k, v = rest.split(":", 1)
            current[k.strip()] = v.strip()
        elif current is not None and ":" in stripped:
            k, v = stripped.split(":", 1)
            current[k.strip()] = v.strip()
    if current:
        entries.append(current)
    return entries


def validate(entries, root=ROOT):
    errors = []
    seen_majors = set()
    seen_ports = set()
    seen_guids = set()
    for e in entries:
        missing = REQUIRED_KEYS - set(e.keys())
        major = e.get("major", "?")
        if missing:
            errors.append(f"JDK {major}: missing keys {sorted(missing)}")
            continue
        if not re.fullmatch(r"[1-9][0-9]{0,3}", major):
            errors.append(f"Invalid major: {major}")
            continue
        if major in seen_majors:
            errors.append(f"Duplicate JDK major: {major}")
        seen_majors.add(major)
        port = e["defaultPort"]
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535 or port in seen_ports:
            errors.append(f"JDK {major}: invalid or duplicate defaultPort {port}")
        seen_ports.add(port)
        # Match WindowsMsi's per-major offline recovery identity, not just
        # uniqueness: swapping otherwise valid codes would target a sibling.
        # The Burn bundle uses D4B2C9A1 instead of the MSI's D4B2C9A0.
        guid = e["windowsUpgradeCode"].upper()
        expected = f"D4B2C9A0-5A18-4F6D-9B72-3C8C4E12{major.zfill(4)}"
        if guid != expected or guid in seen_guids:
            errors.append(f"JDK {major}: invalid or duplicate windowsUpgradeCode {guid}")
        seen_guids.add(guid)
        if not (root / e["patchDir"]).is_dir():
            errors.append(f"JDK {major}: missing patchDir {e['patchDir']}")
        sha = e["pinnedCommit"]
        if sha != "UNPINNED" and not re.fullmatch(r"[0-9a-f]{40}", sha):
            errors.append(f"JDK {major}: invalid pinnedCommit {sha}")
    return errors


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jdk-version", help="Return JSON config for a specific JDK major")
    p.add_argument("--require-pinned", action="store_true", help="Fail if selected JDK has UNPINNED commit")
    p.add_argument("--deb-port", metavar="PORT", help="Return only the DEB port; empty selects the registered default")
    args = p.parse_args()
    if args.deb_port is not None and not args.jdk_version:
        p.error("--deb-port requires --jdk-version")
    entries = parse_registry()
    errors = validate(entries)
    if errors:
        for err in errors:
            print("ERROR:", err, file=sys.stderr)
        return 1
    if args.jdk_version:
        matches = [e for e in entries if e["major"] == str(args.jdk_version)]
        if not matches:
            print(f"ERROR: Unsupported JDK version '{args.jdk_version}'. Supported: {[e['major'] for e in entries]}", file=sys.stderr)
            return 2
        selected = matches[0]
        if args.require_pinned and selected["pinnedCommit"] == "UNPINNED":
            print(f"ERROR: JDK {args.jdk_version} has UNPINNED upstream commit; pin before release/source build.", file=sys.stderr)
            return 3
        if args.deb_port is not None:
            port = args.deb_port or selected["defaultPort"]
            if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
                p.error("Invalid DEB port")
            if any(e != selected and int(e["defaultPort"]) == int(port) for e in entries):
                p.error("DEB port reserved for another JDK")
            print(int(port))
            return 0
        print(json.dumps(selected, indent=2))
        return 0
    print(json.dumps({"valid": True, "supportedMajors": [e["major"] for e in entries], "count": len(entries)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
