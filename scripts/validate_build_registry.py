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
        if not major.isdigit():
            errors.append(f"Invalid major: {major}")
            continue
        if major in seen_majors:
            errors.append(f"Duplicate JDK major: {major}")
        seen_majors.add(major)
        port = e["defaultPort"]
        if not port.isdigit() or port in seen_ports:
            errors.append(f"JDK {major}: invalid or duplicate defaultPort {port}")
        seen_ports.add(port)
        guid = e["windowsUpgradeCode"]
        if not re.fullmatch(r"[0-9A-Fa-f-]{36}", guid) or guid in seen_guids:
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
    args = p.parse_args()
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
        print(json.dumps(selected, indent=2))
        return 0
    print(json.dumps({"valid": True, "supportedMajors": [e["major"] for e in entries], "count": len(entries)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
