#!/usr/bin/env python3
"""Check pinned GA OpenJDK tags and produce review-only update proposals."""
import argparse
import json
import pathlib
import re
import subprocess
import sys

from validate_build_registry import parse_registry, validate

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAJORS = (8, 11, 17, 21, 25)
SHA = re.compile(r"[0-9a-f]{40}")


def tag_version(major, tag):
    if major == 8:
        m = re.fullmatch(r"jdk8u([1-9][0-9]*)-ga", tag)
        return (int(m[1]),) if m else None
    m = re.fullmatch(rf"jdk-{major}(\.(?:0|[1-9][0-9]*)){{0,4}}-ga", tag)
    if not m:
        return None
    version = tuple(int(x) for x in tag[4:-3].split("."))
    while len(version) > 1 and version[-1] == 0:
        version = version[:-1]
    return version


def load_pins(root):
    registry = parse_registry(root / "build/config/jdk-versions.yaml")
    if validate(registry, root) or {int(e["major"]) for e in registry} != set(MAJORS):
        raise ValueError("Invalid JDK registry")
    pins = {}
    for line in (root / "runtime/sources.tsv").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        major, repo, tag, sha = line.split("\t")
        major = int(major)
        expected = f"https://github.com/openjdk/jdk{major}u.git"
        if major not in MAJORS or major in pins or repo != expected or not SHA.fullmatch(sha) or not tag_version(major, tag):
            raise ValueError(f"Invalid/duplicate source pin: JDK {major}")
        pins[major] = (repo, tag, sha)
    if set(pins) != set(MAJORS):
        raise ValueError("Incomplete source pin matrix")
    for entry in registry:
        if pins[int(entry["major"])] != (entry["repository"], entry["tag"], entry["pinnedCommit"]):
            raise ValueError("Source pin and registry disagree")
    return pins


def parse_tags(major, output):
    direct, peeled = {}, {}
    for line in output.splitlines():
        sha, ref = line.split("\t")
        if not SHA.fullmatch(sha) or not ref.startswith("refs/tags/"):
            raise ValueError("Invalid ls-remote response")
        tag = ref[len("refs/tags/"):]
        is_peeled = tag.endswith("^{}")
        if is_peeled:
            tag = tag[:-3]
        if tag_version(major, tag) is None:
            continue
        destination = peeled if is_peeled else direct
        if tag in destination and destination[tag] != sha:
            raise ValueError(f"Conflicting refs: {tag}")
        destination[tag] = sha
    if not peeled.keys() <= direct.keys():
        raise ValueError("Orphan annotated tag")
    return {tag: peeled.get(tag, sha) for tag, sha in direct.items()}


def check_pin(major, pin, output):
    repo, current, expected = pin
    tags = parse_tags(major, output)
    if tags.get(current) != expected:
        raise ValueError(f"Pinned GA tag missing or moved: JDK {major} {current}")
    newest_version = max(tag_version(major, tag) for tag in tags)
    newest = [tag for tag in tags if tag_version(major, tag) == newest_version]
    if len({tags[tag] for tag in newest}) != 1:
        raise ValueError(f"Ambiguous newest GA tags: JDK {major}")
    if newest_version == tag_version(major, current):
        selected = current
    else:
        selected = sorted(newest)[0]
    return {"major": major, "repository": repo, "pinnedTag": current, "pinnedCommit": expected,
            "latestTag": selected, "latestCommit": tags[selected],
            "status": "UPDATE_AVAILABLE" if selected != current else "CURRENT"}


def remote_tags(repo):
    # Fixed allowlisted repository URLs; no credentials, shell or executable URL.
    result = subprocess.run(["git", "ls-remote", "--tags", "--exit-code", repo, "*-ga", "*-ga^{}"],
                            check=True, capture_output=True, text=True, timeout=90)
    if len(result.stdout) > 4 * 1024 * 1024:
        raise ValueError("Upstream tag response too large")
    return result.stdout


def write_proposal(root, out, checks):
    changes = {x["major"]: x for x in checks if x["status"] == "UPDATE_AVAILABLE"}
    if not changes:
        return
    tsv = root / "runtime/sources.tsv"
    config = root / "build/config/jdk-versions.yaml"
    rows = []
    for line in tsv.read_text().splitlines():
        if line and not line.startswith("#"):
            m, repo, tag, sha = line.split("\t")
            if int(m) in changes:
                c = changes[int(m)]
                if (tag, sha) != (c["pinnedTag"], c["pinnedCommit"]):
                    raise ValueError("Source pin changed during scan")
                line = "\t".join((m, repo, c["latestTag"], c["latestCommit"]))
        rows.append(line)
    lines = []
    major = None
    for line in config.read_text().splitlines():
        m = re.fullmatch(r"  - major: ([0-9]+)", line)
        if m:
            major = int(m[1])
        if major in changes:
            c = changes[major]
            if line.startswith("    tag: "):
                line = "    tag: " + c["latestTag"]
            elif line.startswith("    pinnedCommit: "):
                line = "    pinnedCommit: " + c["latestCommit"]
            elif line.startswith("    securityUpdate: "):
                # Strip upstream tag prefixes, retain the actual GA version.
                line = "    securityUpdate: " + c["latestTag"].removeprefix("jdk-").removeprefix("jdk")
        lines.append(line)
    for path, content in [(tsv, rows), (config, lines)]:
        target = out / path.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(content) + "\n", encoding="utf-8")
    entries = parse_registry(out / config.relative_to(root))
    if validate(entries, root):
        raise ValueError("Generated registry failed validation")
    result = {int(e["major"]): (e["tag"], e["pinnedCommit"]) for e in entries}
    if result != {c["major"]: (c["latestTag"], c["latestCommit"]) for c in checks}:
        raise ValueError("Generated pin proposal mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=pathlib.Path, help="New report directory; repository pins stay unchanged")
    args = parser.parse_args()
    out = args.output.resolve()
    # Never use an existing output directory (nor overwrite the checkout).
    if out.exists() or out == ROOT or out in ROOT.parents:
        parser.error("output must be a new directory")
    out.mkdir(parents=True)
    try:
        pins = load_pins(ROOT)
        checks = [check_pin(m, pins[m], remote_tags(pins[m][0])) for m in MAJORS]
        write_proposal(ROOT, out / "proposal", checks)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        # Do not print remote stdout/stderr or partial proposals.
        (out / "report.json").write_text(json.dumps({"status": "BLOCKED", "error": str(exc)[:400]}, indent=2) + "\n")
        print("Upstream verification blocked; no update may be applied", file=sys.stderr)
        return 1
    report = {"status": "UPDATE_AVAILABLE" if any(c["status"] == "UPDATE_AVAILABLE" for c in checks) else "CURRENT",
              "checks": checks, "reviewRequired": True, "autoMerge": False}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
