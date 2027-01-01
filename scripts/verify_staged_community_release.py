#!/usr/bin/env python3
"""Revalidate the downloaded flat Community preview immediately before draft creation.

The workflow's trusted revision supplies the expected candidate, platform commit
and upstream source pins. This is an integrity gate, not a signature verifier.
"""
import argparse
import json
import pathlib
import re

from candidate_package_version import versions
from stage_community_release import PLATFORMS, QUALIFICATION, require, safe_name, unique_pairs, validate_candidate
from verify_source_bundle import MAJORS, sha256, source_pin
from native_jdk_sbom import archive_digest, validate as validate_native_sbom


def verify(root, candidate, commit):
    validate_candidate(candidate)
    require(isinstance(commit, str) and re.fullmatch("[a-f0-9]{40}", commit), "invalid platform commit")
    require(root.is_dir() and not root.is_symlink(), "invalid release directory")
    entries = {p.name: p for p in root.iterdir()}
    require(all(safe_name(n) and p.is_file() and not p.is_symlink() for n, p in entries.items()),
            "unsafe release member")
    require(len({n.casefold() for n in entries}) == len(entries), "case-insensitive release asset collision")
    checksum = entries.get("SHA256SUMS")
    require(checksum is not None and checksum.stat().st_size <= 65536, "missing or oversized release checksums")

    recorded = {}
    for line in checksum.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9._-]{1,200})", line)
        require(match is not None, "invalid release checksum entry")
        digest, name = match.groups()
        require(safe_name(name) and name != "SHA256SUMS" and name not in recorded,
                "duplicate or unsafe release checksum entry")
        recorded[name] = digest
    require(set(recorded) == set(entries) - {"SHA256SUMS"}, "release checksum inventory mismatch")
    for name, digest in recorded.items():
        require(sha256(entries[name]) == digest, "release asset checksum mismatch: " + name)

    expected_manifests = {f"manifest-jdk{major}-{layout[2]}.json"
                          for layout in PLATFORMS.values() for major in MAJORS}
    referenced = set(expected_manifests)
    for platform, (_, extensions, label) in PLATFORMS.items():
        for major in sorted(MAJORS):
            manifest_name = f"manifest-jdk{major}-{label}.json"
            manifest = entries.get(manifest_name)
            require(manifest is not None and manifest.stat().st_size <= 65536,
                    "missing or oversized staged manifest")
            data = json.loads(manifest.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
            require(isinstance(data, dict) and data.get("edition") == "Community"
                    and data.get("qualification") == QUALIFICATION and data.get("platform") == platform
                    and data.get("platformCommit") == commit and data.get("candidate") == candidate
                    and type(data.get("applicationJdkMajor")) is int and data["applicationJdkMajor"] == major,
                    "staged manifest identity mismatch")
            require(data.get("packageVersion") == versions(candidate)["deb" if platform == "linux-x64" else "msi"],
                    "staged package version mismatch")
            require(data.get("applicationSourceCommit") == source_pin(major)[2]
                    and data.get("managementSourceCommit") == source_pin(21)[2],
                    "staged source pin mismatch")
            files = data.get("files")
            require(isinstance(files, dict) and 1 <= len(files) <= 64
                    and all(safe_name(n) and n in recorded and recorded[n] == d
                            for n, d in files.items()), "staged manifest checksum mismatch")
            expected = {f"openveyra-community-{candidate}-jdk{major}-{label}.{ext}" for ext in extensions}
            installers = data.get("installers")
            require(isinstance(installers, list) and len(installers) == len(extensions)
                    and all(isinstance(i, dict) and set(i) == {"name", "sha256"}
                            and safe_name(i["name"]) and i["name"] in expected
                            and files.get(i["name"]) == i["sha256"] for i in installers)
                    and {i["name"] for i in installers} == expected, "staged installer identity mismatch")
            if platform == "linux-x64":
                installer = next(iter(expected))
                require(data.get("installer") == installer and data.get("installerSha256") == files[installer],
                        "staged Linux installer metadata mismatch")

            sources = data.get("sources")
            require(isinstance(sources, list) and len(sources) == 2
                    and all(isinstance(s, dict) and s.get("role") in ("application", "management") for s in sources)
                    and {s["role"] for s in sources} == {"application", "management"}, "staged source roles mismatch")
            for source in sources:
                management = source["role"] == "management"
                source_major = 21 if management else major
                require(type(source.get("major")) is int and source["major"] == source_major
                        and source.get("commit") == source_pin(source_major)[2], "staged source role pin mismatch")
                archive = source.get("archive")
                require(safe_name(archive) and archive in files
                        and archive == f"openjdk-{source_major}-source-{files[archive]}.tar.gz",
                        "staged source archive name mismatch")
                expected.add(archive)  # Only digest-named source archives may be shared.
                prefix = f"{label}-" + ("management-" if management else "")
                for key, name in (
                    ("license", f"{prefix}UPSTREAM-LICENSE-jdk{major}.txt"),
                    ("provenance", f"{prefix}provenance-jdk{major}.txt"),
                    ("buildEvidence", f"{prefix}native-build-evidence-jdk{major}.txt"),
                    ("nativeSbom", f"{prefix}native-sbom-jdk{major}.cdx.json"),
                ):
                    require(source.get(key) == name and name in files, "staged source evidence mismatch")
                    expected.add(name)
                validate_native_sbom(entries[source["nativeSbom"]], source_major, platform,
                                     source_pin(source_major)[2],
                                     archive_digest(entries[source["buildEvidence"]], source_major, platform))
                for stem in ("java-version", "javac-version", "smoke"):
                    expected.add(f"{prefix}{stem}-jdk{major}.txt")
                smoke = f"{prefix}smoke-jdk{major}.txt"
                require(smoke in files and entries[smoke].stat().st_size <= 65536
                        and f"OpenJDK smoke passed: {source_major}" in entries[smoke].read_text(encoding="utf-8").splitlines(),
                        "staged native smoke mismatch")
            expected.add(f"{label}-PLATFORM-LICENSE-jdk{major}.txt")
            require(set(files) == expected, "unexpected or missing staged manifest asset")
            referenced.update(expected)
    require(referenced == set(recorded), "unreferenced release asset")
    print("Verified downloaded Community candidate: 10 manifests, 15 installers, exact asset inventory and checksums.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=pathlib.Path, required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--platform-commit", required=True)
    args = parser.parse_args()
    verify(args.release, args.candidate, args.platform_commit)
