#!/usr/bin/env python3
"""Validate all ten same-workflow candidate bundles and stage 15 unsigned installers.

This is an engineering-preview assembly gate, not cryptographic provenance,
production signing, legal clearance or compatibility qualification.
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import tempfile

from candidate_package_version import versions
from verify_source_bundle import MAJORS, sha256, source_pin
from native_jdk_sbom import archive_digest, validate as validate_native_sbom

PLATFORMS = {
    "linux-x64": ("community-candidate-jdk{major}-linux-amd64", ("deb",), "linux-amd64"),
    "windows-x64": ("native-dev-installers-jdk{major}-windows-x64", ("msi", "exe"), "windows-x64"),
}
QUALIFICATION = "ENGINEERING-PREVIEW-NOT-FOR-PRODUCTION"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate manifest field")
        result[key] = value
    return result


def safe_name(name):
    return isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,200}", name) and name not in (".", "..")


def validate_candidate(candidate):
    require(isinstance(candidate, str), "invalid release candidate version")
    versions(candidate)


def load_manifest(bundle, platform, major, candidate, commit):
    require(bundle.is_dir() and not bundle.is_symlink(), "missing or unsafe package bundle")
    suffix = "-windows" if platform == "windows-x64" else ""
    manifest_name = f"manifest-jdk{major}{suffix}.json"
    manifest = bundle / manifest_name
    require(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 65536,
            "missing or oversized package manifest")
    data = json.loads(manifest.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
    require(isinstance(data, dict), "invalid package manifest")
    require(data.get("edition") == "Community" and data.get("qualification") == QUALIFICATION
            and data.get("platform") == platform and data.get("platformCommit") == commit
            and type(data.get("applicationJdkMajor")) is int and data["applicationJdkMajor"] == major,
            "package identity or qualification mismatch")
    require(data.get("candidate") == candidate, "candidate mismatch")
    package_version = versions(candidate)["deb" if platform == "linux-x64" else "msi"]
    require(data.get("packageVersion") == package_version, "native package version mismatch")
    require(data.get("applicationSourceCommit") == source_pin(major)[2]
            and data.get("managementSourceCommit") == source_pin(21)[2], "source pin mismatch")
    files = data.get("files")
    require(isinstance(files, dict) and 1 <= len(files) <= 64, "invalid file inventory")
    require(all(safe_name(name) and isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)
                for name, digest in files.items()), "unsafe file metadata")
    require(set(files) | {manifest_name} == {p.name for p in bundle.iterdir()}
            and manifest_name not in files, "unexpected or missing package member")
    for name, digest in files.items():
        path = bundle / name
        require(path.is_file() and not path.is_symlink() and sha256(path) == digest, "artifact checksum mismatch")

    installers = data.get("installers")
    extensions = PLATFORMS[platform][1]
    require(isinstance(installers, list) and len(installers) == len(extensions), "incomplete installer formats")
    names = set()
    by_extension = {}
    for item in installers:
        require(isinstance(item, dict) and set(item) == {"name", "sha256"}
                and safe_name(item["name"]), "invalid installer metadata")
        name = item["name"]
        extension = pathlib.PurePosixPath(name).suffix.removeprefix(".")
        require(extension in extensions and extension not in by_extension and name in files
                and item["sha256"] == files[name], "installer checksum or format mismatch")
        if platform == "linux-x64":
            require(name == f"openveyra-community-{candidate}-jdk{major}-linux-amd64.deb"
                    and data.get("installer") == name and data.get("installerSha256") == files[name],
                    "Linux installer name or checksum mismatch")
        else:
            require(name == f"DEV-BUNDLED-NOT-FOR-RELEASE-openveyra-{package_version}-jdk{major}-windows-x64.{extension}", "Windows package version/name mismatch")
        by_extension[extension] = name
        names.add(name)

    sources = data.get("sources")
    require(isinstance(sources, list) and len(sources) == 2 and all(isinstance(s, dict) for s in sources),
            "missing corresponding source roles")
    require({s.get("role") for s in sources} == {"application", "management"}, "invalid source roles")
    for source in sources:
        role = source["role"]
        expected_major = major if role == "application" else 21
        require(type(source.get("major")) is int and source["major"] == expected_major
                and source.get("commit") == source_pin(expected_major)[2], "source role pin mismatch")
        prefix = "" if role == "application" else "management-"
        expected_source = {
            "archive": f"openjdk-{major}-source.tar.gz" if role == "application"
                       else f"management-openjdk-21-for-jdk{major}-source.tar.gz",
            "license": f"{prefix}UPSTREAM-LICENSE-jdk{major}.txt",
            "provenance": f"{prefix}provenance-jdk{major}.txt",
            "buildEvidence": f"{prefix}native-build-evidence-jdk{major}.txt",
            "nativeSbom": f"{prefix}native-sbom-jdk{major}.cdx.json",
        }
        for key, expected_name in expected_source.items():
            require(source.get(key) == expected_name and expected_name in files and expected_name not in names,
                    "missing or aliased source evidence")
            names.add(expected_name)
        validate_native_sbom(bundle / expected_source["nativeSbom"], expected_major, platform,
                             source_pin(expected_major)[2],
                             archive_digest(bundle / expected_source["buildEvidence"], expected_major, platform))
        for stem in ("java-version", "javac-version", "smoke"):
            name = f"{prefix}{stem}-jdk{major}.txt"
            require(name in files and name not in names, "missing source smoke evidence")
            names.add(name)
        require(f"OpenJDK smoke passed: {expected_major}" in
                (bundle / f"{prefix}smoke-jdk{major}.txt").read_text(encoding="utf-8").splitlines(),
                "native smoke evidence mismatch")
    license_name = f"PLATFORM-LICENSE-jdk{major}.txt"
    require(license_name in files and license_name not in names, "missing platform license")
    names.add(license_name)
    require(names == set(files), "unexpected file in package evidence")
    return data, by_extension


def stage(input_dir, output_dir, candidate, commit):
    validate_candidate(candidate)
    require(isinstance(commit, str) and re.fullmatch("[a-f0-9]{40}", commit), "invalid platform commit")
    require(input_dir.is_dir() and not input_dir.is_symlink(), "invalid candidate input directory")
    require(not output_dir.exists() and not output_dir.is_symlink(), "release staging directory must be fresh")
    expected_dirs = {layout[0].format(major=major) for layout in PLATFORMS.values() for major in MAJORS}
    require({p.name for p in input_dir.iterdir()} == expected_dirs, "candidate matrix missing or unexpected bundle")
    # First validate the complete matrix before copying or exposing any output.
    manifests = []
    for platform, layout in PLATFORMS.items():
        for major in sorted(MAJORS):
            bundle = input_dir / layout[0].format(major=major)
            data, installers = load_manifest(bundle, platform, major, candidate, commit)
            manifests.append((platform, major, bundle, data, installers))

    with tempfile.TemporaryDirectory(dir=output_dir.parent) as temp:
        root = pathlib.Path(temp) / "release"
        root.mkdir()
        for platform, major, bundle, data, installers in manifests:
            label = PLATFORMS[platform][2]
            rename = {name: f"{label}-{name}" for name in data["files"]}
            # Exact matching source archives may be shared by the application
            # and management runtime or by both operating systems. Preserve
            # separate provenance manifests, but avoid attaching duplicate GBs.
            shared_archives = set()
            for source in data["sources"]:
                old = source["archive"]
                digest = data["files"][old]
                rename[old] = f"openjdk-{source['major']}-source-{digest}.tar.gz"
                shared_archives.add(old)
            for extension, name in installers.items():
                rename[name] = f"openveyra-community-{candidate}-jdk{major}-{label}.{extension}"
            copied = {}
            for source, destination in rename.items():
                require(safe_name(destination), "unsafe release asset")
                path = root / destination
                if path.exists():
                    require(source in shared_archives and path.is_file() and not path.is_symlink()
                            and sha256(path) == data["files"][source], "release asset collision")
                else:
                    # Runner-owned verified artifacts and staging live on the
                    # same volume. A hardlink avoids a second multi-GiB copy;
                    # copy safely when this is unsupported.
                    try:
                        os.link(bundle / source, path, follow_symlinks=False)
                    except OSError:
                        shutil.copyfile(bundle / source, path, follow_symlinks=False)
                    require(path.is_file() and not path.is_symlink(), "unsafe staged artifact")
                digest = sha256(path)
                require(digest == data["files"][source], "artifact changed during staging")
                copied[destination] = digest
            out = dict(data)
            out["candidate"] = candidate
            out["files"] = copied
            out["installers"] = [{"name": rename[name], "sha256": copied[rename[name]]}
                                 for name in installers.values()]
            out["sources"] = [{**source, **{key: rename[source[key]] for key in
                               ("archive", "license", "provenance", "buildEvidence", "nativeSbom")}}
                              for source in data["sources"]]
            # Keep explicit Linux single-installer convenience fields consistent.
            if platform == "linux-x64":
                out["installer"] = rename[data["installer"]]
                out["installerSha256"] = copied[out["installer"]]
            (root / f"manifest-jdk{major}-{label}.json").write_text(
                json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        names = sorted(p.name for p in root.iterdir())
        (root / "SHA256SUMS").write_text("".join(f"{sha256(root / name)}  {name}\n" for name in names),
                                       encoding="ascii")
        root.rename(output_dir)
    print("Verified and staged 5 Linux DEBs, 5 Windows MSIs, and 5 Windows EXEs with matching source evidence.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--platform-commit", required=True)
    args = parser.parse_args()
    stage(args.input, args.output, args.candidate, args.platform_commit)
