#!/usr/bin/env python3
"""Collect independently built native engineering-preview installers after Maven clean.

Inputs must be workflow-owned verified source bundles outside the Maven work tree.
Both application and private management runtime corresponding source evidence is
retained, as well as SHA-256 for every published file. No release signing claim.
"""
import argparse
import json
import pathlib
import re
import shutil
import tempfile

from candidate_package_version import versions
from verify_source_bundle import MAJORS, sha256, verify
from native_jdk_sbom import generate


def _copy(src, dst, files):
    if src.is_symlink() or not src.is_file() or dst.exists():
        raise ValueError(f"missing, unsafe or duplicate artifact: {src.name}")
    shutil.copyfile(src, dst)
    digest = sha256(dst)
    if digest != sha256(src):
        raise ValueError(f"artifact changed while copying: {src.name}")
    files[dst.name] = digest


def collect(major, platform, app_bundle, management_bundle, installer_dir, output,
            platform_commit, license_path, candidate=None):
    if major not in MAJORS or platform not in ("windows-x64", "linux-x64"):
        raise ValueError("unsupported native package")
    if not re.fullmatch("[a-f0-9]{40}", platform_commit):
        raise ValueError("invalid platform commit")
    if platform == "linux-x64" and not candidate:
        raise ValueError("missing Linux candidate")
    package_version = versions(candidate)["deb" if platform == "linux-x64" else "msi"] if candidate else None
    if output.exists() or output.is_symlink():
        raise ValueError("output must be fresh")
    app_binary, app_pin = verify(app_bundle, major, platform=platform)
    mgmt_binary, mgmt_pin = verify(management_bundle, 21, platform=platform)
    if platform == "windows-x64":
        expected = [(suffix, sorted(installer_dir.glob(f"DEV-BUNDLED-NOT-FOR-RELEASE-*.{suffix}")))
                    for suffix in ("msi", "exe")]
    else:
        expected = [("deb", sorted(installer_dir.glob("*.deb")))]
    if any(len(matches) != 1 for _, matches in expected):
        raise ValueError("expected exactly one installer per requested format")

    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        stage = pathlib.Path(work) / "artifacts"
        stage.mkdir()
        files = {}
        installers = []
        for suffix, matches in expected:
            src = matches[0]
            if package_version:
                expected_name = (f"openveyra-{major}_{package_version}_amd64.deb" if platform == "linux-x64"
                                 else f"DEV-BUNDLED-NOT-FOR-RELEASE-openveyra-{package_version}-jdk{major}-windows-x64.{suffix}")
                if src.name != expected_name:
                    raise ValueError("candidate installer version/name mismatch")
            name = src.name if platform == "windows-x64" else f"openveyra-community-{candidate}-jdk{major}-linux-amd64.deb"
            if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
                raise ValueError("unsafe installer name")
            _copy(src, stage / name, files)
            installers.append({"name": name, "sha256": files[name]})

        def record_source(role, bundle, binary, source_major, pin, prefix):
            # Names unique across the entire five-JDK candidate aggregate.
            if role == "application":
                archive = f"openjdk-{major}-source.tar.gz"
                license_name = f"UPSTREAM-LICENSE-jdk{major}.txt"
                provenance = f"provenance-jdk{major}.txt"
                evidence = f"native-build-evidence-jdk{major}.txt"
            else:
                archive = f"management-openjdk-21-for-jdk{major}-source.tar.gz"
                license_name = f"management-UPSTREAM-LICENSE-jdk{major}.txt"
                provenance = f"management-provenance-jdk{major}.txt"
                evidence = f"management-native-build-evidence-jdk{major}.txt"
            # Verification above checked every member against the source artifact
            # SHA256SUMS. Recheck copied bytes against those original digests.
            recorded = {line.split(maxsplit=1)[1].lstrip("*"): line.split()[0]
                        for line in (bundle / "SHA256SUMS").read_text(encoding="ascii").splitlines()}
            names = {f"openjdk-{source_major}-source.tar.gz": archive,
                     "UPSTREAM-LICENSE": license_name, "provenance.txt": provenance,
                     "SHA256SUMS": evidence, "java-version.txt": f"{prefix}java-version-jdk{major}.txt",
                     "javac-version.txt": f"{prefix}javac-version-jdk{major}.txt",
                     "smoke.txt": f"{prefix}smoke-jdk{major}.txt"}
            for original, name in names.items():
                _copy(bundle / original, stage / name, files)
                if original in recorded and files[name] != recorded[original]:
                    raise ValueError("copied source evidence does not match verified digest")
            sbom = f"{prefix}native-sbom-jdk{major}.cdx.json"
            generate(binary, stage / sbom, source_major, platform, pin, stage / evidence)
            files[sbom] = sha256(stage / sbom)
            return {"role": role, "major": source_major, "commit": pin, "archive": archive,
                    "license": license_name, "provenance": provenance, "buildEvidence": evidence, "nativeSbom": sbom}

        sources = [record_source("application", app_bundle, app_binary, major, app_pin, ""),
                   record_source("management", management_bundle, mgmt_binary, 21, mgmt_pin, "management-")]
        _copy(license_path, stage / f"PLATFORM-LICENSE-jdk{major}.txt", files)
        data = {"edition": "Community", "qualification": "ENGINEERING-PREVIEW-NOT-FOR-PRODUCTION",
                "platform": platform, "platformCommit": platform_commit, "applicationJdkMajor": major,
                "applicationSourceCommit": app_pin, "managementSourceCommit": mgmt_pin,
                "installers": installers, "sources": sources, "files": files}
        if candidate:
            data.update(candidate=candidate, packageVersion=package_version)
        if platform == "linux-x64":
            data.update(installer=installers[0]["name"], installerSha256=installers[0]["sha256"])
        manifest_name = f"manifest-jdk{major}{'-windows' if platform == 'windows-x64' else ''}.json"
        (stage / manifest_name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        stage.rename(output)
    return data


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--major", type=int, required=True)
    p.add_argument("--platform", choices=("windows-x64", "linux-x64"), required=True)
    for flag in ("app-bundle", "management-bundle", "installer-dir", "output", "license-path"):
        p.add_argument("--" + flag, type=pathlib.Path, required=True)
    p.add_argument("--platform-commit", required=True)
    p.add_argument("--candidate")
    a = p.parse_args()
    collect(a.major, a.platform, a.app_bundle, a.management_bundle, a.installer_dir,
            a.output, a.platform_commit, a.license_path, a.candidate)
