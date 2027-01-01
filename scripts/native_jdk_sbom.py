#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 file inventory of a verified native JDK archive.

This inventories archive files and links, not the full source dependency graph,
trimmed private jlink runtime, final installer contents or vulnerability status.
No archive extraction, execution, network or license inference.
"""
import argparse
import hashlib
import json
import pathlib
import posixpath
import re
import tarfile

from verify_source_bundle import MAJORS, sha256, source_pin, verify

MAX_MEMBERS = 30_000
MAX_BYTES = 4 * 1024**3
MAX_RELEASE = 65_536
MAX_BOM = 16 * 1024**2
PLATFORMS = {"linux-x64", "windows-x64"}
SCOPE = "native-source-build-jdk-archive-file-inventory"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def path_parts(name, platform):
    require(isinstance(name, str) and 0 < len(name) <= 1024 and
            not name.startswith("/") and "\\" not in name and
            not any(ord(c) < 32 or ord(c) == 127 for c in name), "unsafe archive path")
    parts = name.rstrip("/").split("/")
    require(all(p and p not in (".", "..") for p in parts), "unsafe archive path")
    if platform == "windows-x64":
        require(all(not p.endswith((".", " ")) and not re.search(r'[<>:"|?*]', p)
                    and not re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", p)
                    for p in parts), "unsafe Windows archive path")
    return parts


def ref(name):
    return "urn:openveyra:file:" + hashlib.sha256(name.encode("utf-8")).hexdigest()


def properties(**values):
    return [{"name": "openveyra:" + k, "value": str(v)} for k, v in sorted(values.items())]


def java_version(raw, major):
    require(len(raw) <= MAX_RELEASE, "oversized JDK release metadata")
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as e:
        raise ValueError("invalid release metadata") from e
    versions = [line for line in lines if line.startswith("JAVA_VERSION=")]
    require(len(versions) == 1, "missing or duplicate JAVA_VERSION")
    match = re.fullmatch(r'JAVA_VERSION="([A-Za-z0-9._+\-]{1,80})"', versions[0])
    require(match is not None, "invalid JAVA_VERSION")
    version = match[1]
    require((major == 8 and re.fullmatch(r"1\.8(?:[._+\-].*)?", version)) or
            (major != 8 and re.fullmatch(fr"{major}(?:[._+\-].*)?", version)), "JDK major mismatch")
    return version


def metadata(major, platform, commit, archive_hash, version):
    return {"type": "application", "name": "OpenVeyra OpenJDK native source-build image",
            "version": version, "bom-ref": "urn:openveyra:jdk:" + archive_hash,
            "properties": properties(scope=SCOPE, major=major, platform=platform,
                                     sourceCommit=commit, nativeArchiveSha256=archive_hash)}


def inventory(archive, major, platform, commit):
    require(major in MAJORS and platform in PLATFORMS and commit == source_pin(major)[2], "invalid source pin")
    require(archive.is_file() and not archive.is_symlink(), "unsafe native archive")
    archive_hash = sha256(archive)
    total = 0
    members = 0
    root = None
    seen = set()
    components = {}
    links = {}
    release = None
    with tarfile.open(archive, mode="r|gz") as tar:
        for m in tar:
            members += 1
            require(members <= MAX_MEMBERS, "too many native archive members")
            parts = path_parts(m.name, platform)
            if root is None:
                root = parts[0]
            require(parts[0] == root, "multiple native image roots")
            key = "/".join(parts)
            canonical = key.casefold() if platform == "windows-x64" else key
            require(canonical not in seen, "duplicate native archive member")
            seen.add(canonical)
            if len(parts) == 1:
                require(m.isdir(), "invalid native image root")
                continue
            name = "/".join(parts[1:])
            if m.isdir():
                continue
            component = {"type": "file", "name": name, "bom-ref": ref(name)}
            if m.isfile():
                require(not m.issparse() and m.size >= 0, "unsupported native archive member")
                total += m.size
                require(total <= MAX_BYTES, "native image size limit exceeded")
                stream = tar.extractfile(m)
                require(stream is not None, "missing archive data")
                digest = hashlib.sha256()
                length = 0
                content = bytearray()
                while True:
                    block = stream.read(1024 * 1024)
                    if not block:
                        break
                    length += len(block)
                    digest.update(block)
                    if name == "release":
                        require(length <= MAX_RELEASE, "oversized JDK release metadata")
                        content.extend(block)
                require(length == m.size, "truncated native archive member")
                if name == "release":
                    release = bytes(content)
                component.update(hashes=[{"alg": "SHA-256", "content": digest.hexdigest()}],
                                 properties=properties(kind="regular", size=m.size))
            elif (m.issym() or m.islnk()) and platform == "linux-x64":
                target = m.linkname
                require(isinstance(target, str) and 0 < len(target) <= 1024 and
                        not target.startswith("/") and "\\" not in target and
                        not any(ord(c) < 32 or ord(c) == 127 for c in target), "unsafe link target")
                normalized = posixpath.normpath(posixpath.join(posixpath.dirname(key), target) if m.issym() else target)
                require(normalized.startswith(root + "/"), "link escapes native image")
                linked = normalized[len(root) + 1:]
                path_parts(linked, platform)
                kind = "symlink" if m.issym() else "hardlink"
                links[name] = (kind, linked)
                # A symlink has no claimed digest of target bytes. A hardlink is
                # resolved to the regular archive member after the complete scan.
                component["properties"] = properties(kind=kind, target=linked)
            else:
                raise ValueError("unsupported native archive member type")
            components[name] = component
    require(root is not None and release is not None and len(components) > 0, "native image lacks release metadata")
    for name, (kind, target) in links.items():
        require(target in components, "unresolved archive link")
        # Resolve bounded chains without allowing cycles or traversal.
        visited = {name}
        while target in links:
            require(target not in visited and len(visited) < 32, "archive link cycle")
            visited.add(target)
            target = links[target][1]
        require(target in components and "hashes" in components[target], "archive link target is not a file")
        if kind == "hardlink":
            components[name]["hashes"] = components[target]["hashes"]
    suffix = ".exe" if platform == "windows-x64" else ""
    require(all(name in components and "hashes" in components[name]
                for name in (f"bin/java{suffix}", f"bin/javac{suffix}", "release")), "native image lacks JDK executables")
    # The archive is workflow-owned. Compare digest again to detect changes
    # during streaming and bind the JSON metadata to the original artifact.
    require(sha256(archive) == archive_hash, "native archive changed during inventory")
    version = java_version(release, major)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": metadata(major, platform, commit, archive_hash, version)},
            "components": [components[k] for k in sorted(components)]}


def pairs(items):
    result = {}
    for k, v in items:
        require(k not in result, "duplicate SBOM field")
        result[k] = v
    return result


def read_properties(value):
    require(isinstance(value, list) and all(isinstance(p, dict) and set(p) == {"name", "value"} and
            isinstance(p["name"], str) and isinstance(p["value"], str) for p in value), "invalid SBOM properties")
    return pairs([(p["name"], p["value"]) for p in value])


def archive_digest(evidence, source_major, platform):
    require(evidence.is_file() and not evidence.is_symlink() and evidence.stat().st_size <= MAX_RELEASE,
            "unsafe native build evidence")
    name = f"openjdk-{source_major}-{platform}.tar.gz"
    matches = [m[1] for line in evidence.read_text(encoding="ascii").splitlines()
               if (m := re.fullmatch(r"([a-f0-9]{64}) [ *]" + re.escape(name), line))]
    require(len(matches) == 1, "missing native archive digest")
    return matches[0]


def validate(path, major, platform, commit, archive_hash):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= MAX_BOM, "unsafe native SBOM")
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)
    require(isinstance(data, dict) and data.get("bomFormat") == "CycloneDX" and data.get("specVersion") == "1.5"
            and data.get("version") == 1, "invalid native SBOM")
    component = data.get("metadata", {}).get("component", {})
    require(isinstance(component, dict) and isinstance(component.get("version"), str), "missing JDK identity")
    version = java_version(('JAVA_VERSION="' + component["version"] + '"').encode(), major)
    require(component == metadata(major, platform, commit, archive_hash, version), "native SBOM identity mismatch")
    entries = data.get("components")
    require(isinstance(entries, list) and 1 <= len(entries) <= MAX_MEMBERS, "invalid native file inventory")
    seen = {}
    canonical = set()
    for entry in entries:
        require(isinstance(entry, dict) and entry.get("type") == "file", "invalid file component")
        name = entry.get("name")
        require("/".join(path_parts(name, platform)) == name, "noncanonical native file name")
        key = name.casefold() if platform == "windows-x64" else name
        require(key not in canonical and entry.get("bom-ref") == ref(name), "duplicate or invalid native file reference")
        canonical.add(key)
        fields = read_properties(entry.get("properties"))
        kind = fields.get("openveyra:kind")
        hashes = entry.get("hashes")
        require(kind in ("regular", "hardlink", "symlink"), "unknown native component kind")
        if kind == "regular":
            require(set(fields) == {"openveyra:kind", "openveyra:size"} and re.fullmatch("[0-9]{1,10}", fields["openveyra:size"]),
                    "invalid regular file properties")
        else:
            require(platform == "linux-x64" and set(fields) == {"openveyra:kind", "openveyra:target"}, "invalid link properties")
            path_parts(fields["openveyra:target"], platform)
        if kind == "symlink":
            require(hashes is None, "symlink must not claim a target digest")
        else:
            require(isinstance(hashes, list) and len(hashes) == 1 and isinstance(hashes[0], dict)
                    and set(hashes[0]) == {"alg", "content"} and hashes[0]["alg"] == "SHA-256"
                    and isinstance(hashes[0]["content"], str) and re.fullmatch("[0-9a-f]{64}", hashes[0]["content"]),
                    "invalid native file digest")
        seen[name] = (kind, fields.get("openveyra:target"), hashes)
    suffix = ".exe" if platform == "windows-x64" else ""
    require(all(name in seen and seen[name][2] for name in ("release", f"bin/java{suffix}", f"bin/javac{suffix}")), "incomplete native SBOM")
    for name, (kind, target, hashes) in seen.items():
        if kind == "regular":
            continue
        visited = {name}
        while target in seen and seen[target][0] != "regular":
            require(target not in visited and len(visited) < 32, "invalid native link chain")
            visited.add(target)
            target = seen[target][1]
        require(target in seen and (kind != "hardlink" or hashes == seen[target][2]), "invalid native link evidence")
    return data


def generate(archive, output, major, platform, commit, evidence):
    data = inventory(archive, major, platform, commit)
    require(not output.exists() and not output.is_symlink(), "SBOM destination must be fresh")
    output.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate(output, major, platform, commit, archive_digest(evidence, major, platform))
    return data


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle", type=pathlib.Path, required=True)
    p.add_argument("--major", type=int, required=True)
    p.add_argument("--platform", choices=sorted(PLATFORMS), required=True)
    p.add_argument("--output", type=pathlib.Path, required=True)
    a = p.parse_args()
    archive, commit = verify(a.bundle, a.major, platform=a.platform)
    result = generate(archive, a.output, a.major, a.platform, commit, a.bundle / "SHA256SUMS")
    print(f"Inventoried {len(result['components'])} native JDK file/link entries; not a dependency or installer SBOM.")
