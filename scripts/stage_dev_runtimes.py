#!/usr/bin/env python3
"""Stage explicitly supplied, relocatable Linux runtimes for a DEV fixture only."""
import argparse
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import zipfile

MAJORS = {8, 11, 17, 21, 25}
MODULES = {"java.base", "java.desktop", "java.instrument", "java.logging", "java.management",
           "java.naming", "java.net.http", "java.security.jgss", "java.sql", "java.xml",
           "jdk.attach", "jdk.crypto.ec", "jdk.jfr", "jdk.unsupported"}


def major(version):
    match = re.match(r"(?:1\.)?([0-9]+)(?:[._+\-]|$)", version)
    if not match:
        raise ValueError("unrecognized runtime version")
    return int(match.group(1))


def probe(binary, *args):
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError(f"missing executable: {binary.name}")
    env = dict(os.environ)
    for key in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH"):
        env.pop(key, None)
    out = subprocess.run([str(binary), *args], env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, check=True, text=True, timeout=20)
    return out.stdout


def validate_tree(root):
    """Reject nonrelocatable links, special files and non-directory roots."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("runtime source is not a directory")
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = pathlib.Path(directory) / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                target = pathlib.Path(os.readlink(path))
                if target.is_absolute() or not path.resolve(strict=True).is_relative_to(root):
                    raise ValueError(f"nonrelocatable runtime link: {path.relative_to(root)}")
            elif not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError(f"special file in runtime: {path.relative_to(root)}")
    return root


def runtime_major(root):
    output = probe(root / "bin/java", "-version")
    match = re.search(r'version\s+"([^"]+)"', output)
    if not match:
        raise ValueError("java executable did not report a version")
    return major(match.group(1))


def validate_app(root, selected):
    if runtime_major(root) != selected:
        raise ValueError(f"application JDK major does not match selected JDK {selected}")
    output = probe(root / "bin/javac", "-version")
    match = re.search(r"\bjavac\s+(\S+)", output)
    if not match or major(match.group(1)) != selected:
        raise ValueError("application javac version does not match selected JDK")


def validate_management(root):
    if runtime_major(root) < 17:
        raise ValueError("management runtime must be Java 17 or later")
    actual = {line.split("@", 1)[0] for line in probe(root / "bin/java", "--list-modules").splitlines()}
    if MODULES - actual:
        raise ValueError("management runtime missing modules: " + ", ".join(sorted(MODULES - actual)))


def validate_studio(jar):
    with zipfile.ZipFile(jar) as archive:
        entry = archive.getinfo("BOOT-INF/classes/web/console/index.html")
        if entry.is_dir() or entry.file_size == 0:
            raise ValueError("empty Studio index in enterprise JAR")


def copy_runtime(source, dest):
    shutil.copytree(source, dest, symlinks=True)
    for directory, dirs, files in os.walk(dest, followlinks=False):
        for path in (pathlib.Path(directory), *(pathlib.Path(directory) / name for name in dirs + files)):
            if not path.is_symlink():
                path.chmod(stat.S_IMODE(path.stat().st_mode) & ~0o6022)
    validate_tree(dest)


def stage(selected, app, management, install, enterprise_jar):
    if selected not in MAJORS:
        raise ValueError("unsupported selected JDK")
    app, management = validate_tree(app), validate_tree(management)
    install = install.resolve(strict=True)
    # Two physical copies are staged even if the caller supplies the same JDK as both inputs.
    for source in (app, management):
        if install.is_relative_to(source) or source.is_relative_to(install):
            raise ValueError("runtime sources must be outside the staging tree")
    validate_app(app, selected)
    validate_management(management)
    validate_studio(enterprise_jar)
    destinations = (install / "app-jdk", install / "mgmt-runtime")
    if any(p.exists() or p.is_symlink() for p in destinations):
        raise ValueError("runtime staging destinations already exist")
    try:
        copy_runtime(app, destinations[0])
        copy_runtime(management, destinations[1])
        validate_app(destinations[0], selected)
        validate_management(destinations[1])
    except Exception:
        for dest in destinations:
            if dest.is_dir() and not dest.is_symlink():
                shutil.rmtree(dest)
        raise
    print(f"DEV fixture: staged live-probed JDK {selected}, independent management runtime, and embedded Studio")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--major", type=int, required=True)
    parser.add_argument("--app", type=pathlib.Path, required=True)
    parser.add_argument("--management", type=pathlib.Path, required=True)
    parser.add_argument("--install", type=pathlib.Path, required=True)
    parser.add_argument("--enterprise-jar", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        stage(args.major, args.app, args.management, args.install, args.enterprise_jar)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile, KeyError) as exc:
        print(f"Runtime staging rejected: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
