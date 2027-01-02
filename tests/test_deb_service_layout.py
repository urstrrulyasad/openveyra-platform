"""Inspect generated DEB control scripts and unit files without installing anything."""
import hashlib
import json
import sys
import pathlib
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def copy_registry(root):
    registry = root / "build/config/jdk-versions.yaml"
    registry.parent.mkdir(parents=True)
    shutil.copy2(ROOT / "build/config/jdk-versions.yaml", registry)
    validator = root / "scripts/validate_build_registry.py"
    validator.parent.mkdir()
    shutil.copy2(ROOT / "scripts/validate_build_registry.py", validator)
    for path in (ROOT / "build/patches").iterdir():
        if path.is_dir():
            (root / "build/patches" / path.name).mkdir(parents=True)
    return validator, registry


class CoexistenceRegistryTest(unittest.TestCase):
    def test_resolve_and_reserve_ports(self):
        validator = ROOT / "scripts/validate_build_registry.py"
        for major, port in ((8, 18088), (11, 18011), (17, 18017), (21, 18021), (25, 18025)):
            cmd = [sys.executable, str(validator), "--jdk-version", str(major)]
            config = json.loads(subprocess.check_output(cmd))
            self.assertEqual(int(config["defaultPort"]), port)
            for requested in ("", str(port), "01234"):
                resolved = subprocess.check_output(cmd + ["--deb-port=" + requested], text=True)
                self.assertEqual(resolved.strip(), str(int(requested or port)))
            for invalid in ("0", "65536", "-1", "x", "18021" if major != 21 else "18017"):
                result = subprocess.run(cmd + ["--deb-port=" + invalid], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_reject_ambiguous_installer_identities(self):
        with tempfile.TemporaryDirectory() as tmp:
            validator, registry = copy_registry(pathlib.Path(tmp))
            original = registry.read_text()
            cmd = [sys.executable, str(validator), "--jdk-version", "17", "--deb-port="]
            self.assertEqual(subprocess.check_output(cmd).strip(), b"18017")
            for old, new in (("18017", "18021"), ("18017", "00008"), ("18017", "65536"),
                             ("D4B2C9A0-5A18-4F6D-9B72-3C8C4E120017", "d4b2c9a0-5a18-4f6d-9b72-3c8c4e120021"),
                             ("3C8C4E120017", "3C8C4E120019"),
                             ("D4B2C9A0-", "D4B2C9A1-")):
                registry.write_text(original.replace(old, new, 1))
                result = subprocess.run(cmd, capture_output=True)
                self.assertEqual(result.returncode, 1, new)
                self.assertEqual(result.stdout, b"")


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("cc"), "dpkg-deb and C compiler required")
class ServiceLayoutTest(unittest.TestCase):
    def test_major_specific_unit_and_maintainer_scripts(self):
        with tempfile.TemporaryDirectory() as path:
            root = pathlib.Path(path)
            copy_registry(root)
            builder = root / "packaging/linux/build-deb.sh"
            builder.parent.mkdir(parents=True)
            shutil.copy2(ROOT / "packaging/linux/build-deb.sh", builder)
            shutil.copytree(ROOT / "packaging/sandbox", root / "packaging/sandbox")
            for name in ("collector", "enterprise", "cli", "security-core", "shield-core", "ai-gateway", "agent-flow", "agent"):
                target = root / name / "target"
                target.mkdir(parents=True)
                (target / f"openveyra-{name}-fixture.jar").write_bytes(b"synthetic, not executable")
            alternatives = root / "alternatives"
            for path in ("etc/alternatives", "var/lib/dpkg/alternatives", "var/log", "usr/bin"):
                (alternatives / path).mkdir(parents=True)
            def select(*args):
                subprocess.run(["update-alternatives", "--root", str(alternatives), *args],
                               check=True, capture_output=True)
            def assert_pair(major):
                for tool in ("java", "javac"):
                    choice = alternatives / f"etc/alternatives/openveyra-{tool}"
                    self.assertEqual(str(choice.readlink()), f"/opt/openveyra/jdk-{major}/app-jdk/bin/{tool}")
                    self.assertFalse((alternatives / "usr/bin" / tool).exists())
            for major, port, version in ((8, 18088, "0.1.0"), (17, 18017, "0.1.0-0rc2"), (21, 18021, "0.1.0")):
                subprocess.run(["bash", str(builder), version, str(major), str(port) if major == 21 else "",
                                str(root / "agent/target/openveyra-agent-fixture.jar")], check=True, capture_output=True)
                package = root / f"target/installers/openveyra-{major}_{version}_amd64.deb"
                dest = root / f"extract-{major}"
                subprocess.run(["dpkg-deb", "-R", str(package), str(dest)], check=True, capture_output=True)
                actual = subprocess.check_output(["dpkg-deb", "-f", str(package), "Version"], text=True).strip()
                self.assertEqual(actual, version)
                expected_hash = hashlib.sha256(b"synthetic, not executable").hexdigest()
                self.assertEqual(expected_hash, subprocess.check_output(
                    ["dpkg-deb", "-f", str(package), "X-OpenVeyra-Collector-SHA256"], text=True).strip())
                self.assertIn(f"packageVersion={version}", (dest / f"opt/openveyra/jdk-{major}/openveyra-runtime.properties").read_text())
                launcher = (dest / f"usr/local/bin/openveyra-{major}").read_text()
                self.assertIn(f'-Dopenveyra.port="{port}"', launcher)
                unit = (dest / f"lib/systemd/system/openveyra-{major}.service").read_text()
                for expected in (f"User=openveyra-{major}", f"Group=openveyra-{major}", f"OPENVEYRA_PORT={port}",
                                 f"ReadWritePaths=/var/lib/openveyra/jdk-{major}", f"EnvironmentFile=/etc/openveyra/jdk-{major}.env",
                                 "NoNewPrivileges=true", "UMask=0077"):
                    self.assertIn(expected, unit)
                for script in ("postinst", "prerm", "postrm"):
                    f = dest / "DEBIAN" / script
                    subprocess.run(["bash", "-n", str(f)], check=True)
                    self.assertTrue(f.stat().st_mode & 0o111)
                binary_dir = dest / f"opt/openveyra/jdk-{major}/bin"
                for binary in ("openveyra-linux-isolate", "openveyra-seccomp-filter"):
                    self.assertTrue((binary_dir / binary).stat().st_mode & 0o111)
                self.assertIn("Suggests: bubblewrap (>= 0.8)", (dest / "DEBIAN/control").read_text())
                postinst = (dest / "DEBIAN/postinst").read_text()
                self.assertIn(f'useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "openveyra-{major}"', postinst)
                self.assertNotIn("chown -R", postinst)
                self.assertNotIn("systemctl start", postinst)
                self.assertIn(f'ENV_FILE="/etc/openveyra/jdk-{major}.env"', postinst)
                self.assertIn("od -An -N32 -tx1 /dev/urandom", postinst)
                self.assertIn('ln -T -- "$tmp" "$ENV_FILE"', postinst)
                self.assertIn('0:600:1', postinst)
                self.assertIn("Environment=OPENVEYRA_BANKING_MODE=true", unit)
                prerm = (dest / "DEBIAN/prerm").read_text()
                self.assertIn(f'systemctl stop "openveyra-{major}.service"', prerm)
                self.assertIn('case "$1" in', prerm)
                # Exercise the generated commands without invoking service or user management.
                args = postinst.split("update-alternatives ", 1)[1].replace("\\\n", " ").splitlines()[0]
                bin_dir = alternatives / f"opt/openveyra/jdk-{major}/app-jdk/bin"
                bin_dir.mkdir(parents=True)
                for name in ("java", "javac"):
                    (bin_dir / name).touch(mode=0o755)
                select(*shlex.split(args))
                assert_pair(major)
                self.assertNotIn("rm -rf", (dest / "DEBIAN/postrm").read_text())

            select("--set", "openveyra-java", "/opt/openveyra/jdk-17/app-jdk/bin/java")
            select(*shlex.split(args))
            assert_pair(17)
            remove = (root / "extract-17/DEBIAN/prerm").read_text().split("update-alternatives ")[1]
            select(*shlex.split(remove.splitlines()[0]))
            assert_pair(21)


if __name__ == "__main__":
    unittest.main()
