"""Inspect generated DEB control scripts and unit files without installing anything."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("cc"), "dpkg-deb and C compiler required")
class ServiceLayoutTest(unittest.TestCase):
    def test_major_specific_unit_and_maintainer_scripts(self):
        with tempfile.TemporaryDirectory() as path:
            root = pathlib.Path(path)
            builder = root / "packaging/linux/build-deb.sh"
            builder.parent.mkdir(parents=True)
            shutil.copy2(ROOT / "packaging/linux/build-deb.sh", builder)
            shutil.copytree(ROOT / "packaging/sandbox", root / "packaging/sandbox")
            for name in ("collector", "enterprise", "cli", "security-core", "shield-core", "ai-gateway", "agent-flow", "agent"):
                target = root / name / "target"
                target.mkdir(parents=True)
                (target / f"openveyra-{name}-fixture.jar").write_bytes(b"synthetic, not executable")
            for major, port, version in ((17, 18017, "0.1.0-0rc2"), (21, 18021, "0.1.0")):
                subprocess.run(["bash", str(builder), version, str(major), str(port),
                                str(root / "agent/target/openveyra-agent-fixture.jar")], check=True, capture_output=True)
                package = root / f"target/installers/openveyra-{major}_{version}_amd64.deb"
                dest = root / f"extract-{major}"
                subprocess.run(["dpkg-deb", "-R", str(package), str(dest)], check=True, capture_output=True)
                actual = subprocess.check_output(["dpkg-deb", "-f", str(package), "Version"], text=True).strip()
                self.assertEqual(actual, version)
                self.assertIn(f"packageVersion={version}", (dest / f"opt/openveyra/jdk-{major}/openveyra-runtime.properties").read_text())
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
                self.assertNotIn("rm -rf", (dest / "DEBIAN/postrm").read_text())


if __name__ == "__main__":
    unittest.main()
