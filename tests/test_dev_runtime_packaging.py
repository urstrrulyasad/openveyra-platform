"""Synthetic staging tests; real JDK/Studio packaging must also pass native CI."""
import os
import pathlib
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from stage_dev_runtimes import MAJORS, MODULES, major, stage, validate_tree
from fetch_dev_jdk import select_package


class StageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name)
        self.app = self.base / "app"
        self.management = self.base / "management"
        self.install = self.base / "stage"
        self.install.mkdir()
        self.jar = self.base / "enterprise.jar"
        self.fixture(self.app, 21)
        self.fixture(self.management, 21)
        with zipfile.ZipFile(self.jar, "w") as jar:
            jar.writestr("BOOT-INF/classes/web/console/index.html", "<html>test fixture</html>")

    def fixture(self, root, major):
        binary = root / "bin"
        binary.mkdir(parents=True)
        version = "1.8.0_500" if major == 8 else f"{major}.0.1"
        java = binary / "java"
        java.write_text("#!/bin/sh\nif [ \"$1\" = --list-modules ]; then\n" +
                        "printf '%s\\n' " + " ".join(sorted(MODULES)) +
                        f"\nelse\necho 'openjdk version \"{version}\"' >&2\nfi\n")
        javac = binary / "javac"
        javac.write_text(f"#!/bin/sh\necho 'javac {version}'\n")
        for path in (java, javac):
            path.chmod(0o755)

    def test_pristine_archive_metadata_is_origin_and_checksum_constrained(self):
        name = "OpenJDK21U-jdk_x64_linux_hotspot_21.0.1_1.tar.gz"
        prefix = "https://github.com/adoptium/temurin21-binaries/releases/download/test/"
        release = {"assets": [{"name": name, "browser_download_url": prefix + name},
                              {"name": name + ".sha256.txt", "browser_download_url": prefix + name + ".sha256.txt"}]}
        self.assertEqual(select_package(release, 21)[1], prefix + name + ".sha256.txt")
        with self.assertRaises(ValueError):
            select_package(release, 8)
        release["assets"][1]["browser_download_url"] = "https://untrusted.example/checksum"
        with self.assertRaises(ValueError):
            select_package(release, 21)

    def test_selected_jdk_majors(self):
        for value in MAJORS:
            version = "1.8.0_500" if value == 8 else f"{value}.0.1+2"
            self.assertEqual(major(version), value)

    def test_two_physical_runtime_trees_and_internal_relative_link(self):
        (self.app / "bin/java-link").symlink_to("java")
        stage(21, self.app, self.management, self.install, self.jar)
        self.assertTrue((self.install / "app-jdk/bin/java").is_file())
        self.assertTrue((self.install / "mgmt-runtime/bin/java").is_file())
        self.assertTrue((self.install / "app-jdk/bin/java-link").is_symlink())
        self.assertNotEqual((self.app / "bin/java").stat().st_ino,
                            (self.install / "app-jdk/bin/java").stat().st_ino)

    def test_wrong_major_and_missing_javac_rejected(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            stage(17, self.app, self.management, self.install, self.jar)
        (self.app / "bin/javac").unlink()
        with self.assertRaisesRegex(ValueError, "missing executable"):
            stage(21, self.app, self.management, self.install, self.jar)
        self.assertFalse((self.install / "app-jdk").exists())

    def test_absolute_escape_and_special_file_rejected(self):
        link = self.app / "escape"
        link.symlink_to(self.base)
        with self.assertRaisesRegex(ValueError, "nonrelocatable"):
            validate_tree(self.app)
        link.unlink()
        link.symlink_to("..")
        with self.assertRaisesRegex(ValueError, "nonrelocatable"):
            validate_tree(self.app)
        link.unlink()
        os.mkfifo(self.app / "fifo")
        with self.assertRaisesRegex(ValueError, "special file"):
            validate_tree(self.app)

    def test_missing_studio_and_management_modules_rejected(self):
        with zipfile.ZipFile(self.jar, "w") as jar:
            jar.writestr("other", "not Studio")
        with self.assertRaises(KeyError):
            stage(21, self.app, self.management, self.install, self.jar)
        with zipfile.ZipFile(self.jar, "w") as jar:
            jar.writestr("BOOT-INF/classes/web/console/index.html", "<html>test</html>")
        (self.management / "bin/java").write_text("#!/bin/sh\necho 'openjdk version \"21.0.1\"'\n")
        with self.assertRaisesRegex(ValueError, "missing modules"):
            stage(21, self.app, self.management, self.install, self.jar)
        self.assertFalse((self.install / "app-jdk").exists())


if __name__ == "__main__":
    unittest.main()
