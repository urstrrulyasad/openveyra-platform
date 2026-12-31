import io
import pathlib
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from verify_source_bundle import verify, extract, sha256, source_pin


class SourceBundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.bundle = self.root / "artifact"
        self.bundle.mkdir()
        remote, tag, pin = source_pin(21)
        self.binary = self.bundle / "openjdk-21-linux-x64.tar.gz"
        with tarfile.open(self.binary, "w:gz") as tar:
            for name in ("jdk/bin/java", "jdk/bin/javac"):
                info = tarfile.TarInfo(name)
                raw = b"synthetic test only"
                info.size, info.mode = len(raw), 0o755
                tar.addfile(info, io.BytesIO(raw))
        files = {"openjdk-21-source.tar.gz": "synthetic source only",
                 "UPSTREAM-LICENSE": "test license",
                 "java-version.txt": "21 test", "javac-version.txt": "21 test",
                 "provenance.txt": f"major=21\nrepository={remote}\ntag={tag}\ncommit={pin}\n",
                 "smoke.txt": "OpenJDK smoke passed: 21\n"}
        for name, content in files.items():
            (self.bundle / name).write_text(content)
        self.update_hashes()

    def update_hashes(self):
        files = sorted(f for f in self.bundle.iterdir() if f.name != "SHA256SUMS")
        (self.bundle / "SHA256SUMS").write_text("".join(f"{sha256(f)}  {f.name}\n" for f in files))

    def test_checked_archive_staged(self):
        dest = self.root / "jdk"
        extract(self.bundle, 21, dest)
        self.assertTrue((dest / "bin/javac").is_file())

    def test_tampered_bundle_rejected(self):
        (self.bundle / "smoke.txt").write_text("tampered")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            verify(self.bundle, 21)

    def test_resigned_hashes_do_not_override_pinned_commit(self):
        p = self.bundle / "provenance.txt"
        p.write_text(p.read_text().replace(source_pin(21)[2], "a" * 40))
        self.update_hashes()
        with self.assertRaisesRegex(ValueError, "source pin"):
            verify(self.bundle, 21)

    def test_traversal_checksum_member_rejected(self):
        (self.bundle / "SHA256SUMS").write_text("a" * 64 + "  ../outside\n")
        with self.assertRaisesRegex(ValueError, "invalid checksum"):
            verify(self.bundle, 21)

    def test_traversal_archive_rejected(self):
        with tarfile.open(self.binary, "w:gz") as tar:
            info = tarfile.TarInfo("../outside")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        self.update_hashes()
        with self.assertRaises(tarfile.FilterError):
            extract(self.bundle, 21, self.root / "jdk")
        self.assertFalse((self.root / "outside").exists())

    def windows_bundle(self, extra=None):
        self.binary.unlink()
        self.binary = self.bundle / "openjdk-21-windows-x64.tar.gz"
        with tarfile.open(self.binary, "w:gz") as tar:
            for name in ("jdk/bin/java.exe", "jdk/bin/javac.exe"):
                info = tarfile.TarInfo(name)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
            if extra is not None:
                tar.addfile(extra, io.BytesIO(b"x" * extra.size))
        p = self.bundle / "provenance.txt"
        p.write_text(p.read_text().split("platform=")[0] + "platform=windows-x64\n")
        self.update_hashes()

    def test_windows_binary_stages_only_for_matching_platform(self):
        self.windows_bundle()
        dest = self.root / "win-jdk"
        extract(self.bundle, 21, dest, platform="windows-x64")
        self.assertTrue((dest / "bin/java.exe").is_file())
        with self.assertRaises(ValueError):
            verify(self.bundle, 21, platform="linux-x64")

    def test_windows_platform_mismatch_rejected_even_with_valid_hashes(self):
        self.windows_bundle()
        p = self.bundle / "provenance.txt"
        p.write_text(p.read_text().replace("platform=windows-x64", "platform=linux-x64"))
        self.update_hashes()
        with self.assertRaisesRegex(ValueError, "platform mismatch"):
            verify(self.bundle, 21, platform="windows-x64")

    def test_windows_path_alias_and_link_rejected(self):
        for name in ("jdk/bin/JAVA.EXE", "jdk/bin/../outside", "jdk/bin/a:stream", "jdk/bin/NUL.txt", "jdk/bin/bad.", "jdk/bin/x\\escape"):
            with self.subTest(name=name):
                info = tarfile.TarInfo(name)
                info.size = 1
                self.windows_bundle(info)
                with self.assertRaisesRegex(ValueError, "Windows archive"):
                    extract(self.bundle, 21, self.root / "win-jdk", platform="windows-x64")
        info = tarfile.TarInfo("jdk/bin/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../out"
        self.windows_bundle(info)
        with self.assertRaisesRegex(ValueError, "Windows archive"):
            extract(self.bundle, 21, self.root / "win-jdk", platform="windows-x64")


if __name__ == "__main__":
    unittest.main()
