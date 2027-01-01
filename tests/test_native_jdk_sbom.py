import hashlib
import io
import json
import pathlib
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from native_jdk_sbom import inventory, generate, validate, archive_digest
from verify_source_bundle import source_pin, sha256
from native_sbom_fixture import native_archive


class NativeSbomTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.archive = self.root / "openjdk-21-linux-x64.tar.gz"
        self.archive.write_bytes(native_archive(21, "linux-x64"))
        self.pin = source_pin(21)[2]
        self.evidence = self.root / "SHA256SUMS"
        self.evidence.write_text(f"{sha256(self.archive)}  {self.archive.name}\n")
        self.out = self.root / "native.cdx.json"

    def test_real_member_hashes_roles_and_links(self):
        data = generate(self.archive, self.out, 21, "linux-x64", self.pin, self.evidence)
        self.assertEqual(data, inventory(self.archive, 21, "linux-x64", self.pin))
        entries = {c["name"]: c for c in data["components"]}
        self.assertEqual(entries["bin/java"]["hashes"][0]["content"], hashlib.sha256(b"synthetic JVM").hexdigest())
        self.assertEqual(entries["lib/test-hard.so"]["hashes"], entries["lib/test.so"]["hashes"])
        self.assertNotIn("hashes", entries["lib/test-link.so"])
        self.assertEqual(validate(self.out, 21, "linux-x64", self.pin, sha256(self.archive)), data)
        data["metadata"]["component"]["properties"][0]["value"] = "incorrect"
        self.out.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "identity"):
            validate(self.out, 21, "linux-x64", self.pin, sha256(self.archive))

    def test_path_traversal_duplicate_and_extra_root_refused(self):
        for name in ("jdk/../outside", "/absolute", "jdk/bin/java", "other/bin/java", "jdk/invalid\\file"):
            original = self.root / "source.tar"
            with tarfile.open(self.archive, "r:gz") as src, tarfile.open(original, "w") as dst:
                for member in src:
                    dst.addfile(member, src.extractfile(member) if member.isfile() else None)
                item = tarfile.TarInfo(name)
                item.size = 1
                dst.addfile(item, io.BytesIO(b"x"))
            import gzip
            unsafe = self.root / "unsafe.tar.gz"
            unsafe.write_bytes(gzip.compress(original.read_bytes()))
            with self.subTest(name=name), self.assertRaises(ValueError):
                inventory(unsafe, 21, "linux-x64", self.pin)

    def test_escape_link_rejected(self):
        import gzip
        original = self.root / "source.tar"
        with tarfile.open(self.archive, "r:gz") as src, tarfile.open(original, "w") as dst:
            for member in src:
                dst.addfile(member, src.extractfile(member) if member.isfile() else None)
            link = tarfile.TarInfo("jdk/lib/evil")
            link.type = tarfile.SYMTYPE
            link.linkname = "../../../outside"
            dst.addfile(link)
        unsafe = self.root / "unsafe.tar.gz"
        unsafe.write_bytes(gzip.compress(original.read_bytes()))
        with self.assertRaisesRegex(ValueError, "escapes"):
            inventory(unsafe, 21, "linux-x64", self.pin)

    def test_wrong_jdk_version_or_source_pin_refused(self):
        with self.assertRaisesRegex(ValueError, "major mismatch"):
            inventory(self.archive, 17, "linux-x64", source_pin(17)[2])
        with self.assertRaisesRegex(ValueError, "source pin"):
            inventory(self.archive, 21, "linux-x64", "b" * 40)

    def test_windows_cases_and_hash_mismatch(self):
        raw = self.root / "openjdk-8-windows-x64.tar.gz"
        raw.write_bytes(native_archive(8, "windows-x64"))
        result = inventory(raw, 8, "windows-x64", source_pin(8)[2])
        self.assertEqual(len(result["components"]), 4)
        self.assertTrue(any(c["name"] == "bin/java.exe" for c in result["components"]))
        self.assertEqual(result["metadata"]["component"]["version"], "1.8.0_402")
        generate(self.archive, self.out, 21, "linux-x64", self.pin, self.evidence)
        with self.assertRaisesRegex(ValueError, "identity"):
            validate(self.out, 21, "linux-x64", self.pin, "a" * 64)
        self.evidence.write_text(f"{sha256(self.archive)}  {self.archive.name}\n" * 2)
        with self.assertRaisesRegex(ValueError, "missing native archive digest"):
            archive_digest(self.evidence, 21, "linux-x64")


if __name__ == "__main__":
    unittest.main()
