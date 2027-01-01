import json
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from collect_native_package import collect
from native_sbom_fixture import native_archive
from stage_community_release import PLATFORMS, stage
from verify_source_bundle import MAJORS, sha256, source_pin
from verify_staged_community_release import verify

CANDIDATE = "0.1.0-rc.1"
COMMIT = "a" * 40


class ReleaseMatrixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        self.output = self.root / "release"
        license_path = self.root / "LICENSE"
        license_path.write_text("synthetic platform notice")
        for platform, layout in PLATFORMS.items():
            for major in sorted(MAJORS):
                with tempfile.TemporaryDirectory(dir=self.root) as temp:
                    root = pathlib.Path(temp)
                    app, mgmt, installers = root / "app", root / "mgmt", root / "installers"
                    self.bundle(app, major, platform)
                    self.bundle(mgmt, 21, platform)
                    installers.mkdir()
                    for extension in layout[1]:
                        (installers / (f"openveyra-{major}_0.1.0-0rc1_amd64.deb" if extension == "deb" else
                                       f"DEV-BUNDLED-NOT-FOR-RELEASE-openveyra-0.1.1-jdk{major}-windows-x64.{extension}")).write_bytes(
                            f"synthetic {platform} jdk{major} {extension}".encode())
                    collect(major, platform, app, mgmt, installers,
                            self.inputs / layout[0].format(major=major), COMMIT, license_path,
                            CANDIDATE)

    @staticmethod
    def bundle(path, major, platform):
        path.mkdir()
        remote, tag, commit = source_pin(major)
        files = {f"openjdk-{major}-{platform}.tar.gz": native_archive(major, platform),
                 f"openjdk-{major}-source.tar.gz": b"synthetic source",
                 "UPSTREAM-LICENSE": b"synthetic upstream license",
                 "provenance.txt": f"major={major}\nrepository={remote}\ntag={tag}\ncommit={commit}\nplatform={platform}\n".encode(),
                 "java-version.txt": b"synthetic JVM", "javac-version.txt": b"synthetic compiler",
                 "smoke.txt": f"OpenJDK smoke passed: {major}\n".encode()}
        for name, raw in files.items():
            (path / name).write_bytes(raw)
        (path / "SHA256SUMS").write_text("".join(f"{sha256(path / name)}  {name}\n" for name in sorted(files)))

    def manifest(self, platform, major):
        root = self.inputs / PLATFORMS[platform][0].format(major=major)
        return root / f"manifest-jdk{major}{'-windows' if platform == 'windows-x64' else ''}.json"

    def run_stage(self):
        stage(self.inputs, self.output, CANDIDATE, COMMIT)

    def test_complete_matrix_unique_asset_names_source_roles_and_checksums(self):
        self.run_stage()
        self.assertEqual(len(list(self.output.glob("*.deb"))), 5)
        self.assertEqual(len(list(self.output.glob("*.msi"))), 5)
        self.assertEqual(len(list(self.output.glob("*.exe"))), 5)
        self.assertEqual(len(list(self.output.glob("*.cdx.json"))), 20)
        manifests = list(self.output.glob("manifest-*.json"))
        self.assertEqual(len(manifests), 10)
        all_content = {}
        for path in manifests:
            data = json.loads(path.read_text())
            self.assertEqual(data["candidate"], CANDIDATE)
            self.assertEqual(data["packageVersion"], "0.1.0-0rc1" if data["platform"] == "linux-x64" else "0.1.1")
            self.assertEqual({s["role"] for s in data["sources"]}, {"application", "management"})
            self.assertTrue(all(s["archive"] in data["files"] for s in data["sources"]))
            for name, digest in data["files"].items():
                if name in all_content:
                    self.assertTrue(name.startswith("openjdk-") and name.endswith(".tar.gz"))
                    self.assertEqual(all_content[name], digest)
                all_content[name] = digest
                self.assertEqual(sha256(self.output / name), digest)
        self.assertEqual(len(list(self.output.glob("openjdk-*-source-*.tar.gz"))),5)
        recorded = (self.output / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(recorded), len(list(self.output.iterdir())) - 1)
        for line in recorded:
            digest, name = line.split("  ", 1)
            self.assertEqual(sha256(self.output / name), digest)

    def rewrite_checksums(self):
        (self.output / "SHA256SUMS").write_text("".join(
            f"{sha256(p)}  {p.name}\n" for p in sorted(self.output.iterdir()) if p.name != "SHA256SUMS"))

    def test_downloaded_stage_verifies_complete_matrix(self):
        self.run_stage()
        verify(self.output, CANDIDATE, COMMIT)

    def test_downloaded_stage_refuses_unlisted_and_unreferenced_assets(self):
        self.run_stage()
        (self.output / "extra.txt").write_text("unexpected")
        with self.assertRaisesRegex(ValueError, "inventory"):
            verify(self.output, CANDIDATE, COMMIT)
        self.rewrite_checksums()
        with self.assertRaisesRegex(ValueError, "unreferenced"):
            verify(self.output, CANDIDATE, COMMIT)

    def test_downloaded_stage_refuses_tampering_and_duplicate_checksum(self):
        self.run_stage()
        checksum = self.output / "SHA256SUMS"
        original = checksum.read_text()
        checksum.write_text(original + original.splitlines()[0] + "\n")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify(self.output, CANDIDATE, COMMIT)
        checksum.write_text(original)
        next(self.output.glob("*.msi")).write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum"):
            verify(self.output, CANDIDATE, COMMIT)

    def test_downloaded_stage_refuses_wrong_revision_even_with_recalculated_hashes(self):
        self.run_stage()
        manifest = self.output / "manifest-jdk8-windows-x64.json"
        data = json.loads(manifest.read_text())
        data["platformCommit"] = "b" * 40
        manifest.write_text(json.dumps(data))
        self.rewrite_checksums()
        with self.assertRaisesRegex(ValueError, "identity"):
            verify(self.output, CANDIDATE, COMMIT)

    def test_downloaded_stage_refuses_missing_manifest_even_with_recalculated_hashes(self):
        self.run_stage()
        (self.output / "manifest-jdk25-linux-amd64.json").unlink()
        self.rewrite_checksums()
        with self.assertRaisesRegex(ValueError, "missing"):
            verify(self.output, CANDIDATE, COMMIT)

    def test_wrong_native_sbom_pin_refused_even_with_recomputed_hashes(self):
        self.run_stage()
        manifest = self.output / "manifest-jdk8-windows-x64.json"
        data = json.loads(manifest.read_text())
        sbom = self.output / data["sources"][0]["nativeSbom"]
        doc = json.loads(sbom.read_text())
        for field in doc["metadata"]["component"]["properties"]:
            if field["name"] == "openveyra:sourceCommit":
                field["value"] = "b" * 40
        sbom.write_text(json.dumps(doc))
        data["files"][sbom.name] = sha256(sbom)
        manifest.write_text(json.dumps(data))
        self.rewrite_checksums()
        with self.assertRaisesRegex(ValueError, "native SBOM identity"):
            verify(self.output, CANDIDATE, COMMIT)

    def test_missing_windows_bundle_refuses_entire_release(self):
        shutil.rmtree(self.inputs / PLATFORMS["windows-x64"][0].format(major=25))
        with self.assertRaisesRegex(ValueError, "matrix"):
            self.run_stage()
        self.assertFalse(self.output.exists())

    def test_tampered_installer_refuses_entire_release(self):
        manifest = self.manifest("windows-x64", 11)
        installer = json.loads(manifest.read_text())["installers"][0]["name"]
        (manifest.parent / installer).write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.run_stage()
        self.assertFalse(self.output.exists())

    def test_stale_platform_commit_and_source_pin_rejected(self):
        manifest = self.manifest("linux-x64", 17)
        data = json.loads(manifest.read_text())
        data["platformCommit"] = "b" * 40
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "identity"):
            self.run_stage()
        data["platformCommit"] = COMMIT
        data["managementSourceCommit"] = "b" * 40
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "source pin"):
            self.run_stage()
        self.assertFalse(self.output.exists())

    def test_extra_file_and_alias_rejected(self):
        manifest = self.manifest("linux-x64", 21)
        extra = manifest.parent / "unexpected.txt"
        extra.write_text("not part of manifest")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.run_stage()
        extra.unlink()
        data = json.loads(manifest.read_text())
        data["sources"][1]["archive"] = data["sources"][0]["archive"]
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "aliased"):
            self.run_stage()
        self.assertFalse(self.output.exists())

    def test_manifest_path_traversal_and_duplicate_keys_rejected(self):
        manifest = self.manifest("windows-x64", 8)
        original = manifest.read_text()
        data = json.loads(original)
        data["files"]["../unsafe"] = "a" * 64
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.run_stage()
        manifest.write_text(original.replace('"edition": "Community",', '"edition": "Community", "edition": "Community",', 1))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.run_stage()
        self.assertFalse(self.output.exists())

if __name__ == "__main__":
    unittest.main()
