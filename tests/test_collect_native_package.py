import json
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from collect_native_package import collect
from native_sbom_fixture import native_archive
from verify_source_bundle import sha256, source_pin


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.temp = self.root / "runner-temp"
        self.temp.mkdir()
        self.project = self.root / "project"
        self.project.mkdir()
        self.license = self.project / "LICENSE"
        self.license.write_text("synthetic platform notice")
        self.output = self.project / "candidate"
        self.installers = self.project / "target/dist"
        self.installers.mkdir(parents=True)
        self.app = self.temp / "application"
        self.mgmt = self.temp / "management"

    def bundle(self, path, major, platform):
        path.mkdir()
        remote, tag, pin = source_pin(major)
        files = {f"openjdk-{major}-{platform}.tar.gz": native_archive(major, platform),
                 f"openjdk-{major}-source.tar.gz": b"synthetic source",
                 "UPSTREAM-LICENSE": b"synthetic upstream license",
                 "provenance.txt": f"major={major}\nrepository={remote}\ntag={tag}\ncommit={pin}\nplatform={platform}\n".encode(),
                 "java-version.txt": b"synthetic JVM", "javac-version.txt": b"synthetic compiler",
                 "smoke.txt": f"OpenJDK smoke passed: {major}\n".encode()}
        for name, raw in files.items():
            (path / name).write_bytes(raw)
        (path / "SHA256SUMS").write_text("".join(f"{sha256(path / name)}  {name}\n" for name in sorted(files)))

    def prepare(self, platform):
        self.bundle(self.app, 8, platform)
        self.bundle(self.mgmt, 21, platform)
        # Model root Maven clean. Verified source evidence must survive.
        shutil.rmtree(self.project / "target")
        self.installers.mkdir(parents=True)
        for suffix in (("msi", "exe") if platform == "windows-x64" else ("deb",)):
            name = ("openveyra-8_0.1.0-0rc1_amd64.deb" if suffix == "deb" else
                    f"DEV-BUNDLED-NOT-FOR-RELEASE-openveyra-0.1.1-jdk8-windows-x64.{suffix}")
            (self.installers / name).write_bytes(suffix.encode())

    def run_collect(self, platform):
        return collect(8, platform, self.app, self.mgmt, self.installers, self.output,
                       "a" * 40, self.license, "0.1.0-rc.1")

    def test_windows_both_formats_and_both_source_roles_survive_clean(self):
        self.prepare("windows-x64")
        data = self.run_collect("windows-x64")
        self.assertEqual(len(data["installers"]), 2)
        self.assertEqual(data["managementSourceCommit"], source_pin(21)[2])
        for source in data["sources"]:
            sbom = json.loads((self.output / source["nativeSbom"]).read_text())
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertEqual(len(sbom["components"]), 4)
        self.assertEqual({s["role"] for s in data["sources"]}, {"application", "management"})
        self.assertEqual(data, json.loads((self.output / "manifest-jdk8-windows.json").read_text()))
        self.assertEqual(set(data["files"]), {p.name for p in self.output.iterdir()} - {"manifest-jdk8-windows.json"})
        for name, digest in data["files"].items():
            self.assertEqual(sha256(self.output / name), digest)

    def test_linux_candidate_contains_management_source_and_flat_unique_names(self):
        self.prepare("linux-x64")
        data = self.run_collect("linux-x64")
        self.assertEqual(data["installer"], "openveyra-community-0.1.0-rc.1-jdk8-linux-amd64.deb")
        self.assertTrue((self.output / "management-openjdk-21-for-jdk8-source.tar.gz").is_file())
        self.assertEqual(data["installerSha256"], sha256(self.output / data["installer"]))

    def test_wrong_native_version_name_refused(self):
        self.prepare("linux-x64")
        package = next(self.installers.glob("*.deb"))
        package.rename(self.installers / "openveyra-8_0.1.0_amd64.deb")
        with self.assertRaisesRegex(ValueError, "version/name mismatch"):
            self.run_collect("linux-x64")

    def test_tampered_management_archive_is_refused(self):
        self.prepare("windows-x64")
        (self.mgmt / "openjdk-21-source.tar.gz").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.run_collect("windows-x64")
        self.assertFalse(self.output.exists())

    def test_missing_or_ambiguous_installer_refused(self):
        self.prepare("windows-x64")
        (self.installers / "DEV-BUNDLED-NOT-FOR-RELEASE-second.exe").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.run_collect("windows-x64")
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
