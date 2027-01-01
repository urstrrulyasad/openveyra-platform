import pathlib
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
from candidate_package_version import versions


class PackageVersionTest(unittest.TestCase):
    def test_rcs_have_distinct_ordered_native_versions(self):
        self.assertEqual(versions("0.1.0-rc.3", "0.1.0"), {"deb": "0.1.0-0rc3", "msi": "0.1.3"})
        sequence = ["0.1.0-rc.1", "0.1.0-rc.9", "0.1.0-rc.10", "0.1.0-rc.998", "0.1.1-rc.1", "0.2.0-rc.1"]
        values = [tuple(map(int, versions(v)["msi"].split("."))) for v in sequence]
        self.assertEqual(values, sorted(set(values)))
        if shutil.which("dpkg"):
            debs = ["0.1.0"] + [versions(v)["deb"] for v in sequence]
            for a, b in zip(debs, debs[1:]):
                subprocess.run(["dpkg", "--compare-versions", a, "lt", b], check=True)
            subprocess.run(["dpkg", "--compare-versions", versions("0.1.0-rc.998")["deb"], "lt", "0.1.0-1"], check=True)

    def test_malformed_and_out_of_range_rejected(self):
        for value in ("0.1.0-rc.0", "0.1.0-rc.01", "0.1.0-rc.999", "0.1.0-rc.1000", "256.1.0-rc.1",
                      "1.256.0-rc.1", "1.1.65-rc.1", "0.1.0-rc.1\n", "0.1.0", "../0.1.0-rc.1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                versions(value)
        with self.assertRaises(ValueError):
            versions("0.2.0-rc.1", "0.1.0")

if __name__ == "__main__":
    unittest.main()
