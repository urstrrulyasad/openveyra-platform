import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_upstream_jdks import check_pin, load_pins, parse_tags, tag_version, write_proposal

A, B, C = "a"*40, "b"*40, "c"*40


def ref(tag, sha, peeled=False):
    return f"{sha}\trefs/tags/{tag}" + ("^{}" if peeled else "") + "\n"


class UpstreamTests(unittest.TestCase):
    def test_ga_numeric_versions(self):
        self.assertGreater(tag_version(8, "jdk8u510-ga"), tag_version(8, "jdk8u99-ga"))
        self.assertGreater(tag_version(21, "jdk-21.0.10-ga"), tag_version(21, "jdk-21.0.9-ga"))
        self.assertEqual(tag_version(21, "jdk-21-ga"), tag_version(21, "jdk-21.0.0-ga"))
        for tag in ("jdk-21.0.12+7", "jdk-21.0.12-ea", "jdk-22.0.2-ga"):
            self.assertIsNone(tag_version(21, tag))

    def test_annotated_tag_and_newer(self):
        current = "jdk-21.0.9-ga"
        latest = "jdk-21.0.10-ga"
        output = ref(current, A) + ref(latest, B) + ref(latest, C, True)
        result = check_pin(21, ("repo", current, A), output)
        self.assertEqual((result["status"], result["latestCommit"]), ("UPDATE_AVAILABLE", C))

    def test_moved_or_missing_pin_fails_closed(self):
        for response in (ref("jdk8u514-ga", B), ref("jdk8u515-ga", A), ""):
            with self.assertRaises(ValueError):
                check_pin(8, ("repo", "jdk8u514-ga", A), response)

    def test_no_downgrade(self):
        result = check_pin(8, ("repo", "jdk8u514-ga", A), ref("jdk8u514-ga", A) + ref("jdk8u99-ga", B))
        self.assertEqual(result["status"], "CURRENT")

    def test_ambiguous_alias_and_bad_refs_rejected(self):
        with self.assertRaises(ValueError):
            check_pin(21, ("repo", "jdk-21.0.9-ga", A),
                      ref("jdk-21.0.9-ga", A) + ref("jdk-21.0.10-ga", B) + ref("jdk-21.0.10.0-ga", C))
        for output in (ref("jdk8u515-ga", A, True), ref("jdk8u515-ga", "notsha"), ref("jdk8u515-ga", A)+ref("jdk8u515-ga", B)):
            with self.assertRaises(ValueError):
                parse_tags(8, output)

    def test_dual_pin_proposal_no_checkout_mutation(self):
        pins = load_pins(ROOT)
        files = [ROOT / "runtime/sources.tsv", ROOT / "build/config/jdk-versions.yaml"]
        before = [f.read_bytes() for f in files]
        checks = [check_pin(m, pin, ref(pin[1], pin[2]) + (ref("jdk8u999-ga", C) if m == 8 else "")) for m,pin in pins.items()]
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d)
            write_proposal(ROOT, out, checks)
            for f in files:
                proposed = (out / f.relative_to(ROOT)).read_text()
                self.assertIn("jdk8u999-ga", proposed)
                self.assertIn(C, proposed)
            self.assertIn("securityUpdate: 8u999-ga", (out / "build/config/jdk-versions.yaml").read_text())
        self.assertEqual(before, [f.read_bytes() for f in files])


if __name__ == "__main__":
    unittest.main()
