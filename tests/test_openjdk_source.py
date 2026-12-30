"""Offline regression tests for source resolution (no upstream requests or compilation)."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SourceResolverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        runtime = self.root / "runtime"
        runtime.mkdir()
        shutil.copy(ROOT / "runtime/build-openjdk.sh", runtime)
        self.manifest = runtime / "sources.tsv"
        shutil.copy(ROOT / "runtime/sources.tsv", self.manifest)
        self.rows = [line.split("\t") for line in self.manifest.read_text().splitlines()
                     if line and not line.startswith("#")]
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        git = bin_dir / "git"
        git.write_text("""#!/usr/bin/env bash
set -eu
[[ "$1" == ls-remote && "$2" == --exit-code ]]
[[ "$3" == "$MOCK_REMOTE" && "$4" == "refs/tags/$MOCK_TAG" && "$5" == "refs/tags/$MOCK_TAG^{}" ]]
printf '%s\\trefs/tags/%s\\n' "$MOCK_TAG_SHA" "$MOCK_TAG"
if [[ -n "$MOCK_PEELED_SHA" ]]; then
  printf '%s\\trefs/tags/%s^{}\\n' "$MOCK_PEELED_SHA" "$MOCK_TAG"
fi
""")
        git.chmod(0o755)
        self.env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"])

    def invoke(self, row, *, peeled=True, mismatch=False):
        major, remote, tag, pin = row
        sha = "f" * 40 if mismatch else pin
        env = dict(self.env, MOCK_REMOTE=remote, MOCK_TAG=tag,
                   MOCK_TAG_SHA="e" * 40 if peeled else sha,
                   MOCK_PEELED_SHA=sha if peeled else "")
        return subprocess.run(["bash", str(self.root / "runtime/build-openjdk.sh"),
                               major, "resolve"], env=env, capture_output=True,
                              text=True, timeout=10)

    def test_all_pinned_ga_tags_resolve_to_exact_commit(self):
        self.assertEqual({"8", "11", "17", "21", "25"}, {row[0] for row in self.rows})
        for row in self.rows:
            with self.subTest(major=row[0]):
                for peeled in (True, False):
                    result = self.invoke(row, peeled=peeled)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertEqual(row[3], result.stdout.strip())

    def test_mismatched_upstream_commit_is_rejected(self):
        result = self.invoke(self.rows[0], mismatch=True)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("does not match", result.stderr)

    def test_untrusted_origin_and_wrong_major_tag_are_rejected(self):
        row = next(row for row in self.rows if row[0] == "21")
        for index, invalid in ((1, "https://example.invalid/jdk21u.git"),
                               (2, "jdk-25.0.1-ga"), (3, "UNPINNED")):
            with self.subTest(field=index):
                bad = list(row)
                bad[index] = invalid
                self.manifest.write_text("\t".join(bad) + "\n")
                result = self.invoke(bad)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("Invalid OpenJDK source manifest", result.stderr)


if __name__ == "__main__":
    unittest.main()
