"""Portable checks of the build engineer's retained MSI and Burn evidence."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from burn_inventory import record, verify_chain


class BurnInventoryTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.xml = self.root / "manifest.xml"
        self.msi = self.root / "embedded.msi"
        self.msi.write_bytes(b"fixture")
        (self.root / "engine.exe").write_bytes(b"detached")
        (self.root / "bundle.exe").write_bytes(b"bundle")
        bundle = "{B122DCFA-E88D-4D11-AEE9-B019726E4589}"
        product = "{6BF567AA-21B3-4BCB-BC60-7D613B7A65A3}"
        self.args = (17, "1.0.4", bundle, product)
        digest = hashlib.sha512(b"fixture").hexdigest().upper()
        self.data = f"""<BurnManifest xmlns="http://wixtoolset.org/schemas/v4/2008/Burn">
          <RelatedBundle Id="{{D4B2C9A1-5A18-4F6D-9B72-3C8C4E120017}}" Action="Upgrade"/>
          <Container Id="attached" Attached="yes"/>
          <Payload Id="single" Container="attached" Packaging="embedded" Hash="{digest}" FileSize="7"/>
          <Registration Id="{bundle}" Version="1.0.4" PerMachine="yes"/>
          <Chain><MsiPackage PerMachine="yes" Vital="yes" ProductCode="{product}" Version="1.0.4"
               UpgradeCode="{{D4B2C9A0-5A18-4F6D-9B72-3C8C4E120017}}">
              <PayloadRef Id="single"/>
          </MsiPackage></Chain>
        </BurnManifest>"""

    def check(self, data):
        self.xml.write_text(data, encoding="utf-8-sig")
        verify_chain(self.xml, self.msi, *self.args)

    def test_exact_identity_and_payload(self):
        self.check(self.data)
        self.assertIn(b"msiSha256=" + hashlib.sha256(b"fixture").hexdigest().encode(), record(self.root, *self.args))
        self.msi.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.check(self.data)

    def test_refuse_wrong_family_ambiguous_chain_or_unsafe_metadata(self):
        for before, after in [
            ("120017", "120021"), ("1.0.4", "1.0.5"), ("B122DCFA", "B122DCFB"),
            ("6BF567AA", "6BF567AB"), ("<Chain>", '<Chain DisableRollback="yes">'),
            ("</Chain>", "<ExePackage/></Chain>"), ("</Chain>", "<MsiPackage/></Chain>"),
            ("embedded", "external"), ('Attached="yes"', 'Attached="no"'),
            ("<Payload ", '<Payload DownloadUrl="other" '), ("<Payload ", "<Payload/><Payload "),
            ('Id="single"/>', 'Id="other"/>'), ('Vital="yes"', 'Vital="no"'),
            ("<BurnManifest ", "<!DOCTYPE a><BurnManifest "), ("</Chain>", "")
        ]:
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                self.check(self.data.replace(before, after))

    def test_reject_over_limit(self):
        with self.assertRaises(ValueError):
            self.check(self.data + " " * (1024 * 1024))


if __name__ == "__main__":
    unittest.main()
