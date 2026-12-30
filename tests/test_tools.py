import pathlib, tempfile, unittest, zipfile, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
from veyra import inventory,scan,diagnose
class ToolTests(unittest.TestCase):
    def test_inventory_and_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            jar=pathlib.Path(tmp)/"sample.jar"
            with zipfile.ZipFile(jar,"w") as z:z.writestr("META-INF/maven/example/lib/pom.properties","groupId=example\nartifactId=lib\nversion=1.0")
            sbom=inventory([jar])
            self.assertEqual(sbom["components"][0]["purl"],"pkg:maven/example/lib@1.0")
            package={"ecosystem":"Maven","name":"example:lib"}
            advisories=[{"id":"TEST-1","affected":[{"package":package,"versions":["1.0"]}]},{"id":"TEST-2","affected":[{"package":package,"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}]
            result=scan(sbom,advisories)
            self.assertEqual(len(result["matched"]),1);self.assertEqual(len(result["requiresReview"]),1)
    def test_unknown_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            jar=pathlib.Path(tmp)/"unknown.jar"
            with zipfile.ZipFile(jar,"w") as z:z.writestr("data.txt","x")
            self.assertEqual(inventory([jar])["components"][0]["type"],"file")
    def test_diagnostics(self):
        d={"instances":[{"latest":{"instanceId":"demo","heapUsedBytes":90,"heapMaxBytes":100},"history":[{"uptimeMs":100,"gcCollectionTimeMs":0},{"uptimeMs":20100,"gcCollectionTimeMs":3000}]}]}
        self.assertEqual({x["signal"] for x in diagnose(d)["findings"]},{"heap_pressure","high_collection_time"})
        self.assertEqual(diagnose({"instances":[]})["findings"],[])
    def test_withdrawn(self):
        sbom={"components":[{"group":"example","name":"lib","version":"1"}]}
        a={"id":"old","withdrawn":"2026-01-01","affected":[{"package":{"ecosystem":"Maven","name":"example:lib"},"versions":["1"]}]}
        self.assertEqual(scan(sbom,[a])["matched"],[])
if __name__=="__main__":unittest.main()
