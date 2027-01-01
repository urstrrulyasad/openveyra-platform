import datetime,hashlib,json,os,pathlib,subprocess,sys,tempfile,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from advisory_workflow import cache_update, runtime_inventory, reviewed_scan
class Tests(unittest.TestCase):
    def test_cache(self):
        with tempfile.TemporaryDirectory() as t:
            source=pathlib.Path(t)/"source.json";target=pathlib.Path(t)/"cache.json";source.write_text("[]")
            digest=hashlib.sha256(source.read_bytes()).hexdigest()
            self.assertEqual(cache_update(source,target,digest)["advisoryCount"],0)
            source.write_text("[{}]")
            with self.assertRaises(ValueError):cache_update(source,target,digest)
            self.assertEqual(target.read_text(),"[]")
    def test_reviews_expire(self):
        bom={"components":[{"group":"example","name":"lib","version":"1"}]}
        advisory=[{"id":"OSV-fixture","affected":[{"package":{"name":"example:lib","ecosystem":"Maven"},"versions":["1"]}]}]
        review={"advisory":"OSV-fixture","component":"example:lib","version":"1","decision":"false_positive","reason":"synthetic operator decision","expires":"2027-01-01"}
        self.assertEqual(len(reviewed_scan(bom,advisory,[review],datetime.date(2026,12,30))["reviewed"]),1)
        self.assertEqual(len(reviewed_scan(bom,advisory,[review],datetime.date(2027,1,2))["matched"]),1)
    def test_real_loaded_inventory(self):
        jar=ROOT/"target/local/agent.jar"
        with tempfile.TemporaryDirectory() as private:
            env={k:v for k,v in os.environ.items() if not k.startswith("OPENVEYRA_")}
            env["OPENVEYRA_RUNTIME_INVENTORY_DIR"]=private
            subprocess.run(["java",f"-javaagent:{jar}",str(ROOT/"tests/InventoryFixture.java")],env=env,check=True,timeout=30,stdout=subprocess.DEVNULL)
            files=list(pathlib.Path(private).glob("openveyra-loaded-*.json"));self.assertEqual(len(files),1)
            self.assertEqual(files[0].stat().st_mode&0o777,0o600)
            raw=json.loads(files[0].read_text());self.assertGreater(raw["observedClasses"],0)
            digest=hashlib.sha256(jar.read_bytes()).hexdigest()
            self.assertTrue(any(x["sha256"]==digest and x["loadedClassCount"]>0 for x in raw["archives"]))
            result=runtime_inventory([jar],raw)
            self.assertTrue(any("observed loaded classes" in x["value"] or "observed loaded-class count" in x["value"] for x in result["properties"]))
            self.assertNotIn(str(jar),json.dumps(raw))
            if os.environ.get("OPENVEYRA_VERIFY_JAVA_INVENTORY") == "true":
                cp=os.pathsep.join(str(ROOT/p) for p in ["cli/target/classes","security-core/target/classes"])
                result=json.loads(subprocess.check_output(["java","-cp",cp,"org.openveyra.cli.OpenVeyraCli",
                    "inventory","correlate","--snapshot",str(files[0]),"--archive",str(jar),"--json"],timeout=20))
                self.assertFalse(result["snapshotAuthenticated"])
                self.assertFalse(result["vulnerabilityReachabilityEstablished"])
                self.assertEqual(result["archives"][0]["sha256"],digest)
                self.assertTrue(result["archives"][0]["snapshotArchiveMatch"])
                self.assertGreater(result["archives"][0]["reportedLoadedClassCount"],0)

if __name__=="__main__":unittest.main()
