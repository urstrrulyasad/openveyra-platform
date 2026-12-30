import pathlib,sys,unittest,json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
from local_ai import triage
DATA={"instances":[{"latest":{"instanceId":"SECRET-INSTANCE-ID","heapUsedBytes":90,"heapMaxBytes":100},"history":[{"uptimeMs":0,"gcCollectionTimeMs":0},{"uptimeMs":20000,"gcCollectionTimeMs":3000}]}]}
class Tests(unittest.TestCase):
    def test_deterministic(self):
        report=triage(DATA);self.assertEqual(len(report["findings"]),2);self.assertNotIn("SECRET",json.dumps(report))
    def test_model_only_reorders_grounded_observations(self):
        def fixture(model,items):
            self.assertNotIn("SECRET",json.dumps(items));return {"orderedObservationIds":[2,1]}
        report=triage(DATA,"test",fixture);self.assertEqual(report["findings"][0]["observationId"],2)
        self.assertIn("local model",report["mode"])
    def test_refuse_hallucinated_output(self):
        report=triage(DATA,"test",lambda *args:{"orderedObservationIds":[99,1],"claim":"invented"})
        self.assertIn("fallback",report["mode"]);self.assertNotIn("invented",json.dumps(report))
if __name__=="__main__":unittest.main()
