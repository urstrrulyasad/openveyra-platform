import json, os, pathlib, subprocess, sys, tempfile, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from unittest.mock import patch
import runtime_capture as rc
class Tests(unittest.TestCase):
    def test_banking_blocks_before_discovery(self):
        for env in ({},{"OPENVEYRA_BANKING_MODE":"true"},{"OPENVEYRA_BANKING_MODE":"off"}):
            with patch.dict(os.environ, env, clear=True), patch.object(rc,"jcmd") as discover:
                with self.assertRaisesRegex(ValueError,"Banking Mode"):
                    rc.capture(123,1,None)
                discover.assert_not_called()

    def test_redaction(self):
        raw=b'"SECRET user account"\n   java.lang.Thread.State: BLOCKED (on object monitor)\nFound one Java-level deadlock:\nFound 1 deadlock.\n'
        result=rc.thread_summary(raw)
        self.assertEqual(result["states"]["BLOCKED"],1)
        self.assertEqual(result["deadlockCount"],1)
        self.assertNotIn("SECRET",json.dumps(result))
    def test_alerts(self):
        signals=rc.alerts({"deadlockCount":1},{"maxGcPauseNs":100_000_000},{"active":5,"maximum":5,"queued":2})
        self.assertEqual({x["signal"] for x in signals},{"deadlock","long_gc_pause","pool_saturation"})
        with self.assertRaises(ValueError):rc.alerts({"deadlockCount":0},{"maxGcPauseNs":0},{"active":6,"maximum":5,"queued":0})
    def test_jfr_summary(self):
        with tempfile.TemporaryDirectory() as temp:
            target=pathlib.Path(temp)/"test.jfr"
            subprocess.run(["java",str(ROOT/"tests/JfrFixture.java"),str(target)],check=True,timeout=40)
            data=json.loads(rc.run_bounded(["java",str(ROOT/"tools/JfrSummary.java"),str(target)],timeout=40))
            self.assertGreaterEqual(data["gcEvents"],1)
            self.assertGreaterEqual(data["events"],1)
    @unittest.skipIf(os.environ.get("OPENVEYRA_SKIP_ATTACH")=="1","local environment explicitly disallows Attach; CI must test")
    @patch.dict(os.environ, {"OPENVEYRA_BANKING_MODE":"false"})
    def test_live_capture(self):
        proc=subprocess.Popen(["java","-Xmx64m",str(ROOT/"tests/DiagnosticFixture.java")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            self.assertEqual(proc.stdout.readline().strip(),"READY")
            result=rc.capture(proc.pid,2,{"active":5,"maximum":5,"queued":1})
            self.assertGreaterEqual(result["jfr"]["events"],1)
            self.assertGreaterEqual(result["threads"]["deadlockCount"],1)
            self.assertNotIn("SENSITIVE_FIXTURE",json.dumps(result))
        finally:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
            proc.stdout.close();proc.stderr.close()
if __name__=="__main__":unittest.main()
