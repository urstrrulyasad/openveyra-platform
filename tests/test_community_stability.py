"""Fast logic tests only. Simulated time is not stability evidence."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from community_stability import check_sample, GateError, monitor


class StabilityTest(unittest.TestCase):
    def test_timing_math_and_checkpoint_count(self):
        for profile, expected, count in [("smoke", 10, 3), ("72h", 259200, 4321), ("168h", 604800, 10081)]:
            seconds = [0]
            def wait(duration):
                seconds[0] += duration
            def probe(_):
                return {"uptimeMs": seconds[0]*1000, "heapUsedBytes": 1, "liveThreads": 1}, {}
            self.assertEqual(monitor(profile, probe, lambda row: None, monotonic=lambda: seconds[0],
                                     wait=wait), count)
            self.assertEqual(seconds[0], expected)

    def test_gap_and_loss_do_not_count_as_pass(self):
        now = [0]
        def oversleep(_):
            now[0] += 999
        def probe(_):
            return {"uptimeMs":1, "heapUsedBytes":1, "liveThreads":1}, {}
        with self.assertRaises(GateError):
            monitor("72h", probe, lambda row: None, monotonic=lambda: now[0], wait=oversleep)
        latest = dict(instanceId="test", receivedAtEpochMs=20000, uptimeMs=5000,
                      liveThreads=5, heapUsedBytes=40, heapCommittedBytes=50)
        def fleet(sample):
            return {"instances":[{"history":[sample],"latest":sample}]}
        self.assertEqual(check_sample(fleet(latest), None, 20100), latest)
        for changes in ({}, {"instanceId":"other"}, {"receivedAtEpochMs":0}, {"heapUsedBytes":100},
                        {"liveThreads":0}, {"uptimeMs":0}):
            with self.assertRaises(GateError):
                check_sample(fleet(dict(latest, **changes)), latest, 20100)
        with self.assertRaises(GateError):
            check_sample(fleet(latest), None, 36000)
        with self.assertRaises(GateError):
            check_sample({"instances":[]}, None, 20100)


if __name__ == "__main__":
    unittest.main()
