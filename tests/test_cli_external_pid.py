#!/usr/bin/env python3
"""Exercise the packaged CLI against a real Spring Boot JVM, not a fixture PID."""
import json
import os
import pathlib
import re
import subprocess
import tempfile
import time
import unittest
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "cli/target/openveyra-cli-0.1.0-SNAPSHOT.jar"
SECURITY = ROOT / "security-core/target/openveyra-security-core-0.1.0-SNAPSHOT.jar"
SERVER = ROOT / "enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar"


class ExternalPidTest(unittest.TestCase):
    def command(self, home, pid, mode="false", consent=True):
        env = os.environ.copy()
        env.pop("OPENVEYRA_BANKING_MODE", None)
        if mode is not None:
            env["OPENVEYRA_BANKING_MODE"] = mode
        flags = ["--allow-attach"] if consent else []
        return subprocess.run(["java", f"-Duser.home={home}", f"-Dopenveyra.home={home}", "-cp", os.pathsep.join(map(str, (CLI, SECURITY))),
                               "org.openveyra.cli.OpenVeyraCli", "diagnose", "--pid", str(pid), "--json", *flags], env=env,
                              capture_output=True, text=True, timeout=15)

    def exercise(self, disable_attach):
        self.assertTrue(CLI.is_file() and SECURITY.is_file() and SERVER.is_file(), "Maven reactor artifacts required")
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp)
            log_path = path / "server.log"
            env = dict(os.environ, OPENVEYRA_PORT="0", OPENVEYRA_BIND_ADDRESS="127.0.0.1",
                       OPENVEYRA_INGEST_TOKEN="synthetic-cli-ingest-token", OPENVEYRA_READ_TOKEN="synthetic-cli-read-token",
                       OPENVEYRA_DB_URL="jdbc:h2:mem:cli_external_pid;DB_CLOSE_DELAY=-1",
                       OPENVEYRA_DB_USER="sa", OPENVEYRA_DB_PASSWORD="", OPENVEYRA_BANKING_MODE="true")
            with log_path.open("w+b") as log:
                options = ["-XX:+DisableAttachMechanism"] if disable_attach else []
                process = subprocess.Popen(["java", *options, "-jar", str(SERVER)], cwd=path,
                                           env=env, stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 45
                    port = None
                    while time.monotonic() < deadline:
                        # Read via a separate handle, never reposition the child's log FD.
                        contents = log_path.read_text(encoding="utf-8", errors="replace")
                        match = re.search(r"Tomcat started on port (\d+)", contents)
                        if match:
                            port = int(match[1])
                            break
                        if process.poll() is not None:
                            self.fail("Spring Boot process exited before readiness")
                        time.sleep(0.2)
                    self.assertIsNotNone(port, "Spring Boot readiness timeout")
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/health", timeout=5) as response:
                        self.assertEqual(response.status, 200)
                    for mode, consent in ((None, True), ("true", True), ("0", True), ("false", False)):
                        denied = self.command(temp, process.pid, mode, consent)
                        self.assertEqual(denied.returncode, 2)
                        self.assertIn("Banking Mode", denied.stderr)
                        self.assertFalse(denied.stdout.strip())
                    result = self.command(temp, process.pid)
                    if disable_attach:
                        self.assertNotEqual(result.returncode, 0, "Disabled Attach must not report success")
                        self.assertFalse(result.stdout.strip())
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        data = json.loads(result.stdout)
                        self.assertEqual(data["targetPid"], process.pid)
                        self.assertEqual(data["source"], "jcmd")
                        self.assertFalse(data["syncAi"])
                        self.assertIn("JDK", data["vmVersion"])
                    self.assertIsNone(process.poll(), "Diagnostic must not terminate the application")
                    for invalid in ("0", "-1", "*", "java"):
                        refused = self.command(temp, invalid)
                        self.assertNotEqual(refused.returncode, 0)
                        self.assertFalse(refused.stdout.strip())
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

    def test_live_spring_boot_pid(self):
        self.exercise(False)

    def test_attach_disabled_spring_boot_pid(self):
        self.exercise(True)


if __name__ == "__main__":
    unittest.main()
