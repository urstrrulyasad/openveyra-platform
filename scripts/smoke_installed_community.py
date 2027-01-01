#!/usr/bin/env python3
"""Build-time acceptance only: exercise installed JDK, telemetry and Community CLI.

Credentials arrive via environment, never arguments or logs. Only the disposable
hosted runner's loopback collector and a subprocess created by this test are used.
Python is not a dependency of the installed product.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(args, expected=0, env=None):
    result = subprocess.run([str(a) for a in args], env=env, capture_output=True,
                            timeout=45, check=False)
    require(result.returncode == expected,
            f"Installed command failed (expected {expected}, exit {result.returncode})")
    return result.stdout.decode("utf-8")


def request(opener, port, path, token=None, body=None, expected=200):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, headers=headers)
    try:
        with opener.open(req, timeout=15) as response:
            require(response.status == expected, f"Unexpected HTTP status for {path}")
            return response.read(2_000_000)
    except urllib.error.HTTPError as exc:
        require(exc.code == expected, f"Unexpected HTTP {exc.code} for {path}")
        return b""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def smoke_signed_update(cli, local_env):
    # Detached synthetic signature from a throwaway Ed25519 key. Only the public
    # key and signature are retained; no production trust or private key exists.
    with tempfile.TemporaryDirectory(prefix="ov-signed-update-") as temp:
        work = Path(temp)
        payload = work / "candidate.bin"
        payload.write_bytes(b"openveyra-ci-synthetic-signed-update")
        public_key = work / "ci-public.der"
        public_key.write_bytes(base64.b64decode("MCowBQYDK2VwAyEA3QggP0/fpRAKDgm6Kb8ZIihH1wmh7DMRO9jVdHoKyIA="))
        state = work / "protected-stage-state"
        state_cli = cli + ["update", "state"]
        initial = {"installedSequence": 1, "revokedKeyIds": [], "activationPerformed": False}
        require(json.loads(command(state_cli + ["init", "--state", state,
                                                  "--installed-sequence", "1", "--json"], env=local_env)) == initial,
                "Installed stage state initialization failed")
        manifest = work / "manifest.txt"
        manifest.write_text(
            "product=openveyra\nversionSequence=2\nversionLabel=0.0.0-test\nkeyId=ci-fixture\n"
            "payloadSha256=2bbc04eff841f4d58293a6e3455d84f8c3dd1b888d9368ca82a5d222c392f058\n"
            "expiresAtEpochMs=4102444800000\n"
            "signatureBase64=xz0vi7rENSNSMbfygrjvXFuLG1+yHGSgHSjaNUMIMQ3jUnsiTNkHbFNMwXlQ8MtxHL3QRSV4wt7iwm6dCO+wAw==\n",
            encoding="ascii")
        update = cli + ["update", "--verify-signed", "--manifest", manifest, "--payload", payload,
                        "--public-key", public_key, "--key-id", "ci-fixture", "--state", state, "--json"]
        stage = work / "stage"
        response = json.loads(command(update + ["--stage", stage], env=local_env))
        require(response == {"verified": True, "authenticated": True, "staged": True,
                             "activated": False, "stateChanged": False, "protectedState": True}
                and (stage / "payload.bin").read_bytes() == payload.read_bytes()
                and json.loads(command(state_cli + ["status", "--state", state, "--json"], env=local_env)) == initial,
                "Installed signed update stage did not preserve authenticated bytes and state")
        command(update + ["--stage", stage], expected=2, env=local_env)
        snapshot = work / "snapshot.txt"
        snapshot.write_text("seq=1\n", encoding="ascii")
        raw_update = update.copy()
        raw_update[raw_update.index("--state") + 1] = snapshot
        command(raw_update, expected=2, env=local_env)
        require(json.loads(command(raw_update + ["--snapshot-only"], env=local_env)) ==
                {"verified": True, "authenticated": True, "staged": False, "activated": False,
                 "stateChanged": False, "protectedState": False}, "Explicit snapshot verification failed")
        raw_stage = work / "raw-stage"
        command(raw_update + ["--stage", raw_stage], expected=2, env=local_env)
        command(raw_update + ["--snapshot-only", "--stage", raw_stage], expected=2, env=local_env)
        require(not raw_stage.exists() and snapshot.read_text(encoding="ascii") == "seq=1\n",
                "Read-only snapshot unexpectedly published or changed")
        protected = work / "protected-state"
        initialized = json.loads(command(state_cli + ["init", "--state", protected,
                                                       "--installed-sequence", "1", "--json"], env=local_env))
        require(initialized == {"installedSequence": 1, "revokedKeyIds": [], "activationPerformed": False},
                "Protected update-state initialization failed")
        command(state_cli + ["init", "--state", protected, "--installed-sequence", "0"], expected=2, env=local_env)
        managed_update = update.copy()
        managed_update[managed_update.index("--state") + 1] = protected
        command(managed_update, env=local_env)
        revoked = json.loads(command(state_cli + ["revoke", "--state", protected,
                                                   "--key-id", "ci-fixture", "--json"], env=local_env))
        require(revoked == {"installedSequence": 1, "revokedKeyIds": ["ci-fixture"], "activationPerformed": False},
                "Protected state key revocation failed")
        command(managed_update, expected=2, env=local_env)
        require(json.loads(command(state_cli + ["status", "--state", protected, "--json"], env=local_env)) == revoked,
                "Revocation did not persist across installed CLI processes")
        payload.write_bytes(b"tampered")
        refused = work / "refused"
        command(update + ["--stage", refused], expected=2, env=local_env)
        require(not refused.exists(), "Tampered update unexpectedly staged")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", type=Path, required=True)
    parser.add_argument("--major", type=int, choices=(8, 11, 17, 21, 25), required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "Disposable hosted runner required")
    require(1 <= args.port <= 65535, "Invalid port")
    read = os.environ["OV_SMOKE_READ_TOKEN"]
    ingest = os.environ["OV_SMOKE_INGEST_TOKEN"]
    require(read and ingest and read != ingest, "Distinct credentials required")
    install = args.install.resolve(strict=True)
    suffix = ".exe" if os.name == "nt" else ""
    java = install / "app-jdk" / "bin" / ("java" + suffix)
    javac = install / "app-jdk" / "bin" / ("javac" + suffix)
    mgmt = install / "mgmt-runtime" / "bin" / ("java" + suffix)
    agent = install / "bin" / "openveyra-agent.jar"
    cli = [mgmt, "-Dopenveyra.home=" + str(install), "-cp",
           str(install / "bin" / "*"), "org.openveyra.cli.OpenVeyraCli"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    # Select and execute the actual bundled application JVM, not the private runtime.
    with tempfile.TemporaryDirectory(prefix="ov-jdk-selection-") as project:
        project = Path(project)
        (project / ".openveyra-java-version").write_text(str(args.major) + "\n", encoding="ascii")
        selection = cli + ["jdk", "home", "--project", project, "--root", install]
        selected = Path(command(selection).strip()).resolve(strict=True)
        require(selected == (install / "app-jdk").resolve(strict=True),
                "Selected runtime was not the installed application JDK")
        command(cli + ["jdk", "run", "--project", project, "--root", install, "--", "-version"])

    # Optional maintenance subcommands must resolve the actual private JVM
    # and the physically bundled executable server archive. No provider call
    # or key creation is made on hosted runners.
    local_env = os.environ.copy()
    local_env["OPENVEYRA_BANKING_MODE"] = "true"
    catalog = command(cli + ["manage", "ai", "providers"], env=local_env)
    require("ollama" in catalog and "openai" in catalog, "Installed AI catalog unavailable")
    command(cli + ["manage", "ai", "triage", "openai", "deadlock", "--allow-external"], expected=2, env=local_env)
    with tempfile.TemporaryDirectory(prefix="ov-recovery-refusal-") as no_profile:
        command(cli + ["manage", "recovery", "h2-verify", str(Path(no_profile) / "missing")],
                expected=2, env=local_env)

    smoke_signed_update(cli, local_env)

    def get(path):
        return json.loads(request(opener, args.port, path, read))

    health = json.loads(request(opener, args.port, "/health"))
    require(health == {"status": "UP", "storage": "h2-embedded"}, "Embedded H2 not healthy")
    overview = get("/api/v1/platform/overview")
    require(overview["bankingMode"] and overview["storageEngine"] == "h2-embedded",
            "Standalone Banking Mode not active")
    providers = get("/api/v1/platform/ai/providers")
    require(providers and all(p["blockedByBankingMode"] == (not p["localOnly"])
                              for p in providers), "External AI provider policy mismatch")
    request(opener, args.port, "/api/v1/instances", expected=401)
    request(opener, args.port, "/api/v1/instances", ingest, expected=401)
    request(opener, args.port, "/api/v1/metrics", read, body=b"{}", expected=401)
    baseline = {x["latest"]["instanceId"] for x in get("/api/v1/instances")["instances"]}

    with tempfile.TemporaryDirectory(prefix="ov-app-test-") as temp:
        work = Path(temp)
        source = work / "Smoke.java"
        source.write_text("""
class Smoke {
    public static void main(String[] args) throws Exception {
        String v = System.getProperty("java.specification.version");
        if (!v.replaceFirst("^1[.]", "").equals(args[0])) {
            throw new AssertionError("Wrong installed application JDK");
        }
        // The parent controls lifetime; no port listener or file access.
        System.in.read();
    }
}
""", encoding="ascii")
        env = os.environ.copy()
        for name in ("JAVA_HOME", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
                     "OV_SMOKE_READ_TOKEN", "OV_SMOKE_INGEST_TOKEN", "OPENVEYRA_READ_TOKEN",
                     "OPENVEYRA_INGEST_TOKEN", "OPENVEYRA_OTLP_ENDPOINT",
                     "OPENVEYRA_RUNTIME_INVENTORY_DIR"):
            env.pop(name, None)
        env.update(OPENVEYRA_ENDPOINT=f"http://127.0.0.1:{args.port}/api/v1/metrics",
                   OPENVEYRA_TOKEN=ingest, OPENVEYRA_INTERVAL_SECONDS="1")
        command([javac, source], env=env)
        target = subprocess.Popen([str(java), "-Dopenveyra.observe.memory.enabled=true",
                                   "-javaagent:" + str(agent), "-cp", str(work),
                                   "Smoke", str(args.major)], env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            latest = None
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                require(target.poll() is None, "Installed Java agent workload exited early")
                records = get("/api/v1/instances")["instances"]
                fresh = [x for x in records if x["latest"]["instanceId"] not in baseline]
                require(len(fresh) <= 1, "Unexpected additional JVM during isolated acceptance")
                if fresh and len(fresh[0]["history"]) >= 2:
                    latest = fresh[0]["latest"]
                    break
                time.sleep(1)
            require(latest is not None and latest["heapUsedBytes"] >= 0 and latest["liveThreads"] > 0,
                    "No real JVM telemetry reached embedded H2")
            require(latest["schemaVersion"] == 3 and latest["nonHeapUsedBytes"] >= 0
                    and latest["nonHeapCommittedBytes"] >= latest["nonHeapUsedBytes"]
                    and latest["directBufferUsedBytes"] >= 0 and latest["directBufferCapacityBytes"] >= 0
                    and latest["directBufferCount"] >= 0 and latest["metaspaceUsedBytes"] >= 0,
                    "Optional real memory-pool telemetry did not reach embedded H2")
            inspect = cli + ["diagnose", "--pid", str(target.pid), "--json", "--allow-attach"]
            require(not command(inspect, expected=2, env=local_env).strip(), "Banking Mode must deny attach")
            # Only the CLI inspecting this disposable child opts in; the service stays protected.
            diagnosis = json.loads(command(inspect, env=dict(local_env, OPENVEYRA_BANKING_MODE="false")))
            require(diagnosis["source"] == "jcmd" and diagnosis["targetPid"] == target.pid
                    and diagnosis["vmVersion"] and not diagnosis["syncAi"],
                    "Installed CLI did not diagnose the real application JVM")
            command(cli + ["diagnose", "--pid", "0", "--json"], expected=1)
        finally:
            if target.stdin:
                target.stdin.close()
            try:
                target.wait(timeout=5)
            except subprocess.TimeoutExpired:
                target.kill()
                target.wait(timeout=5)

        # Inventory and advisory coverage must be separate, and deterministic offline.
        jar = work / "fixture.jar"
        with zipfile.ZipFile(jar, "w") as archive:
            archive.writestr("META-INF/maven/org.example/smoke/pom.properties",
                             "groupId=org.example\nartifactId=smoke\nversion=1.0.0\n")
        scan = json.loads(command(cli + ["scan", "--file", jar, "--json"]))
        require(scan["sbomInventory"]["bomFormat"] == "CycloneDX"
                and not scan["vulnerabilityScan"]["vulnerabilitiesEvaluated"],
                "Inventory incorrectly claims vulnerability evaluation")
        db = work / "osv.json"
        db.write_text(json.dumps({"pkg:maven/org.example/smoke@1.0.0": "OV-SYNTHETIC-TEST"}),
                      encoding="ascii")
        matched = json.loads(command(cli + ["scan", "--file", jar, "--osv-db", db, "--json"], expected=3))
        require(matched["vulnerabilityScan"]["vulnerabilitiesEvaluated"]
                and matched["vulnerabilityScan"]["findingsCount"] == 1,
                "Offline advisory fixture not detected")
    print(f"Installed JDK {args.major}: authenticated real telemetry, PID diagnosis, "
          "offline SBOM/advisory scan, signed update staging, and Banking Mode checks passed.")


if __name__ == "__main__":
    main()
