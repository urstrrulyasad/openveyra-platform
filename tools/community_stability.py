#!/usr/bin/env python3
"""Exercise an existing trusted installation, never build or publish one.

Requires Python 3.11+ on the QA host only. One disposable H2 collector and one
agent-instrumented synthetic JVM. Targets are always newly created and loopback.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request

PROFILES = {"smoke": (10, 5), "72h": (72*3600, 60), "168h": (168*3600, 60)}


class GateError(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise GateError(reason)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise GateError("redirect denied")


def get(port, path, token=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    headers = {"Authorization": "Bearer " + token} if token else {}
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers)
    with opener.open(req, timeout=5) as response:
        raw = response.read(1_048_577)
        require(response.status == 200 and len(raw) <= 1_048_576, "unexpected collector response")
        return json.loads(raw)


def digest(file):
    with file.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_sample(fleet, previous, now_ms):
    instances = fleet["instances"]
    require(len(instances) == 1, "expected exactly one synthetic JVM")
    record = instances[0]
    value = record["latest"]
    require(0 < len(record["history"]) <= 60, "invalid retention window")
    require(0 <= now_ms - value["receivedAtEpochMs"] <= 15000, "telemetry stale")
    require(value["liveThreads"] > 0 and 0 <= value["heapUsedBytes"] <= value["heapCommittedBytes"],
            "invalid live JVM measurements")
    if previous:
        require(value["instanceId"] == previous["instanceId"], "JVM identity changed")
        require(value["uptimeMs"] > previous["uptimeMs"] and
                value["receivedAtEpochMs"] > previous["receivedAtEpochMs"], "telemetry did not advance")
    return value


def monitor(profile, sample, log, *, monotonic=time.monotonic, wait=time.sleep):
    duration, interval = PROFILES[profile]
    started = monotonic()
    previous = None
    count = 0
    for due in range(0, duration + 1, interval):
        deadline = started + due
        while monotonic() < deadline:
            wait(max(0, deadline - monotonic()))
        begin = monotonic()
        require(begin - deadline <= 10, "missed checkpoint")
        previous, data = sample(previous)
        elapsed = monotonic() - begin
        require(elapsed <= 10, "checkpoint exceeded latency limit")
        count += 1
        log({"event": "sample", "seconds": round(begin-started, 3), "probeMs": round(1000*elapsed),
             "uptimeMs": previous["uptimeMs"], "heapBytes": previous["heapUsedBytes"],
             "liveThreads": previous["liveThreads"], **data})
    require(monotonic()-started >= duration, "duration incomplete")
    return count


@contextlib.contextmanager
def launch(command, work, env):
    proc = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise GateError("child shutdown timed out")


def run(home, profile, revision, log):
    suffix = ".exe" if os.name == "nt" else ""
    files = {"application": home / "app-jdk/bin" / ("java"+suffix),
             "compiler": home / "app-jdk/bin" / ("javac"+suffix),
             "management": home / "mgmt-runtime/bin" / ("java"+suffix),
             "agent": home / "bin/openveyra-agent.jar",
             "collector": home / "bin/openveyra-enterprise.jar"}
    hashes = {k: digest(v) for k, v in files.items()}
    log({"event": "start", "profile": profile, "operatorRevision": revision, "sha256": hashes})
    with tempfile.TemporaryDirectory(prefix="ov-qa-") as tmp:
        work = Path(tmp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        read, ingest = secrets.token_hex(32), secrets.token_hex(32)
        clean = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "LANG") if k in os.environ}
        clean.update(HOME=tmp, TEMP=tmp, TMP=tmp, TMPDIR=tmp)
        service = dict(clean, OPENVEYRA_BIND_ADDRESS="127.0.0.1", OPENVEYRA_BANKING_MODE="true",
                       OPENVEYRA_PORT=str(port), OPENVEYRA_DB_URL="jdbc:h2:file:./data/check;AUTO_SERVER=FALSE",
                       OPENVEYRA_READ_TOKEN=read, OPENVEYRA_INGEST_TOKEN=ingest)
        application = dict(clean, OPENVEYRA_ENDPOINT=f"http://127.0.0.1:{port}/api/v1/metrics",
                           OPENVEYRA_INTERVAL_SECONDS="2", OPENVEYRA_TOKEN=ingest)
        source = work / "Canary.java"
        source.write_text("""public final class Canary {
            static volatile byte[] current;
            public static void main(String[] args) throws Exception {
                for (;;) { current = new byte[65536]; Thread.sleep(100); }
            }
        }""", encoding="ascii")
        subprocess.run([files["compiler"], source], env=clean, cwd=work, timeout=60, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with launch([files["management"], "-Xmx384m", "-Duser.home="+tmp,
                     "-Dopenveyra.home="+str(home), "-jar", files["collector"]], work, service) as server:
            for _ in range(120):
                require(server.poll() is None, "collector failed during startup")
                try:
                    if get(port, "/health").get("storage") == "h2-embedded":
                        break
                except OSError:
                    pass
                time.sleep(.5)
            else:
                raise GateError("collector startup timeout")
            with launch([files["application"], "-Xmx128m", "-Duser.home="+tmp,
                         "-javaagent:"+str(files["agent"]), "-cp", tmp, "Canary"], work, application) as app:
                for _ in range(60):
                    require(app.poll() is None, "synthetic application failed during startup")
                    if get(port, "/api/v1/instances", read)["instances"]:
                        break
                    time.sleep(.5)
                else:
                    raise GateError("no initial telemetry")

                def sample(previous):
                    require(server.poll() is None and app.poll() is None, "unexpected process exit")
                    require(get(port, "/health") == {"status":"UP","storage":"h2-embedded"}, "collector unhealthy")
                    overview = get(port, "/api/v1/platform/overview", read)
                    require(overview["bankingMode"] is True and overview["sentinelAuditIntegrityOk"] is True,
                            "policy or audit failure")
                    fleet = get(port, "/api/v1/instances", read)
                    value = check_sample(fleet, previous, time.time_ns()//1_000_000)
                    free = shutil.disk_usage(work).free
                    require(free >= 512*1024*1024, "insufficient free space")
                    return value, {"dbBytes": (work/"data/check.mv.db").stat().st_size, "freeBytes": free}

                count = monitor(profile, sample, log)
                require(server.poll() is None and app.poll() is None, "process lost at completion")
    require({k: digest(v) for k, v in files.items()} == hashes, "tested binaries changed")
    log({"event": "complete", "result": "SMOKE_ONLY" if profile=="smoke" else "PASS",
         "profile": profile, "samples": count})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--home", type=Path, required=True)
    ap.add_argument("--revision", required=True)
    ap.add_argument("--profile", required=True, choices=PROFILES)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        ap.error("provide the exact 40-character source revision")
    with args.out.open("x", encoding="utf-8") as evidence:
        def log(event):
            evidence.write(json.dumps({"utcMs":time.time_ns()//1_000_000, **event}, sort_keys=True)+"\n")
            evidence.flush()
            os.fsync(evidence.fileno())
        try:
            run(args.home.resolve(strict=True), args.profile, args.revision, log)
        except (Exception, KeyboardInterrupt) as error:
            # No child output, paths, environment, credentials or response bodies in evidence.
            log({"event":"failed", "reason": str(error) if isinstance(error, GateError) else type(error).__name__})
            raise SystemExit(1) from None


if __name__ == "__main__":
    main()
