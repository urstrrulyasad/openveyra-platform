"""Linux acceptance: two independently built application jars, disposable H2 and local CLI recovery."""
import contextlib
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
import zipfile

JAVA = shutil.which("java")
READ, INGEST, SECRET = (secrets.token_hex(24) for _ in range(3))
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def environment(work):
    # Do not inherit a developer's database, agents, Spring config or credentials.
    return {"PATH": os.environ["PATH"], "HOME": str(work), "LANG": "C.UTF-8"}


def request(port, endpoint, data=None):
    headers = {}
    if endpoint != "/health":
        headers["Authorization"] = "Bearer " + (READ if data is None else INGEST)
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request("http://127.0.0.1:" + str(port) + endpoint,
                                 data=json.dumps(data).encode() if data is not None else None, headers=headers)
    with OPENER.open(req, timeout=5) as response:
        if data is not None:
            check(response.status == 204, "ingest rejected")
            return
        return json.load(response)


@contextlib.contextmanager
def collector(jar, work, database):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(environment(work), OPENVEYRA_PORT=str(port), OPENVEYRA_BIND_ADDRESS="127.0.0.1",
               OPENVEYRA_READ_TOKEN=READ, OPENVEYRA_INGEST_TOKEN=INGEST,
               OPENVEYRA_DB_URL=f"jdbc:h2:file:{database};AUTO_SERVER=FALSE;WRITE_DELAY=0")
    with tempfile.TemporaryFile() as output:
        child = subprocess.Popen([JAVA, "-Duser.home=" + str(work), "-jar", jar],
                                 cwd=work, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            for _ in range(180):
                check(child.poll() is None, "collector exited during startup")
                try:
                    if request(port, "/health")["storage"] == "h2-embedded":
                        break
                except OSError:
                    pass
                time.sleep(.25)
            else:
                raise RuntimeError("embedded H2 did not become ready")
            yield port, child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise RuntimeError("collector did not stop gracefully")
                check(child.returncode in (0, 143, -15), "unexpected collector failure")


def recover(jar, work, action, *args, reject=False):
    # Real hidden prompts on a private PTY. No password in argv or logs.
    master, slave = pty.openpty()
    command = [JAVA, "-Duser.home=" + str(work), "-jar", jar, "--openveyra-local-recovery", action, *args]
    try:
        child = subprocess.Popen(command, env=environment(work), cwd=work,
                                 stdin=slave, stdout=slave, stderr=slave)
    finally:
        os.close(slave)
    try:
        pending = b""
        deadline = time.monotonic() + 45
        while True:  # Drain final output even if the child exits before the next read.
            check(time.monotonic() < deadline, "maintenance prompt timed out")
            if not select.select([master], [], [], .25)[0]:
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            pending = (pending + chunk)[-4096:]
            if pending.endswith((b"characters): ", b"recovery passphrase: ")):
                os.write(master, SECRET.encode() + b"\n")
                pending = b""
            elif pending.endswith(b"configured empty): "):
                os.write(master, b"\n")
                pending = b""
        check(child.wait(timeout=5) == (2 if reject else 0), "unexpected recovery result: " + action)
        if action == "h2-backup" and not reject:
            match = re.search(rb"(?m)^Snapshot ID: ([a-f0-9]{64})\r?$", pending)
            return match[1].decode("ascii") if match else None
    finally:
        os.close(master)
        if child.poll() is None:
            child.kill()
            child.wait()


def record(port, instance):
    request(port, "/api/v1/metrics", dict(schemaVersion=1, instanceId=instance,
            timestampEpochMs=int(time.time()*1000), uptimeMs=1000, heapUsedBytes=100,
            heapCommittedBytes=200, heapMaxBytes=400, liveThreads=7, gcCollections=1,
            gcCollectionTimeMs=3, processCpuTimeNs=600))


def expect(port, *ids):
    fleet = request(port, "/api/v1/instances")["instances"]
    check({v["latest"]["instanceId"] for v in fleet} == set(ids), "unexpected telemetry after transition")
    events = request(port, "/api/v1/audit")["events"]
    check({e["instanceId"] for e in events if e["action"] == "sample"} == set(ids),
          "unexpected persisted audit evidence")


def main(old, new):
    migration = "BOOT-INF/classes/db/migration-h2/V2__tenant_sample_order.sql"
    with zipfile.ZipFile(old) as before, zipfile.ZipFile(new) as after:
        check(migration not in before.namelist() and migration in after.namelist(),
              "expected a genuine pre-V2 baseline and a V2-capable target")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        database, backup = work / "live/openveyra", work / "snapshot"
        original, fresh = str(uuid.uuid4()), str(uuid.uuid4())
        with collector(old, work, database) as (port, _):
            record(port, original)
            expect(port, original)
        recover(old, work, "h2-backup", database, backup)
        recover(new, work, "h2-verify", backup)
        print("PASS: baseline telemetry, audit and authenticated backup", flush=True)
        prepared = work / "prepared"
        recover(new, work, "h2-upgrade-copy", backup, prepared, "openveyra")
        recover(new, work, "h2-upgrade-copy", backup, prepared, "openveyra", reject=True)
        with collector(new, work, prepared / "openveyra") as (port, _):
            expect(port, original)
        with collector(old, work, database) as (port, _):
            expect(port, original)
        print("PASS: offline upgraded copy, original RC2 data and overwrite refusal", flush=True)
        with collector(new, work, database) as (port, child):
            expect(port, original)
            record(port, fresh)
            expect(port, original, fresh)
            child.kill()  # Only the disposable child created by this test.
            child.wait(timeout=10)
        with collector(new, work, database) as (port, _):
            expect(port, original, fresh)
        print("PASS: migrated data and committed writes after forced JVM termination", flush=True)
        current = work / "current-snapshot"
        selected = recover(new, work, "h2-backup", database, current)
        check(selected is not None, "missing snapshot ID from current application")
        recover(new, work, "h2-verify", current, "--snapshot-id", selected)
        wrong = work / "wrong-version"
        recover(new, work, "h2-restore", backup, wrong, "openveyra", "--snapshot-id", selected, reject=True)
        check(not wrong.exists(), "another valid snapshot was published instead")
        print("PASS: current ID selected its own snapshot and refused the valid RC2 backup", flush=True)
        restored = work / "rollback"
        recover(new, work, "h2-restore", backup, restored, "openveyra")
        with collector(old, work, restored / "openveyra") as (port, _):
            expect(port, original)
        recover(new, work, "h2-restore", backup, restored, "openveyra", reject=True)
        archive = next(backup.rglob("*.zip"))
        with archive.open("ab") as handle:
            handle.write(b"corrupt fixture")
        recover(new, work, "h2-verify", backup, reject=True)
        print("PASS: rollback to previous binary, overwrite refusal and modified snapshot refusal")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(strict=True))
