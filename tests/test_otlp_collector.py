#!/usr/bin/env python3
"""Hosted CI-only interoperability test against the real OpenTelemetry Collector.

Docker is a test fixture, never an end-user installation dependency.
Only synthetic measurements and disposable local endpoints are used.
"""
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

IMAGE = "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector:0.167.0"
TOKEN = "synthetic-local-otlp-primary-only-token"
CONFIG = """receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [debug]
"""
ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, text=True, capture_output=True,
                          timeout=kwargs.pop("timeout", 45), **kwargs).stdout


def require(value, message):
    if not value:
        raise RuntimeError(message)


def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "Disposable hosted GitHub runner required")
    samples = []
    received = threading.Event()

    class Primary(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if (self.path != "/api/v1/metrics" or self.headers.get("Authorization") != "Bearer " + TOKEN
                        or not 1 <= length <= 4096):
                    self.send_error(400)
                    return
                sample = json.loads(self.rfile.read(length))
                if not isinstance(sample, dict) or not sample.get("instanceId"):
                    self.send_error(400)
                    return
                if len(samples) < 32:
                    samples.append(sample)
                if len(samples) >= 2:
                    received.set()
                self.send_response(204)
                self.end_headers()
            except (ValueError, OSError):
                self.send_error(400)

    primary = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Primary)
    thread = threading.Thread(target=primary.serve_forever, daemon=True)
    thread.start()
    container = None
    target = None
    try:
        with tempfile.TemporaryDirectory(prefix="ov-otel-ci-") as td:
            tmp = Path(td)
            config = tmp / "collector.yaml"
            config.write_text(CONFIG, encoding="ascii")
            config.chmod(0o644)
            run(["docker", "pull", IMAGE], timeout=180)
            container = run(["docker", "run", "-d", "--read-only", "--cap-drop=ALL",
                             "--security-opt=no-new-privileges", "--memory=256m", "--pids-limit=128",
                             "-p", "127.0.0.1::4318", "--mount",
                             f"type=bind,source={config},target=/etc/otelcol/config.yaml,readonly",
                             IMAGE, "--config=/etc/otelcol/config.yaml"]).strip()
            port_info = run(["docker", "port", container, "4318/tcp"]).strip()
            require(port_info.startswith("127.0.0.1:"), "Unexpected collector listener")
            port = int(port_info.rsplit(":", 1)[1])
            deadline = time.monotonic() + 30
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    require(time.monotonic() < deadline, "Collector did not become reachable")
                    time.sleep(.25)
            (tmp / "OtlpLiveProbe.java").write_text("""
public class OtlpLiveProbe {
    public static void main(String[] args) throws Exception {
        java.nio.ByteBuffer memory=java.nio.ByteBuffer.allocateDirect(32768);
        memory.put(0,(byte)1);
        System.in.read();
        java.lang.ref.Reference.reachabilityFence(memory);
    }
}
""", encoding="ascii")
            run(["javac", "--release", "17", tmp / "OtlpLiveProbe.java"])
            jars = list((ROOT / "agent/target").glob("openveyra-agent-*.jar"))
            require(len(jars) == 1, "Expected exactly one real Maven agent jar")
            env = os.environ.copy()
            for name in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
                         "OPENVEYRA_RUNTIME_INVENTORY_DIR", "OPENVEYRA_OTLP_ENDPOINT"):
                env.pop(name, None)
            env.update(OPENVEYRA_ENDPOINT=f"http://127.0.0.1:{primary.server_port}/api/v1/metrics",
                       OPENVEYRA_TOKEN=TOKEN, OPENVEYRA_INTERVAL_SECONDS="1",
                       OPENVEYRA_OTLP_ENDPOINT=f"http://127.0.0.1:{port}/v1/metrics")
            target = subprocess.Popen(["java", "-Dopenveyra.observe.memory.enabled=true",
                                       "-javaagent:" + str(jars[0]), "-cp", str(tmp), "OtlpLiveProbe"],
                                      stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, env=env)
            require(received.wait(30), "Primary collector missed live JVM samples")
            require(target.poll() is None, "Application exited unexpectedly")
            instance = samples[-1]["instanceId"]
            require(samples[-1]["directBufferUsedBytes"] >= 32768, "No real direct memory metric")
            deadline = time.monotonic() + 20
            wanted = ("openveyra.jvm.heap.used", "openveyra.jvm.direct_buffer.used",
                      "openveyra.jvm.threads.live", instance, "openveyra-jvm")
            while True:
                log = subprocess.run(["docker", "logs", container], capture_output=True,
                                     text=True, check=True, timeout=10)
                detail = log.stdout + log.stderr
                require(TOKEN not in detail, "Primary ingest token leaked to OTLP fixture")
                if all(value in detail for value in wanted):
                    break
                require(time.monotonic() < deadline, "Real Collector did not decode expected metrics")
                time.sleep(.5)
            target.stdin.close()
            require(target.wait(10) == 0, "Application did not shut down normally")
            print("PASS: actual Java agent primary HTTP + real OpenTelemetry Collector decoded local OTLP data")
    finally:
        if target and target.poll() is None:
            target.terminate()
            try:
                target.wait(5)
            except subprocess.TimeoutExpired:
                target.kill()
                target.wait()
        if container:
            subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=60)
        primary.shutdown()
        primary.server_close()


if __name__ == "__main__":
    main()
