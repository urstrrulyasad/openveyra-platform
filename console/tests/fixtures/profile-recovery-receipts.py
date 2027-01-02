"""Local CLI terminal acceptance against throwaway encrypted test profiles only.

Print only redacted receipt JSON. Never contact a provider or query a live service.
"""
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import termios
import time

PASSPHRASE = b"synthetic-test-passphrase-only\n"
NEW_PASSPHRASE = b"synthetic-replacement-passphrase-only\n"
PROMPTS = [b"Profile passphrase (12+ characters): ", b"Confirm profile passphrase: "]
JAR = str(Path(sys.argv[1]).resolve(strict=True))
ENV = dict(os.environ, OPENVEYRA_BANKING_MODE="true", OPENVEYRA_AI_KILL_SWITCH="false")


def cli(home, args, prompts=0, expected=0, secret=PASSPHRASE, prompt_steps=None):
    steps = list(zip(PROMPTS[:prompts], [secret] * prompts)) if prompt_steps is None else prompt_steps
    command = ["java", "-Duser.home=" + str(home), "-jar", JAR, "--openveyra-local-ai", *args]
    if not steps:
        result = subprocess.run(command, capture_output=True, env=ENV, timeout=30)
        assert result.returncode == expected, "Local fixture command refused unexpectedly"
        output = result.stdout
    else:
        master, slave = pty.openpty()
        settings = termios.tcgetattr(slave)
        settings[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, settings)
        child = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=ENV)
        os.close(slave)
        output = bytearray()
        entered = 0
        deadline = time.monotonic() + 30
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.25)
                if not ready:
                    if child.poll() is not None:
                        break
                    continue
                try:
                    data = os.read(master, 4096)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                output.extend(data)
                assert len(output) <= 16_384, "Unexpected terminal output size"
                if entered < len(steps) and steps[entered][0] in output:
                    os.write(master, steps[entered][1])
                    entered += 1
            assert child.wait(timeout=2) == expected and entered == len(steps), "Unexpected protected CLI result"
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            os.close(master)
    assert PASSPHRASE.strip() not in output and NEW_PASSPHRASE.strip() not in output, "Test password was echoed"
    # Even with a tty, accept only the single redacted object line.
    if "--json" not in args or expected != 0:
        return None
    candidates = [line[line.index(b"{"):] for line in bytes(output).splitlines() if b"{" in line and line.endswith(b"}")]
    assert len(candidates) == 1
    decoded = json.loads(candidates[0])
    assert decoded["schemaVersion"] == 1
    return decoded


def files(root):
    return {name: hashlib.sha256((root / "ollama" / name).read_bytes()).hexdigest()
            for name in ("master.key", "profile.vault")}


with tempfile.TemporaryDirectory(prefix="ov-recovery-fixture-") as directory:
    root = Path(directory).resolve()
    source = root / "source"
    active = root / "destination"
    backup = root / "backup"
    source.mkdir(mode=0o700)
    active.mkdir(mode=0o700)
    # Create-only first-time enrollment through the actual local CLI. No
    # provider transport, model server or real credential is involved.
    enrollment_before = cli(source, ["status", "ollama", "--directory-state", "--json"])
    assert enrollment_before["state"] == "ABSENT" and enrollment_before["directoryState"] == "MISSING"
    assert not (source / ".openveyra").exists()
    cli(source, ["configure-new", "ollama", "synthetic-local-model"], prompts=2)
    original = files(source / ".openveyra" / "ai")
    enrollment_after = cli(source, ["status", "ollama", "--directory-state", "--json"])
    enrollment_active = cli(source, ["check", "ollama", "--json"], prompts=1)
    assert enrollment_after["state"] == "PRESENT_UNVERIFIED" and enrollment_after["directoryState"] == "PRESENT"
    assert enrollment_active["source"] == "ACTIVE"
    cli(source, ["configure-new", "ollama", "synthetic-other-model"], expected=2)
    assert files(source / ".openveyra" / "ai") == original
    cli(source, ["backup", "ollama", "--to", str(backup), "--json"], prompts=1)
    retained = files(backup)
    older = cli(active, ["status", "ollama", "--json"])
    absent = cli(active, ["status", "ollama", "--directory-state", "--json"])
    assert not (active / ".openveyra").exists()
    verified_backup = cli(active, ["check", "ollama", "--backup-root", str(backup), "--json"], prompts=1)
    # An existing empty directory can still report ABSENT; it is not a
    # wholly missing provider and must not be treated as permission to restore.
    provider_directory = active / ".openveyra" / "ai" / "ollama"
    provider_directory.mkdir(parents=True, mode=0o700)
    empty_status = cli(active, ["status", "ollama", "--directory-state", "--json"])
    assert empty_status["state"] == "ABSENT" and empty_status["directoryState"] == "PRESENT"
    assert older == cli(active, ["status", "ollama", "--json"])
    cli(active, ["restore", "ollama", "--backup-root", str(backup), "--confirm-offline", "--json"], expected=2)
    assert not list(provider_directory.iterdir())
    provider_directory.rmdir()
    restored = cli(active, ["restore", "ollama", "--backup-root", str(backup), "--confirm-offline", "--json"], prompts=1)
    present = cli(active, ["status", "ollama", "--directory-state", "--json"])
    verified_active = cli(active, ["check", "ollama", "--json"], prompts=1)
    assert absent["state"] == "ABSENT" and absent["directoryState"] == "MISSING"
    assert present["state"] == "PRESENT_UNVERIFIED" and present["directoryState"] == "PRESENT"
    assert verified_backup["source"] == "BACKUP" and restored["source"] == verified_active["source"] == "ACTIVE"
    assert files(source / ".openveyra" / "ai") == original == retained == files(backup) == files(active / ".openveyra" / "ai")
    assert not (active / ".openveyra" / "ai" / "usage.state").exists()
    # Actual manual key-wrapper change in the same throwaway profile, using
    # a new separately retained encrypted backup. No provider is contacted.
    rotation_backup = root / "rotation-backup"
    cli(active, ["backup", "ollama", "--to", str(rotation_backup), "--json"], prompts=1)
    before_rotation = files(active / ".openveyra" / "ai")
    rotation_check = cli(active, ["check", "ollama", "--backup-root", str(rotation_backup), "--json"], prompts=1)
    assert files(rotation_backup) == before_rotation
    cli(active, ["change-passphrase", "ollama"], prompt_steps=[
        (b"Current key passphrase: ", PASSPHRASE),
        (b"New key passphrase (12+ characters): ", NEW_PASSPHRASE),
        (b"Confirm new key passphrase: ", NEW_PASSPHRASE),
    ])
    after_rotation = files(active / ".openveyra" / "ai")
    assert after_rotation["profile.vault"] == before_rotation["profile.vault"]
    assert after_rotation["master.key"] != before_rotation["master.key"]
    assert files(rotation_backup) == before_rotation and files(backup) == retained
    cli(active, ["check", "ollama", "--json"], prompts=1, expected=2)
    rotated_active = cli(active, ["check", "ollama", "--json"], prompts=1, secret=NEW_PASSPHRASE)
    rotated_status = cli(active, ["status", "ollama", "--directory-state", "--json"])
    assert rotated_active["source"] == "ACTIVE" and rotated_status["state"] == "PRESENT_UNVERIFIED"
    # The old wrapped backup remains independently usable with its old secret.
    cli(active, ["check", "ollama", "--backup-root", str(rotation_backup), "--json"], prompts=1)
    assert files(rotation_backup) == before_rotation and files(active / ".openveyra" / "ai") == after_rotation
    assert not (active / ".openveyra" / "ai" / "usage.state").exists()
    print(json.dumps({"absent": absent, "older": older, "empty": empty_status, "backup": verified_backup, "present": present,
        "active": verified_active, "rotationBackup": rotation_check, "rotatedStatus": rotated_status, "rotatedActive": rotated_active,
        "enrollmentBefore": enrollment_before, "enrollmentAfter": enrollment_after, "enrollmentActive": enrollment_active}))
