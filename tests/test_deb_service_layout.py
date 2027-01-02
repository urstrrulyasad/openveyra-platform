"""Inspect generated DEB control scripts and unit files without installing anything."""
import hashlib
import json
import sys
import pathlib
import re
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def copy_registry(root):
    registry = root / "build/config/jdk-versions.yaml"
    registry.parent.mkdir(parents=True)
    shutil.copy2(ROOT / "build/config/jdk-versions.yaml", registry)
    validator = root / "scripts/validate_build_registry.py"
    validator.parent.mkdir()
    shutil.copy2(ROOT / "scripts/validate_build_registry.py", validator)
    for path in (ROOT / "build/patches").iterdir():
        if path.is_dir():
            (root / "build/patches" / path.name).mkdir(parents=True)
    return validator, registry


class CoexistenceRegistryTest(unittest.TestCase):
    def test_resolve_and_reserve_ports(self):
        validator = ROOT / "scripts/validate_build_registry.py"
        for major, port in ((8, 18088), (11, 18011), (17, 18017), (21, 18021), (25, 18025)):
            cmd = [sys.executable, str(validator), "--jdk-version", str(major)]
            config = json.loads(subprocess.check_output(cmd))
            self.assertEqual(int(config["defaultPort"]), port)
            for requested in ("", str(port), "01234"):
                resolved = subprocess.check_output(cmd + ["--deb-port=" + requested], text=True)
                self.assertEqual(resolved.strip(), str(int(requested or port)))
            for invalid in ("0", "65536", "-1", "x", "18021" if major != 21 else "18017"):
                result = subprocess.run(cmd + ["--deb-port=" + invalid], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_reject_ambiguous_installer_identities(self):
        with tempfile.TemporaryDirectory() as tmp:
            validator, registry = copy_registry(pathlib.Path(tmp))
            original = registry.read_text()
            cmd = [sys.executable, str(validator), "--jdk-version", "17", "--deb-port="]
            self.assertEqual(subprocess.check_output(cmd).strip(), b"18017")
            for old, new in (("18017", "18021"), ("18017", "00008"), ("18017", "65536"),
                             ("D4B2C9A0-5A18-4F6D-9B72-3C8C4E120017", "d4b2c9a0-5a18-4f6d-9b72-3c8c4e120021"),
                             ("3C8C4E120017", "3C8C4E120019"),
                             ("D4B2C9A0-", "D4B2C9A1-")):
                registry.write_text(original.replace(old, new, 1))
                result = subprocess.run(cmd, capture_output=True)
                self.assertEqual(result.returncode, 1, new)
                self.assertEqual(result.stdout, b"")


class MaintainerRemovalPhaseTest(unittest.TestCase):
    def test_only_postrm_remove_or_purge_changes_alternatives(self):
        builder = (ROOT / "packaging/linux/build-deb.sh").read_text()
        # Render the actual generated maintainer script heredocs, not the
        # package builder. No dpkg, install, service management or alternatives
        # database is invoked.
        blocks = re.findall(r'(?m)^cat (?:>|>>) "\$STAGE/DEBIAN/(?:prerm|postrm)" <<(?:EOF|\'EOF\')\n.*?^EOF$',
                            builder, re.DOTALL)
        self.assertEqual(len(blocks), 3)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "DEBIAN").mkdir()
            env = dict(os.environ, STAGE=tmp, INSTALL_DIR="/opt/openveyra/jdk-17", JDK_MAJOR="17")
            fragment = "\n".join(blocks).replace("/run/systemd/system", str(root / "run/systemd/system"))
            fragment = fragment.replace("wants=/etc/systemd/system", f"wants={root}/etc/systemd/system")
            subprocess.run(["bash", "-e", "-c", fragment], env=env, check=True)
            shim = root / "bin"
            shim.mkdir()
            log = root / "calls"
            for command in ("systemctl", "update-alternatives"):
                script = shim / command
                script.write_text('#!/bin/bash\nprintf "%s\\n" "$0 $*" >> "$CALLS"\n')
                script.chmod(0o755)
            env.update(PATH=str(shim), CALLS=str(log))

            def call(script, phase):
                log.write_text("")
                subprocess.run(["/bin/bash", str(root / "DEBIAN" / script), phase], env=env, check=True)
                return [line for line in log.read_text().splitlines() if "update-alternatives" in line]

            for phase in ("remove", "upgrade", "deconfigure", "failed-upgrade"):
                self.assertEqual(call("prerm", phase), [], phase)
            for phase in ("upgrade", "failed-upgrade", "abort-upgrade", "abort-install", "disappear"):
                self.assertEqual(call("postrm", phase), [], phase)
            for phase in ("remove", "purge"):
                self.assertEqual(call("postrm", phase), [
                    f"{shim}/update-alternatives --remove openveyra-java /opt/openveyra/jdk-17/app-jdk/bin/java"])


    def test_aborted_maintenance_preserves_provisioning_and_boot_enablement(self):
        builder = (ROOT / "packaging/linux/build-deb.sh").read_text()
        blocks = re.findall(r'''(?m)^cat (?:>|>>) "\$STAGE/DEBIAN/(?:postinst|prerm|postrm)" <<(?:EOF|'EOF')\n.*?^EOF''',
                            builder, re.DOTALL)
        self.assertEqual(len(blocks), 6)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "DEBIAN").mkdir()
            data = root / "var/lib/openveyra/jdk-17"
            data.mkdir(parents=True)
            db = data / "data"
            db.mkdir()
            state = db / "operator.mv.db"
            state.write_bytes(b"synthetic data")
            config = root / "etc/openveyra"
            config.mkdir(parents=True)
            credentials = config / "jdk-17.env"
            credentials.write_bytes(b"synthetic operator configuration")
            systemd = root / "run/systemd/system"
            systemd.mkdir(parents=True)
            env = dict(os.environ, STAGE=tmp, INSTALL_DIR=str(root / "jdk-17"), JDK_MAJOR="17",
                       DATA_DIR=str(data), SERVICE_USER="openveyra-17", LABEL="DEV-FIXTURE-NOT-FOR-RELEASE")
            # Replace only fixed absolute service/config roots with isolated
            # fixture paths; all potentially privileged commands are shims.
            fragment = "\n".join(blocks).replace("/run/systemd/system", str(systemd)).replace("/etc/openveyra", str(config))
            fragment = fragment.replace("wants=/etc/systemd/system", f"wants={root}/etc/systemd/system")
            subprocess.run(["bash", "-e", "-c", fragment], env=env, check=True)
            shim = root / "shim"
            shim.mkdir()
            log = root / "calls"
            for command in ("systemctl", "update-alternatives"):
                path = shim / command
                path.write_text('#!/bin/bash\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$CALLS"\n')
                path.chmod(0o755)
            for command in ("id", "useradd", "chown", "chmod", "install", "stat", "mktemp", "od", "ln", "rm", "tr"):
                path = shim / command
                path.write_text('#!/bin/bash\nexit 99\n')
                path.chmod(0o755)
            env.update(PATH=str(shim), CALLS=str(log))

            def call(script, phase):
                log.write_text("")
                subprocess.run(["/bin/bash", str(root / "DEBIAN" / script), phase], env=env, check=True)
                self.assertEqual(state.read_bytes(), b"synthetic data")
                self.assertEqual(credentials.read_bytes(), b"synthetic operator configuration")
                return log.read_text().splitlines()

            for phase in ("remove", "upgrade", "deconfigure"):
                self.assertEqual(call("prerm", phase), ["systemctl stop openveyra-17.service"])
            for phase in ("abort-remove", "abort-upgrade", "abort-deconfigure"):
                self.assertEqual(call("postinst", phase), ["systemctl daemon-reload"])
            for phase in ("upgrade", "failed-upgrade", "abort-install", "abort-upgrade", "disappear"):
                self.assertEqual(call("postrm", phase), ["systemctl daemon-reload"])
            for phase in ("remove", "purge"):
                self.assertEqual(call("postrm", phase), [
                    f"update-alternatives --remove openveyra-java {root}/jdk-17/app-jdk/bin/java",
                    "systemctl daemon-reload"])
            # In a non-systemd boot or chroot, abort does not provision or
            # contact systemd; final removal can still clear enablement links.
            systemd.rmdir()
            self.assertEqual(call("postinst", "abort-remove"), [])
            self.assertEqual(call("postrm", "remove"), [
                f"update-alternatives --remove openveyra-java {root}/jdk-17/app-jdk/bin/java"])

    def test_configure_refuses_legacy_or_redirected_service_storage_before_mutation(self):
        builder = (ROOT / "packaging/linux/build-deb.sh").read_text()
        blocks = re.findall(r'''(?m)^cat (?:>|>>) "\$STAGE/DEBIAN/postinst" <<(?:EOF|'EOF')\n.*?^EOF''',
                            builder, re.DOTALL)
        self.assertEqual(len(blocks), 3)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "DEBIAN").mkdir()
            data = root / "var/lib/openveyra/jdk-17"
            data.mkdir(parents=True)
            sibling = data.with_name("jdk-21")
            sibling.mkdir()
            evidence = sibling / "untouched"
            evidence.write_text("sibling data")
            config = root / "etc/openveyra"
            config.mkdir(parents=True)
            credentials = config / "jdk-17.env"
            credentials.write_text("synthetic credentials")
            sibling_credentials = config / "jdk-21.env"
            sibling_credentials.write_text("sibling credentials")
            for tool in ("java", "javac"):
                executable = root / "jdk-17/app-jdk/bin" / tool
                executable.parent.mkdir(parents=True, exist_ok=True)
                executable.touch(mode=0o755)
            env = dict(os.environ, STAGE=tmp, INSTALL_DIR=str(root / "jdk-17"), JDK_MAJOR="17",
                       DATA_DIR=str(data), SERVICE_USER="openveyra-17", LABEL="DEV-FIXTURE-NOT-FOR-RELEASE")
            fragment = "\n".join(blocks).replace("/etc/openveyra", str(config)).replace(
                "/run/systemd/system", str(root / "run/systemd/system"))
            subprocess.run(["bash", "-e", "-c", fragment], env=env, check=True)
            shim = root / "shim"
            shim.mkdir()
            log = root / "calls"
            for command in ("id", "useradd", "chown", "chmod", "install", "systemctl", "update-alternatives"):
                path = shim / command
                body = 'exit 0\n' if command == "id" else 'printf "%s %s\\n" "${0##*/}" "$*" >> "$CALLS"\n'
                path.write_text('#!/bin/bash\n' + body)
                path.chmod(0o755)
            stat = shim / "stat"
            stat.write_text('#!/bin/bash\ncase "$2" in\n'
                            ' %U) if [[ "$3" == "$LEGACY" ]]; then echo openveyra; else echo openveyra-17; fi;;\n'
                            ' %u) echo 0;;\n %a) echo 750;;\n %u:%a:%h) echo 0:600:1;;\n *) exit 99;;\nesac\n')
            stat.chmod(0o755)
            env.update(PATH=str(shim), CALLS=str(log), LEGACY="")
            def configure(legacy=""):
                log.write_text("")
                result = subprocess.run(["/bin/bash", str(root / "DEBIAN/postinst"), "configure"],
                                        env=dict(env, LEGACY=legacy), capture_output=True)
                self.assertEqual(evidence.read_text(), "sibling data")
                self.assertEqual(credentials.read_text(), "synthetic credentials")
                self.assertEqual(sibling_credentials.read_text(), "sibling credentials")
                return result.returncode, log.read_text().splitlines()

            # Missing service root must fail even though a failed left hand
            # test in an AND list does not trigger shell errexit.
            data.rmdir()
            self.assertEqual(configure(), (1, []))
            data.symlink_to(sibling)
            self.assertEqual(configure(), (1, []))
            self.assertEqual(data.readlink(), sibling)
            data.unlink()
            data.mkdir()
            # A physical leaf under a redirected ancestor is still unsafe:
            # configuring this JDK can modify an unrelated storage tree.
            parent = data.parent
            retained = parent.with_name("retained-openveyra")
            parent.rename(retained)
            parent.symlink_to(retained, target_is_directory=True)
            self.assertTrue(data.is_dir() and not data.is_symlink())
            try:
                self.assertEqual(configure(), (1, []), "redirected service parent")
                self.assertEqual(parent.readlink(), retained)
            finally:
                parent.unlink()
                retained.rename(parent)
            for name in ("data", "agent-workspaces"):
                path = data / name
                for target in (sibling, sibling / "missing"):
                    path.symlink_to(target)
                    self.assertEqual(configure(), (1, []), f"linked {name}")
                    self.assertEqual(path.readlink(), target)
                    path.unlink()
                path.write_text("non-directory")
                self.assertEqual(configure(), (1, []), f"file blocking {name}")
                self.assertEqual(path.read_text(), "non-directory")
                path.unlink()
                path.mkdir()
                self.assertEqual(configure(str(path)), (1, []), f"legacy owner of {name}")
                # Correct physical ownership can be configured in place.
                status, calls = configure()
                self.assertEqual(status, 0)
                self.assertTrue(any(call.startswith("update-alternatives --install") for call in calls))
                path.rmdir()

    def fixture_postrm(self, root):
        builder = (ROOT / "packaging/linux/build-deb.sh").read_text()
        blocks = re.findall(r'''(?m)^cat (?:>|>>) "\$STAGE/DEBIAN/postrm" <<(?:EOF|'EOF')\n.*?^EOF$''',
                            builder, re.DOTALL)
        self.assertEqual(len(blocks), 2)
        (root / "DEBIAN").mkdir()
        env = dict(os.environ, STAGE=str(root), INSTALL_DIR=str(root / "jdk-17"), JDK_MAJOR="17")
        fragment = "\n".join(blocks).replace("/run/systemd/system", str(root / "run/systemd/system"))
        fragment = fragment.replace("wants=/etc/systemd/system", f"wants={root}/etc/systemd/system")
        subprocess.run(["bash", "-e", "-c", fragment], env=env, check=True)
        shim = root / "shim"
        shim.mkdir()
        log = root / "calls"
        for command in ("systemctl", "update-alternatives"):
            script = shim / command
            # Model a systemctl version refusing a missing unit. The generated
            # postrm must not need disable at all; no host systemd is touched.
            script.write_text('#!/bin/bash\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$CALLS"\n'
                              '[[ "$0" != */systemctl || "$1" = daemon-reload ]] || exit 1\n')
            script.chmod(0o755)
        for command in ("readlink", "unlink"):
            (shim / command).symlink_to(shutil.which(command))
        env.update(PATH=str(shim), CALLS=str(log))

        def call(phase):
            log.write_text("")
            subprocess.run(["/bin/bash", str(root / "DEBIAN/postrm"), phase], env=env, check=True)
            self.assertEqual(log.read_text().splitlines(), [] if phase not in ("remove", "purge") else [
                f"update-alternatives --remove openveyra-java {root}/jdk-17/app-jdk/bin/java"])
        return call

    def test_missing_unit_cleanup_does_not_depend_on_systemctl_or_remove_foreign_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wants = root / "etc/systemd/system/multi-user.target.wants"
            wants.mkdir(parents=True)
            removed = wants / "openveyra-17.service"
            sibling = wants / "openveyra-21.service"
            sibling.symlink_to("/lib/systemd/system/openveyra-21.service")
            call = self.fixture_postrm(root)
            for target in ("/lib/systemd/system/openveyra-17.service", "/usr/lib/systemd/system/openveyra-17.service",
                           "../../../../lib/systemd/system/openveyra-17.service",
                           "../../../../usr/lib/systemd/system/openveyra-17.service"):
                removed.symlink_to(target)
                call("abort-upgrade")
                self.assertEqual(str(removed.readlink()), target)
                call("remove")
                self.assertFalse(removed.is_symlink())
                call("purge")
                self.assertFalse(removed.is_symlink())
                self.assertEqual(str(sibling.readlink()), "/lib/systemd/system/openveyra-21.service")
            removed.symlink_to("/etc/systemd/system/administrator-override.service")
            call("remove")
            self.assertEqual(str(removed.readlink()), "/etc/systemd/system/administrator-override.service")
            removed.unlink()
            removed.write_text("administrator file")
            call("purge")
            self.assertEqual(removed.read_text(), "administrator file")
            # A redirected wants directory must never let cleanup follow it.
            alternate = root / "alternate"
            wants.rename(alternate)
            wants.symlink_to(alternate, target_is_directory=True)
            redirected = alternate / "openveyra-17.service"
            redirected.unlink()
            redirected.symlink_to("/lib/systemd/system/openveyra-17.service")
            call("purge")
            self.assertEqual(str(redirected.readlink()), "/lib/systemd/system/openveyra-17.service")

    @unittest.skipUnless(shutil.which("systemctl"), "systemctl offline client required")
    def test_offline_disable_removes_only_removed_jdk_even_without_unit_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            units = root / "usr/lib/systemd/system"
            units.mkdir(parents=True)
            (root / "lib").symlink_to("usr/lib", target_is_directory=True)
            # Generate real enablement links using the offline client, never
            # a running systemd or an actual OpenVeyra installation.
            for major in (17, 21):
                service = f"openveyra-{major}.service"
                (units / service).write_text("[Unit]\nDescription=synthetic fixture\n[Service]\nExecStart=/bin/false\n[Install]\nWantedBy=multi-user.target\n")
                subprocess.run(["systemctl", "--root", tmp, "--no-reload", "enable", service],
                               check=True, capture_output=True)
            wants = root / "etc/systemd/system/multi-user.target.wants"
            selected = wants / "openveyra-21.service"
            selected_target = selected.readlink()
            removed = wants / "openveyra-17.service"
            self.assertTrue(removed.is_symlink())
            (units / "openveyra-17.service").unlink()
            call = self.fixture_postrm(root)
            for phase in ("remove", "purge"):
                call(phase)
                self.assertFalse(removed.is_symlink())
                self.assertEqual(selected.readlink(), selected_target)
                self.assertTrue((units / "openveyra-21.service").is_file())

    def test_bundled_configuration_preserves_selection_on_missing_tools(self):
        builder = (ROOT / "packaging/linux/build-deb.sh").read_text()
        # Render only the final postinst alternatives branch. Earlier account,
        # credential and service steps are intentionally not executed.
        blocks = re.findall(r'(?m)^cat >> "\$STAGE/DEBIAN/postinst" <<EOF\n.*?^EOF$',
                            builder, re.DOTALL)
        self.assertEqual(len(blocks), 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "DEBIAN").mkdir()
            shim = root / "shim"
            shim.mkdir()
            log = root / "calls"
            alternatives = shim / "update-alternatives"
            alternatives.write_text('#!/bin/bash\nprintf "%s\\n" "$*" >> "$CALLS"\n')
            alternatives.chmod(0o755)
            runtime = root / "jdk-17"
            bin_dir = runtime / "app-jdk/bin"
            bin_dir.mkdir(parents=True)
            env = dict(os.environ, STAGE=tmp, INSTALL_DIR=str(runtime), JDK_MAJOR="17",
                       PATH=str(shim), CALLS=str(log), LABEL="DEV-FIXTURE-NOT-FOR-RELEASE")

            def render():
                path = root / "DEBIAN/postinst"
                path.write_text("")
                subprocess.run(["/bin/bash", "-e", "-c", blocks[0]],
                               env=dict(env, PATH=os.environ["PATH"]), check=True)
                return path

            def call(path, phase):
                log.write_text("")
                result = subprocess.run(["/bin/bash", "-e", str(path), phase], env=env, capture_output=True)
                return result.returncode, log.read_text().splitlines()

            postinst = render()
            self.assertEqual(call(postinst, "abort-remove"), (0, []))
            self.assertEqual(call(postinst, "configure"), (1, []))
            for missing in ("java", "javac"):
                for tool in ("java", "javac"):
                    (bin_dir / tool).touch(mode=0o755)
                (bin_dir / missing).chmod(0o644)
                self.assertEqual(call(postinst, "configure"), (1, []))
                (bin_dir / missing).unlink()
                self.assertEqual(call(postinst, "configure"), (1, []))
                (bin_dir / missing).mkdir()
                self.assertEqual(call(postinst, "configure"), (1, []))
                (bin_dir / missing).rmdir()
                (bin_dir / missing).touch(mode=0o755)
            self.assertEqual(call(postinst, "configure"), (0, [
                f"--install /usr/bin/openveyra-java openveyra-java {bin_dir}/java 17 "
                f"--slave /usr/bin/openveyra-javac openveyra-javac {bin_dir}/javac"]))
            # An intentionally incomplete preview must remove its own stale
            # registration even if leftover executable files exist.
            env["LABEL"] = "INCOMPLETE_DEV_PACKAGE"
            postinst = render()
            self.assertEqual(call(postinst, "configure"), (0, [
                f"--remove openveyra-java {bin_dir}/java"]))


    @unittest.skipUnless(shutil.which("update-alternatives"), "Debian alternatives utility required")
    def test_removed_files_and_remaining_manual_selection_in_isolated_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for directory in ("etc/alternatives", "var/lib/dpkg/alternatives", "var/log", "usr/bin"):
                (root / directory).mkdir(parents=True)

            def alternatives(*args):
                # The maintainer command operates on a fresh fixture root only.
                return subprocess.check_output(
                    ["update-alternatives", "--root", tmp, "--log", str(root / "var/log/alternatives.log"), *args],
                    stderr=subprocess.STDOUT, text=True)

            for major in (8, 17, 21):
                base = f"/opt/openveyra/jdk-{major}/app-jdk/bin/"
                (root / base.lstrip("/")).mkdir(parents=True)
                for tool in ("java", "javac"):
                    (root / (base + tool).lstrip("/")).write_text("synthetic")
                alternatives("--install", "/usr/bin/openveyra-java", "openveyra-java",
                             base + "java", str(major), "--slave", "/usr/bin/openveyra-javac",
                             "openveyra-javac", base + "javac")

            alternatives("--set", "openveyra-java", "/opt/openveyra/jdk-17/app-jdk/bin/java")
            # Unrelated group, with its own links and state, must stay intact.
            (root / "usr/bin/example-fixture").touch()
            alternatives("--install", "/usr/bin/example", "example", "/usr/bin/example-fixture", "1")
            other = alternatives("--query", "example")

            def remove(major):
                base = f"/opt/openveyra/jdk-{major}/app-jdk/bin/"
                # dpkg has removed files before postrm: do not rely on either binary.
                for tool in ("java", "javac"):
                    (root / (base + tool).lstrip("/")).unlink()
                for _ in range(2):  # remove then purge, idempotent
                    alternatives("--remove", "openveyra-java", base + "java")
                self.assertEqual(alternatives("--query", "example"), other)

            def selected(major, mode):
                for tool in ("java", "javac"):
                    link = root / f"etc/alternatives/openveyra-{tool}"
                    self.assertEqual(str(link.readlink()), f"/opt/openveyra/jdk-{major}/app-jdk/bin/{tool}")
                self.assertIn(f"Status: {mode}", alternatives("--query", "openveyra-java"))

            selected(17, "manual")
            remove(8)
            selected(17, "manual")
            remove(17)
            selected(21, "auto")
            remove(21)
            for tool in ("java", "javac"):
                self.assertFalse((root / f"etc/alternatives/openveyra-{tool}").is_symlink())
                self.assertFalse((root / f"usr/bin/openveyra-{tool}").is_symlink())
                self.assertFalse((root / f"usr/bin/{tool}").exists())


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("cc"), "dpkg-deb and C compiler required")
class ServiceLayoutTest(unittest.TestCase):
    def test_major_specific_unit_and_maintainer_scripts(self):
        with tempfile.TemporaryDirectory() as path:
            root = pathlib.Path(path)
            copy_registry(root)
            builder = root / "packaging/linux/build-deb.sh"
            builder.parent.mkdir(parents=True)
            shutil.copy2(ROOT / "packaging/linux/build-deb.sh", builder)
            shutil.copytree(ROOT / "packaging/sandbox", root / "packaging/sandbox")
            for name in ("collector", "enterprise", "cli", "security-core", "shield-core", "ai-gateway", "agent-flow", "agent"):
                target = root / name / "target"
                target.mkdir(parents=True)
                (target / f"openveyra-{name}-fixture.jar").write_bytes(b"synthetic, not executable")
            alternatives = root / "alternatives"
            for path in ("etc/alternatives", "var/lib/dpkg/alternatives", "var/log", "usr/bin"):
                (alternatives / path).mkdir(parents=True)
            def select(*args):
                subprocess.run(["update-alternatives", "--root", str(alternatives), *args],
                               check=True, capture_output=True)
            def assert_pair(major):
                for tool in ("java", "javac"):
                    choice = alternatives / f"etc/alternatives/openveyra-{tool}"
                    self.assertEqual(str(choice.readlink()), f"/opt/openveyra/jdk-{major}/app-jdk/bin/{tool}")
                    self.assertFalse((alternatives / "usr/bin" / tool).exists())
            for major, port, version in ((8, 18088, "0.1.0"), (17, 18017, "0.1.0-0rc2"), (21, 18021, "0.1.0")):
                subprocess.run(["bash", str(builder), version, str(major), str(port) if major == 21 else "",
                                str(root / "agent/target/openveyra-agent-fixture.jar")], check=True, capture_output=True)
                package = root / f"target/installers/openveyra-{major}_{version}_amd64.deb"
                dest = root / f"extract-{major}"
                subprocess.run(["dpkg-deb", "-R", str(package), str(dest)], check=True, capture_output=True)
                actual = subprocess.check_output(["dpkg-deb", "-f", str(package), "Version"], text=True).strip()
                self.assertEqual(actual, version)
                expected_hash = hashlib.sha256(b"synthetic, not executable").hexdigest()
                self.assertEqual(expected_hash, subprocess.check_output(
                    ["dpkg-deb", "-f", str(package), "X-OpenVeyra-Collector-SHA256"], text=True).strip())
                self.assertIn(f"packageVersion={version}", (dest / f"opt/openveyra/jdk-{major}/openveyra-runtime.properties").read_text())
                launcher = (dest / f"usr/local/bin/openveyra-{major}").read_text()
                self.assertIn(f'-Dopenveyra.port="{port}"', launcher)
                unit = (dest / f"lib/systemd/system/openveyra-{major}.service").read_text()
                for expected in (f"User=openveyra-{major}", f"Group=openveyra-{major}", f"OPENVEYRA_PORT={port}",
                                 f"ReadWritePaths=/var/lib/openveyra/jdk-{major}", f"EnvironmentFile=/etc/openveyra/jdk-{major}.env",
                                 "NoNewPrivileges=true", "UMask=0077"):
                    self.assertIn(expected, unit)
                for script in ("postinst", "prerm", "postrm"):
                    f = dest / "DEBIAN" / script
                    subprocess.run(["bash", "-n", str(f)], check=True)
                    self.assertTrue(f.stat().st_mode & 0o111)
                binary_dir = dest / f"opt/openveyra/jdk-{major}/bin"
                for binary in ("openveyra-linux-isolate", "openveyra-seccomp-filter"):
                    self.assertTrue((binary_dir / binary).stat().st_mode & 0o111)
                self.assertIn("Suggests: bubblewrap (>= 0.8)", (dest / "DEBIAN/control").read_text())
                postinst = (dest / "DEBIAN/postinst").read_text()
                self.assertIn(f'useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "openveyra-{major}"', postinst)
                self.assertNotIn("chown -R", postinst)
                self.assertNotIn("systemctl start", postinst)
                self.assertIn(f'ENV_FILE="/etc/openveyra/jdk-{major}.env"', postinst)
                self.assertIn("od -An -N32 -tx1 /dev/urandom", postinst)
                self.assertIn('ln -T -- "$tmp" "$ENV_FILE"', postinst)
                self.assertIn('0:600:1', postinst)
                self.assertIn("Environment=OPENVEYRA_BANKING_MODE=true", unit)
                prerm = (dest / "DEBIAN/prerm").read_text()
                self.assertIn(f'systemctl stop "openveyra-{major}.service"', prerm)
                self.assertIn('case "$1" in', prerm)
                self.assertNotIn("update-alternatives", prerm)
                # Exercise the generated commands without invoking service or user management.
                args = postinst.split("update-alternatives ", 1)[1].replace("\\\n", " ").splitlines()[0]
                bin_dir = alternatives / f"opt/openveyra/jdk-{major}/app-jdk/bin"
                bin_dir.mkdir(parents=True)
                for name in ("java", "javac"):
                    (bin_dir / name).touch(mode=0o755)
                select(*shlex.split(args))
                assert_pair(major)
                self.assertNotIn("rm -rf", (dest / "DEBIAN/postrm").read_text())

            select("--set", "openveyra-java", "/opt/openveyra/jdk-17/app-jdk/bin/java")
            select(*shlex.split(args))
            assert_pair(17)
            remove = (root / "extract-17/DEBIAN/postrm").read_text().split("update-alternatives ")[1]
            select(*shlex.split(remove.splitlines()[0]))
            assert_pair(21)


if __name__ == "__main__":
    unittest.main()
