# OpenVeyra Community Edition — get started

OpenVeyra is an independent OpenJDK-based distribution with optional local
management tools. Choose **one installer for the Java version your application
requires**. The five targets are 8, 11, 17, 21 and 25. Windows x64 has offline
EXE/MSI formats; Debian/Ubuntu amd64 has a DEB. Each complete installer contains
the application JDK (including the compiler), Java 21 private management
runtime, Studio, telemetry agent, and CLI. You do not install Java separately.

## Download and verify

Visit [Downloads](https://urstrrulyasad.github.io/openveyra-platform/downloads.html)
or [GitHub Releases](https://github.com/urstrrulyasad/openveyra-platform/releases).
If no candidate has been published, there is no public installer to download yet.
Maintainers can build the full matrix with the
[Community candidate workflow](distribution/COMMUNITY_PREVIEW_RELEASE.md).
Download only the intended JDK and OS installer and verify its hash against
the corresponding SHA-256 manifest. A checksum by itself does not authenticate
an unsigned publisher. The initial candidates are engineering previews, for
isolated non-production evaluation only.

## Install and use ordinary Java

Example for JDK 21; substitute the selected major consistently.

**Windows:** run the selected EXE or MSI (not both). In PowerShell:

```powershell
$ov = Join-Path $env:ProgramFiles 'OpenVeyra\jdk-21'
& "$ov\app-jdk\bin\java.exe" -version
& "$ov\app-jdk\bin\javac.exe" -version
& "$ov\app-jdk\bin\java.exe" -jar application.jar
```

**Debian/Ubuntu:** install the downloaded DEB, then run Java:

```bash
sudo dpkg -i ./openveyra-community-0.1.0-rc.1-jdk21-linux-amd64.deb
/opt/openveyra/jdk-21/app-jdk/bin/java -version
/opt/openveyra/jdk-21/app-jdk/bin/javac -version
/opt/openveyra/jdk-21/app-jdk/bin/java -jar application.jar
```

Use your normal IDE or application server and set its project JDK to
`app-jdk`. You can set JAVA_HOME/PATH for your own application environment if
needed. The installer does not globally replace Java or force monitoring,
AI, a database server or any subscription. Different JDK majors can coexist.

### Check the installation

Run the installed CLI with **doctor --json**. A complete application JDK
requires both its Java launcher and its own compiler. If the launcher is
present but the compiler is missing, empty, non-executable or linked outside
the expected location, doctor reports **APP_COMPILER_NOT_BUNDLED** and exits
with code 2. The appCompilerBundled field checks file layout and permissions
only. It never starts javac or falls back to a compiler from PATH. Check the
specific compiler version separately as shown above. Repair the installation
from a trusted package rather than copying a binary from another JDK.
Windows Studio management still requires the bundled Java runtime and UI,
not the compiler. You can stop a managed instance before the repair.

If **studioBundled** is true but **studioAssetsReady** is false, the index
is present but its startup files failed a layout check. With both runtimes
healthy, doctor reports **STUDIO_ASSETS_INCOMPLETE** (exit 2) and status
shows the same reason. Repair using a trusted package. This checks the
generated page's main script, styles and direct module preloads for nonempty
files in the same bundle. It does not verify signatures, load lazy routes,
start a service or contact a browser.

## Optional monitoring and local Studio

Windows users open **OpenVeyra JDK 21 Studio** from Start. It starts a private
per-user local collector with embedded H2 and unique read/ingest credentials.
The read token is in `%LOCALAPPDATA%\OpenVeyraStudio\jdk-21\read-token`.
Use only that token in the Studio token field.

Linux users explicitly start the preinstalled local service:

```bash
sudo systemctl start openveyra-21
openveyra-21 studio
```

Open the displayed localhost URL. An authorized operator reads the private
`/etc/openveyra/jdk-21.env` (e.g. `sudoedit`) and enters only
`OPENVEYRA_READ_TOKEN` in Studio. Use the distinct ingest token for monitored
applications. The default ports for JDK 8/11/17/21/25 are
18088/18011/18017/18021/18025. The service is not started by the installer.

To monitor your own application, explicitly opt in by adding the supplied
agent before `-jar`. Configure the loopback endpoint and ingest token in the
application's private environment rather than putting secrets in arguments.
For example in PowerShell (same Windows user that started Studio):

```powershell
$env:OPENVEYRA_ENDPOINT = 'http://127.0.0.1:18021/api/v1/metrics'
$env:OPENVEYRA_TOKEN = (Get-Content -Raw "$env:LOCALAPPDATA\OpenVeyraStudio\jdk-21\ingest-token").Trim()
try {
    & "$ov\app-jdk\bin\java.exe" "-javaagent:$ov\bin\openveyra-agent.jar" -jar application.jar
} finally {
    Remove-Item Env:OPENVEYRA_TOKEN,Env:OPENVEYRA_ENDPOINT
}
```

On Bash:

```bash
(
  export OPENVEYRA_ENDPOINT=http://127.0.0.1:18021/api/v1/metrics
  read -rsp 'Ingest token: ' OPENVEYRA_TOKEN; echo
  export OPENVEYRA_TOKEN
  /opt/openveyra/jdk-21/app-jdk/bin/java \
    -javaagent:/opt/openveyra/jdk-21/bin/openveyra-agent.jar -jar application.jar
)
```

Never commit or log credentials. Use a separate, appropriately protected
service environment for persistent applications. Telemetry failure must not
stop the application; monitoring is not a firewall or automatic protection
for arbitrary Java code.

## Useful optional commands

Windows: use `& "$ov\openveyra.cmd" <command>`. Linux: use `openveyra-21`.
No separate install, discover or Java-download command is required.

| Command | Purpose |
|---|---|
| `doctor` | Check the actual installed JDK, management runtime and Studio |
| `studio` | Open the management console |
| `diagnose --pid <PID> --allow-attach` | Read VM version only on an authorized non-banking host with explicit local opt-in (see [diagnostic policy](RUNTIME_DIAGNOSTICS.md)) |
| `scan --file application.jar` | Produce a CycloneDX inventory; supply `--osv-db <file>` for offline advisory matching |
| `optimize` | Advisory tuning for the CLI JVM by default; explicitly select an observed JVM with --instance and --port |
| `update state init/status/revoke` | Provision, inspect and permanently revoke keys in a protected local state file (never reset or activate). |
| `jdk list` | Enumerate local application JDK metadata, including side-by-side OpenVeyra installations. |
| `jdk home` / `jdk run -- ...` | Resolve the selected JDK and explicitly run its Java executable; no machine-wide PATH change. |
| `jdk verify <file> --sha256 <digest>` | Check archive integrity only. |
| `update --verify-signed` | Verify an offline signed update with independently trusted key and initialized protected anti-rollback state; optional create-only staging; explicit snapshot-only mode cannot stage ([guide](security/OFFLINE_UPDATE_STAGING.md)) |
| `manage recovery h2-backup` | Back up a stopped local embedded database ([recovery guide](COMMUNITY_H2_RECOVERY.md)) |
| `--help` | Show all optional commands |

An empty advisory result is not proof of safety. The packaged local service
uses Banking Mode by default; external AI is blocked. Provider catalogs do not
mean that provider credentials or agent automation are enabled end-to-end.
Use only documented, explicitly wired security controls. See the
[security limitations](handover/SECURITY_LIMITATIONS.md).

## Stop or remove

Windows: stop the local collector using `openveyra.cmd studio --stop` from
its installation directory, then uninstall from Installed Apps.
Linux: `sudo systemctl stop openveyra-21`, followed by
`sudo dpkg --purge openveyra-21` when removal is intended.
Uninstall deliberately preserves user data and credentials; back them up and
remove them separately only when you intend to destroy them. Never use an
engineering preview for a banking production deployment.

For installation details, see [Windows Studio](distribution/WINDOWS_LOCAL_STUDIO.md)
and [Linux service lifecycle](distribution/LINUX_SERVICE_LIFECYCLE.md).


### Side-by-side Java selection

The optional management CLI discovers the installed `jdk-N/app-jdk` layout
on Windows and Linux without treating the private management runtime as
an application JDK. Inventory is metadata-only; the explicit run command
also probes the selected executable before invoking it.

```sh
openveyra jdk list
openveyra jdk use 21
openveyra jdk pin 17 .
openveyra jdk home --project .
openveyra jdk run --project . -- -version
openveyra jdk rollback
```

On Linux, use the installed version-specific CLI name (e.g. `openveyra-21`).
The nearest valid project pin overrides the global preference. If no
installation matches or multiple installations match, resolution refuses
rather than silently choosing a runtime. Pin the exact version or specify
`--root <trusted-install-directory>` to narrow the search. Use only trusted
local JDKs; discovery does not authenticate publishers. The run command
launches only the selected Java executable with literal arguments, sets
JAVA_HOME/PATH for that child only, and propagates its exit code. It never
changes OS defaults, starts AI, or modifies an installed runtime.

### Explain or safely change a local Java selection

For a project without a local pin, run `openveyra jdk pin-installed 17 --project .`.
This records the full release version of the only matching local application JDK,
not a path or a user default. Use `--root <trusted-dir>` to narrow discovery;
repeat that option with `jdk home` or `jdk run` for nonstandard locations.
Missing or ambiguous matches, malformed release metadata, existing pins (including
links), and filesystems without hard-link support prevent creation. A nested
project pin overrides an inherited pin without modifying its parent. This checks metadata and the physical launcher path, not executable contents
or the publisher.

    openveyra jdk explain --project . --json
    openveyra jdk select-installed 21
    openveyra jdk rollback-installed

Explain reports the nearest project pin, user default or built-in fallback,
the previous default and matching installation paths. It exits 0 for one
match or 2 for missing/ambiguous choices. Explain is an advisory, best-effort
view of the inventory; malformed candidates may be omitted. Actual home/run
resolution and checked preference changes use strict discovery and refuse
that uncertainty instead of silently selecting another runtime. An inaccessible
search root or candidate is not evidence of absence; confirmed absent optional
roots remain supported. Narrow the
trusted search root if a separate installation has damaged metadata. Its
JSON can contain local paths;
do not post it publicly without reviewing it.

Unlike the preference-only use/rollback commands, select-installed and
rollback-installed require a unique match in local discovery metadata.
These checked preference changes and explicit application resolution refuse
malformed or linked release metadata, including conflicting JAVA_VERSION
declarations. The selected bin directory and Java launcher must resolve to
their physical paths inside the chosen JDK. A link to another runtime, such as
the private management runtime, cannot change or consume the preference.
Unix multiply-linked launchers are refused, as in selected launcher integrity
review. Canonical aliases of the entire trusted JDK home remain supported.
These checks assume a trusted installation and no concurrent writers;
they do not authenticate its executable contents. Narrow the trusted search root if a different
installation has damaged metadata; the ordinary inventory remains best-effort.
Selection records the exact version; rollback restores the previous preference
as originally specified (exact version or major). A missing or ambiguous rollback destination leaves
the current and previous preferences intact. A project pin still wins.
All three commands accept --root followed by a trusted search directory
for that invocation only. The root is not persisted. No Java process is
launched by these checked preference operations. The separate jdk run command probes the
selected binary before running it. These commands never change OS PATH,
system alternatives or JAVA_HOME.

In protected Studio, **JDKs → Project JDK selection → Plan a checked local
JDK preference change** uses an imported `jdk explain --project . --json`
baseline to prepare one operation: a new exact-version project pin, an
exact-version user default, or the recorded rollback. A report with an active
project pin hides whether that pin is inherited and what user default is
effective, so the handoff is intentionally unavailable there. No path from
the report is retained or placed into a command. The exact target is supplied
by the operator after trusted local inventory review. If nonstandard roots
are needed, specify the same root in your own terminal for every step.

Confirm the baseline locally before changing anything; stop if the checked
CLI refuses the operation. Save a new `jdk explain --project . --json` result
after success. The local after-change review compares preference source,
requested version, previous default and unique resolution with the prepared
operation. Equal metadata does not authenticate the reports, prove the same
project or host, establish runtime safety or prove that a change occurred.
No command is executed, no package is installed or downgraded, and no reports
are transmitted or stored by Studio. Editing the intent or replacing the
baseline invalidates the handoff and any pending after-change read.

### Check the selected application launcher digest

    openveyra jdk verify-selection --project . --sha256 EXPECTED_JAVA_SHA256 --json

Replace the placeholder with the independently trusted digest of the exact
application `bin/java` or `bin/java.exe`, not the archive or private
management runtime. Use the same trusted local `--root` as explain when
needed. This command requires unique project resolution and hashes only
the selected regular, non-symlink launcher (64 MiB limit, 10-second
hash-processing deadline). It refuses detected file or selection changes,
and requires one exact version declaration in bounded, physical release
metadata. Integrity-specific discovery refuses unsafe or malformed candidate
metadata; narrow to a trusted explicit root if needed. It does not execute
the selected launcher or use its environment JVM options. A stalled
filesystem itself is outside this deadline guarantee. On Unix it also
refuses hardlinked launchers. No OS or JDK preferences change.

Exit 0 means MATCH against the supplied digest; exit 2 reports MISMATCH,
MISSING, AMBIGUOUS, or a refusal. No substitute launcher is hashed.
The optional redacted JSON contains only source, requested/selected version,
major, resolution, match count and result; no path, digest, process output
or publisher claim. Import it in Studio's JDK selection review to compare
with a prior explain snapshot. The report is not authenticated and agreement
does not mean the same host/installation. A digest match is not whole-JDK
integrity, publisher authentication, runtime health or permission to execute
a program.

### Optimize a selected monitored JVM

`openveyra optimize --self --json` describes only the local CLI JVM.
To review a monitored application, use its instance UUID from Studio and
the configured loopback collector port:

    openveyra optimize --instance INSTANCE_UUID --port 8080 --json

The command prompts for the collector's read token without echoing it. It
uses only the selected latest retained sample from the authenticated local
inventory, rejects missing or malformed targets (no fallback to self), and
does not follow redirects or proxies. Replace the placeholder with the exact
UUID and adjust the port for your installation. Stale samples older than
15 minutes, duplicate selected instances, and oversized inventory responses
are refused. GC percentage is cumulative GC time divided by JVM uptime,
not an interval or exact pause measurement. Unknown heap maximum or zero
uptime produces unavailable/null ratios. Collector samples cannot establish
CPU count or actual JDK flag compatibility; advice is for operator review
only. Neither mode changes any settings.

### Compare tuning experiments

Use Studio → Performance to export 3–20 pairs of measured results, then run
`openveyra optimize --compare experiment.json --json` for an offline
[regression and rollback review](PERFORMANCE_EXPERIMENTS.md#compare-repeated-measurements-offline).
This is separate from live JVM advice. A successful comparison is not an
approval and never changes any JVM.
