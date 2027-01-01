# Windows local Studio (development installer)

Install the JDK-specific EXE/MSI, then select **OpenVeyra JDK 21 Studio**
(or the selected major) in the Start menu. The existing `openveyra studio`
command launches the bundled private management runtime when necessary and
opens Studio. It never changes global JAVA_HOME. The application JDK remains
usable independently of management software.

This starts a non-elevated, per-user loopback process, not a Windows service.
The launcher provisions `%LOCALAPPDATA%\OpenVeyraStudio\jdk-<major>`
with a private Windows ACL and unique random ingest/read credentials.
Banking Mode is on by default for this local startup, with embedded H2 and
no external AI fallback or external database. Existing unapproved ACLs
or malformed credentials fail closed rather than silently reset. Do not
put state on a shared/network profile or use an elevated user to manage
someone else's installation.

Copy the read token from the private `read-token` file identified by the
launcher into Studio's token box. The launcher never prints the token itself,
passes it in command arguments or sends it to an unrelated port listener.
The ingest token is distinct and used only to configure the existing
telemetry agent. Studio remains an authenticated localhost application.

For headless use, `openveyra studio --start --no-browser` starts or reuses the
local management instance, and `openveyra studio --no-browser` only displays
the URL. `openveyra studio --stop` stops the verified local management
process; stop before repairing/upgrading/uninstalling the package. The launcher
matches the recorded process's start time and installed executable and checks
the exact loopback listener's PID via Windows netstat before opening Studio.
A conflicting listener is refused. Uninstall preserves per-user H2 and token
files. Removal of user data is a separate explicit operator action.

The Windows CI fixture exercises the actual MSI-created shortcut, first-run
startup, access ACLs and separate credentials, reuse, occupied-port rejection,
stop and restart preserving H2, and uninstall preserving data. The development
fixture is unsigned and not a qualified production release. Windows service
provisioning, shared machine multi-user Studio, graceful shutdown qualification,
signed binaries, and clean-machine/versioned upgrade qualification remain
separate work. Privileged OS administrators and same-user processes are
outside the local ACL trust boundary.

### Rotate one local credential

Use the same installed JDK launcher, Windows account and port configuration
that started Studio. Stop the managed instance before changing either file.

    openveyra.cmd studio --stop --no-browser
    openveyra.cmd studio --rotate-token read

Use **ingest** instead of **read** for the telemetry credential. The command
validates both private files and the stopped state under the launcher lock,
then replaces only the requested role via a private, same-directory atomic
move. It does not open a browser, start a service, change H2 or print the
secret. Update affected clients from the corresponding private file and
restart Studio. Previously configured clients for that role need the new
value. This cannot revoke credentials on independently launched processes.
