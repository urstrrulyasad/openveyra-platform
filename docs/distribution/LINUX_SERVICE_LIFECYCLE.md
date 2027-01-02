# Linux side-by-side services

Each JDK-specific package uses its own system account (`openveyra-8`,
`openveyra-11`, `openveyra-17`, `openveyra-21`, `openveyra-25`), port, unit,
installation path and H2 data directory. Services bind to loopback by default.
The installer generates separate strong local read and ingest credentials on a fresh install, but never starts or enables a service automatically.

For a development JDK 21 installation, the package provisions a root-owned,
mode 0600 `/etc/openveyra/jdk-21.env` with distinct random
`OPENVEYRA_READ_TOKEN` and `OPENVEYRA_INGEST_TOKEN` values if no file exists.
Existing private files are preserved exactly; symlinks, linked files, unsafe
ownership or permissions are refused. The default service policy is loopback
and Banking Mode. To use Studio, run `sudo systemctl start openveyra-21` and
`openveyra-21 studio`. Read the private environment file using an authorized
local editor (e.g. `sudoedit /etc/openveyra/jdk-21.env`) and enter only its
read token into Studio. Never commit or log credentials.
Ordinary bundled Java execution does not require the service.

Upgrade or reinstall stops only the selected service. After review of the new
configuration and backup, start it explicitly. Removing the package stops and
disables that service; persisted H2, operator-owned environment file, and service
account are deliberately retained, including on purge. Deleting those assets is
a separate operator decision. Existing old development fixtures using the shared
`openveyra` account need a stopped-service backup and explicit owner migration
before installing the new package; the installer refuses to recursively reassign
an existing database across service identities. Configuration checks both the
database and agent workspace directories before provisioning the account or
changing storage ownership. Existing non-directory objects, symbolic links
(including dangling links), and directories belonging to another service
account are refused. The per-JDK service root must also resolve to its
expected physical package path; a physical leaf reached through a symbolic-link
ancestor is refused before account or ownership changes. Recover the original physical directories and migrate
ownership in an exclusive, backed-up maintenance window before retrying.
These checks do not provide protection against concurrent directory writers.

The CI integration job installs 8, 17 and 21 together, checks actual service
users, distinct ports, read-token rejection across services and H2 file access
restrictions, reinstalls 17, then purges only 17 while 8 and 21 remain running.
It is a disposable Ubuntu runner test, not a clean-machine production upgrade,
rollback, or Windows qualification.

## Select an application Java without replacing the host Java

A fully bundled DEB registers a separate Debian alternatives group:
`openveyra-java` and its paired `openveyra-javac`. Automatic mode selects the
highest installed OpenVeyra major. Manual selection survives package upgrades;
removing the selected major lets Debian choose among remaining candidates.
The package unregisters its pair only in the removal/purge post-removal
hook, not before dpkg removes files. An aborted pre-removal step therefore
does not deliberately discard the manually selected major. This is not a
promise of rollback after files have already been removed. The generic
launcher may temporarily be unavailable between file removal and hook
completion; use only the remaining version-specific launchers during
maintenance. Inspect and repair interrupted dpkg transactions before using
the selected launcher. This follows the
[Debian maintainer script lifecycle](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html)
and the [alternatives removal semantics](https://manpages.debian.org/bookworm/dpkg/update-alternatives.1.en.html).
The system java and javac groups, JAVA_HOME, per-major launchers, and private
management runtimes are not changed.

    update-alternatives --query openveyra-java
    sudo update-alternatives --config openveyra-java
    openveyra-java -version
    openveyra-javac -version
    sudo update-alternatives --auto openveyra-java

## Offline APT snapshot for engineering previews

Direct dpkg installation does not require a repository. For a local mirror,
use a trusted build machine with dpkg-dev, GnuPG, gzip, a preconfigured
test signing key and a new destination under a trusted parent. Supply one
reviewed amd64 DEB per major. Never sign untrusted inputs. For example:

    bash packaging/linux/build-apt-preview.sh ./preview "$TEST_KEY_FINGERPRINT" target/dist/jdk*/*.deb

The script publishes nothing. It produces a flat snapshot with Packages,
Packages.gz, Release, InRelease and Release.gpg. APT checks SHA-256 package
hashes through the signed index; this is not an individual installer signature
or production qualification. The snapshot expires after 14 days. Build a new
snapshot instead of disabling expiration. Distribute the public key separately,
verify its fingerprint out of band and scope the key to this repository only.
Example source for a snapshot copied to /srv/ov-preview:

    deb [arch=amd64 signed-by=/etc/apt/keyrings/ov-preview.gpg] file:/srv/ov-preview ./

Use an explicit package selection (e.g. apt install openveyra-21); this
repository sets NotAutomatic. Do not disable signature verification.

## Replace a single local service credential

For the standard two-line configuration created by the package, work in an
exclusive maintenance window. Do not run upgrades, service starts, or other
configuration editors concurrently. For example, for the JDK 21 collector:

    sudo systemctl stop openveyra-21.service
    sudo /usr/local/bin/openveyra-21 service rotate-token read

Use ingest instead of read to replace only the agent credential. The launcher
selects the per-major unit and file, not an operator-supplied path. Neither
credential is printed. Use an authorized local secret-handling workflow to
update only the affected clients from the root-only file before explicitly
starting the unit. Old credentials for that role cease to work on restart.
Other JDK installations are not modified. No copy of the old token is kept.

The command requires effective UID 0 and checks systemd twice for a loaded,
inactive, dead unit with no main PID. It locks the original private file and
replaces it atomically after rechecking identity and content. This advisory
lock coordinates rotations, not systemd or independent administrator actions.
Missing units, unsafe paths, links, loose permissions, unexpected ownership,
duplicate credentials, and custom environment files are refused. For custom
configurations use your existing administrator-managed procedure. After an
interruption or an unconfirmed rotation, inspect the protected configuration
before retrying: publication can precede directory synchronization.

## Open Studio from a Linux desktop

Fully bundled DEBs add an Applications entry for each installed major, for
example **OpenVeyra JDK 21 Studio**. On desktops with xdg-open it opens the
package's default loopback URL in your browser. Run it as your normal
desktop user, not as root. It accepts no arguments, carries no token and
does not start, enable or elevate the collector. If the unit is inactive,
check its status with the administrator; notify-send is optional.

The service must already be running and ready at the packaged port.
The unit's active state alone does not authenticate the web server. Verify
the local address and service before entering a read token. For a custom
port use the terminal launcher with an explicit port, e.g.
openveyra-21 studio --port 18021 --no-browser. Neither a desktop nor a
browser is required for command-line use. Removing a package removes its
menu entry independently of the remaining installed JDKs.
