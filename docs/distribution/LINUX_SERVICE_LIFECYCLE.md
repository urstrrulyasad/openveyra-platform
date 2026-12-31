# Linux side-by-side services

Each JDK-specific package uses its own system account (`openveyra-8`,
`openveyra-11`, `openveyra-17`, `openveyra-21`, `openveyra-25`), port, unit,
installation path and H2 data directory. Services bind to loopback by default.
The installer never starts a new service before its credentials are configured.

For a development JDK 21 installation, provision a root-owned, mode 0600
`/etc/openveyra/jdk-21.env` containing distinct strong
`OPENVEYRA_READ_TOKEN` and `OPENVEYRA_INGEST_TOKEN` values (do not commit them).
Then use `sudo systemctl start openveyra-21` if the management service is wanted.
Ordinary bundled Java execution does not require the service.

Upgrade or reinstall stops only the selected service. After review of the new
configuration and backup, start it explicitly. Removing the package stops and
disables that service; persisted H2, operator-owned environment file, and service
account are deliberately retained, including on purge. Deleting those assets is
a separate operator decision. Existing old development fixtures using the shared
`openveyra` account need a stopped-service backup and explicit owner migration
before installing the new package; the installer refuses to recursively reassign
an existing database across service identities.

The CI integration job installs 8, 17 and 21 together, checks actual service
users, distinct ports, read-token rejection across services and H2 file access
restrictions, reinstalls 17, then purges only 17 while 8 and 21 remain running.
It is a disposable Ubuntu runner test, not a clean-machine production upgrade,
rollback, or Windows qualification.
