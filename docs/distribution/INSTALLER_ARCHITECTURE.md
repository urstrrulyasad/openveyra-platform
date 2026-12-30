# OpenVeyra — Installer & Distribution Architecture

## Approved Release Artifacts
1. `OpenVeyra-<version>-windows-x64.exe` — Standard EXE bootstrapper (default JDK 21 + core + Studio + agents)
2. `OpenVeyra-<version>-windows-x64.msi` — Enterprise MSI (GPO / SCCM / MECM / Intune silent install, repair, upgrade, rollback, uninstall)
3. `openveyra_<version>_amd64.deb` — Standard Debian/Ubuntu package (optional hardened systemd service)
4. `OpenVeyra-<version>-offline-windows-x64.exe` — Complete Offline Windows bundle (all 5 LTS JDKs + offline rules/OSV)
5. `openveyra-offline_<version>_amd64.deb` — Complete Offline Linux bundle (all 5 LTS JDKs + offline rules/OSV)
6. Optional signed JDK companion packs: `openveyra-jdk-<major>-<os>-<arch>.ovpack`
7. Optional signed offline AI model packs: `openveyra-ai-<model>.ovpack`

## Zero External Prerequisites
Standalone installs **do not require** Docker, Kubernetes, Helm, external PostgreSQL, Python, Node.js, internet access, or external AI services.
- Default single-node storage: embedded pure-Java **H2** (`FleetStore` abstraction).
- Optional Enterprise HA storage: **PostgreSQL 16**.
- Optional container/Helm deployment: preserved under `deploy/` as a non-mandatory enterprise target.

## Tooling Notes
- **Windows:** WiX Toolset v4 (`packaging/windows/openveyra.wxs`) + EXE bootstrapper (`packaging/windows/build-windows.ps1`). Verify exact `jpackage` ↔ WiX v4 compatibility on the Windows CI runner before locking release builds (WiX v3/v4 CLI flags differ across JDK 17 vs. JDK 21+ `jpackage`).
- **Linux:** `dpkg-deb` packaging (`packaging/linux/build-deb.sh`) with hardened non-root systemd unit (`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`).
