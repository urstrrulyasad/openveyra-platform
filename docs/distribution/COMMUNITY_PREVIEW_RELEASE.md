# Community Edition: native Windows and Linux engineering previews

The Community candidate workflow builds **one platform installer per selected
application JDK**. Available targets are JDK 8, 11, 17, 21 and 25 for Windows
x64 (offline EXE and MSI) and Linux amd64 (DEB). Each installer physically
bundles its chosen Java runtime and the separate Java 21 management runtime.
No system Java or external database is mandatory.

## Build the candidate matrix

In GitHub Actions, choose [Community Edition native Windows and Linux release
candidates](https://github.com/urstrrulyasad/openveyra-platform/actions/workflows/community-preview.yml),
select the main branch, and enter a candidate such as 0.1.0-rc.1. The version
must match the platform POM base version. A native build can be lengthy and
consume CI build minutes/storage. Set **Create a draft** only if you want an
unsigned draft prerelease after the complete matrix succeeds. Leaving it off
creates verified workflow artifacts only (the default); nothing is published automatically.

Linux and Windows native builds run from the same checked-out platform
revision and pinned OpenJDK sources. The workflow verifies each source bundle,
creates the private native JDK 21 jlink management image, builds the platform
and Studio, and installs and smoke-tests all fifteen installer files on
disposable CI runners. The installed-product checks exercise real application-JDK telemetry, read/ingest role isolation, Banking Mode, PID diagnosis and offline advisory matching; Linux uses the installed systemd service and generated credentials. A final assembly job requires all ten platform/JDK
manifests, the five DEBs, five MSIs, five EXEs, exact source pins, and matching
per-file SHA-256 hashes. Identical corresponding source archives are deduplicated
by full SHA-256, with distinct provenance and manifest references preserved.
After artifact download, a separate final integrity gate revalidates all ten manifests against the checked-out platform revision, source pins, candidate identity, exact file inventory and checksums before draft creation. Unlisted, unreferenced, missing or tampered assets are refused. A draft is never created for a partial matrix or by overwriting an existing
release. PR-triggered validation uses synthetic fixtures, not native candidate
compilation or release publication.

## Install the engineering preview

Choose the intended JDK major and OS from a successful candidate's complete
matrix artifact or the authorized draft. Verify the SHA-256 manifest and
corresponding source/provenance. For example, for JDK 21:

Linux (Debian/Ubuntu amd64):

```bash
sha256sum -c SHA256SUMS
sudo dpkg -i openveyra-community-0.1.0-rc.1-jdk21-linux-amd64.deb
/opt/openveyra/jdk-21/app-jdk/bin/java -version
sudo systemctl start openveyra-21
```

Windows: run openveyra-community-0.1.0-rc.1-jdk21-windows-x64.exe or its MSI
with the equivalent SHA-256 verification. The bundled Java is available under
Program Files/OpenVeyra/jdk-21/app-jdk/bin. Start OpenVeyra JDK 21 Studio from
the Start menu whenever required. Do not install both formats of the same
package as separate JDKs. For full usage, including direct Java execution and optional monitoring, see [Community Quickstart](../COMMUNITY_QUICKSTART.md).

## Qualification boundary

This workflow creates an **unsigned engineering preview, not a public
production release**. The unified native matrix completed for
[RC2 at b257fe9](https://github.com/urstrrulyasad/openveyra-platform/actions/runs/53131723133),
which produced an unsigned 161-asset draft. That draft is not a current-main build.
Future candidate builds include the native package versions produced by
`scripts/candidate_package_version.py`: for example, `0.1.0-rc.3` becomes
Debian `0.1.0-0rc3` and MSI/Burn `0.1.3`. The same-source versioned development
upgrade/downgrade and coexistence tests passed; this is not cross-source or
cross-schema lifecycle qualification. The earlier RC2 remains unchanged.
Checksums establish integrity, not the producer's cryptographic identity. Production signing, security maintenance, corresponding-source
and license review, full compatibility suites (including any applicable
commercial TCK), independent security assurance and clean-machine lifecycle
qualification remain separate gates. Do not use these packages in banking
production.
