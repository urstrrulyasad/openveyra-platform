# Community Edition: native Linux engineering previews

Each installer contains **one selected application JDK** (8, 11, 17, 21 or 25), a separate source-built Java 21 management runtime, Community tooling, embedded H2 and Studio. No preinstalled Java or separate Java download is required. The private management runtime never replaces the selected application JDK.

## Build the candidate matrix

In GitHub Actions, choose **Community Edition native Linux release candidates**, select the `main` branch and choose a candidate such as `0.1.0-rc.1`. The candidate version must match the platform POM's base version. Set **Create a draft** if you want a draft GitHub prerelease after all five installers pass. Leaving it off only generates workflow artifacts.

The workflow builds each application runtime from its configured upstream source pin, verifies native artifact provenance and checksums, derives a private management runtime from the native Java 21 build, compiles Studio and the platform, and creates five bundled Linux amd64 DEBs. Each is installed and smoke-tested in a disposable runner without relying on an external Java runtime. A manifest binds the package to the platform and upstream source revisions. Corresponding OpenJDK source archives and notices accompany the packages. A draft is created only when every job succeeds; an existing release is not overwritten.

## Install in an isolated evaluation environment

Download the appropriate JDK-major DEB from a successful candidate workflow's artifacts. Verify its SHA-256 against the manifest (or the aggregate SHA256SUMS attached to a draft release). For example, for Java 21:

```sh
sudo apt install ./openveyra-community-0.1.0-rc.1-jdk21-linux-amd64.deb
/opt/openveyra/jdk-21/app-jdk/bin/java -version
openveyra-21 doctor --json
openveyra-21 status
openveyra-21 studio
```

Follow the documented configuration and authentication instructions for the management service. Use the per-major executable for side-by-side installations. Remove the package using `sudo apt purge openveyra-21`.

## Qualification boundaries

This is an **unsigned engineering preview, not a public production release**. Installer internal versions remain the development platform base version, so these builds are not production upgrades. Checksums verify integrity, not a producer's cryptographic identity. Native Windows EXE/MSI, release signing, security-patched source baselines, complete corresponding-source and license review, compatibility suites (including any applicable commercial TCK), independent security assurance, and clean-machine lifecycle qualification remain separate gates. Do not use a candidate in banking production.
