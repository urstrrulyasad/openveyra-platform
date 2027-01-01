# Native Community candidate package versions

The candidate name is not just an asset filename. The release workflow maps the
candidate to independently checked native installer versions before building.

For platform base `M.m.p` and candidate `M.m.p-rc.N`:

- DEB: `M.m.p-0rcN`. This is newer than the legacy unrevisioned developer
  package `M.m.p`, and older than the reserved eventual stable `M.m.p-1`.
- Windows MSI and Burn: `M.m.(p*1000+N)`. Windows Installer compares three
  integer version fields, so a fourth component would not safely distinguish
  upgrades. Reserve the per-patch slot 999 for an eventual stable release.

Bounds: M and m 0–255; p 0–64; N 1–998, canonical decimal without leading
zeros. Values outside these ranges are rejected rather than silently truncated.
The candidate must match the repository POM's base platform version.

Example: `0.1.0-rc.3` becomes DEB `0.1.0-0rc3` and MSI/Burn `0.1.3`.
Existing RC1/RC2 artifacts were engineering previews with unversioned internal
package metadata; this mapping applies to newly built candidates only. Never
relabel an existing candidate as a new version.

The optional development build flags `--package-version` (DEB) and
`-PackageVersion` (physically bundled MSI/EXE) change installer metadata without
changing the Maven artifact version. These are development-only parameters;
ordinary Java use still needs no additional runtime dependencies.

The Linux lifecycle gate tests an upgrade and explicit downgrade of JDK 17,
holding neighboring JDK 8 and 21 collectors running. The Windows gate tests a
JDK 8 MSI upgrade and refusal of the older MSI, holding the other management
processes running. Both use the same code snapshot with different package
versions: they exercise package-manager lifecycle, service isolation and data
retention, not compatibility of arbitrary future database schemas. An operator
must back up state before any real version change. Secure update trust and
anti-rollback state are separate from these explicit development package tests.
