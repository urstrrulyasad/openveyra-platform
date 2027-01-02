# Local signed-update verification and staging

Community Edition's optional management CLI can verify a detached Ed25519
manifest against a separately trusted operator key and anti-rollback floor.
Verification and staging never download, extract, execute or install an update.
The separate, explicit Linux administrator transaction is described below.
For Windows see [offline MSI maintenance](WINDOWS_MSI_MAINTENANCE.md).

**Trust setup is an operator responsibility.** Supply a trusted Ed25519
X.509 SubjectPublicKeyInfo public key (DER or PEM), its expected key ID, and
the current protected state file initialized at the independently known installed sequence.
Do not obtain the trusted key or anti-rollback floor from the candidate
bundle. Protect those files against unauthorized changes; missing or invalid
state is refused. An engineering-preview release with SHA-256 checksums alone
is not a signed update and cannot pass this command.

A detached manifest is strict ASCII, one property per line, exactly these seven
fields (no duplicates or unknown fields):

```text
product=openveyra
versionSequence=<monotonic positive integer>
versionLabel=<release label>
keyId=<expected key identifier>
payloadSha256=<64 hexadecimal characters>
expiresAtEpochMs=<UTC epoch milliseconds>
signatureBase64=<detached Ed25519 signature in standard base64>
```

The signer must use the platform's `UpdateVerifier.Manifest.canonicalBytes()`.
The state format is the existing `PersistentAntiRollbackStore` format, with
exactly one `seq=<installed sequence>` and zero or more distinct
`revoked=<key id>` rows. The candidate sequence must exceed the protected
floor and the manifest must be unexpired and not revoked.

Initialize the protected state once as described below, then verify without changing files (Linux uses the selected version-specific CLI,
e.g. `openveyra-21`):

```sh
openveyra update --verify-signed --manifest manifest.txt --payload installer.deb \
  --public-key trusted-public.pem --key-id release-key-1 --state protected-state.txt
```

Add `--stage /trusted/local/parent/new-stage` to copy a bounded payload into
a private staging directory and verify the exact copied bytes. Upon
successful verification the command atomically publishes the new directory
containing only `payload.bin` and `manifest.txt`. An existing destination,
invalid signature, expired/replayed/revoked candidate, unsafe file or malformed
metadata is refused. The caller must control the destination parent. A
failure does not activate any code, advance the sequence or modify an
existing installation. No archive is extracted. The operation makes no
network calls. It does not trust filenames, labels or checksums alone.

Use `update --verify <file> --sha256 <digest>` only for **integrity** (not
publisher authentication). The signed command never accepts an arbitrary
manifest-supplied trust key or silently falls back to checksum-only matching.

## Cooperative anti-rollback persistence

The Java management-side store now supports explicit, one-time provisioning
with `PersistentAntiRollbackStore.initialize(path, installedSequence)`.
The installed management CLI exposes the same operations (use the
version-specific command name on Linux):

```sh
openveyra update state init --state /trusted/local/update-state --installed-sequence 1
openveyra update state status --state /trusted/local/update-state --json
openveyra update state revoke --state /trusted/local/update-state --key-id retired-release-key
```

Supply the actual independently known installed sequence, not a value from
an untrusted candidate. Revocation is intentionally permanent; verify the
key identifier before committing it. These are local OS-administrator
operations, not remote network endpoints. There is no reset, un-revoke,
or automatic activation from the state commands.

The parent must be an existing trusted local directory. Initialization
creates an owner-only state and permanent sibling lock marker; it refuses
an existing state or marker. Ordinary construction now requires both files
to already exist and parse successfully. Missing, damaged, or incomplete
state requires administrator-controlled recovery, never automatic recreation.
Do not delete the lock marker or copy older state over a newer one.

Each read/update under the store API reloads an exact validated snapshot while
holding the stable OS file lock. Concurrent writers cannot lower the sequence
or forget revocations. Writes use private random temporary files, force file
contents to disk, and require atomic rename (no non-atomic fallback).
By default, signed verification and staging now require the initialized, owner-only
state and permanent lock marker. The final payload hash, expiration check and
create-only publication (if requested) are serialized with cooperating floor and
revocation writers. The clock is checked again after hashing. These operations
do not advance the floor. A candidate staged before a later revocation or floor
advance may become invalid; activation must reverify it under the protected
lifecycle transaction.

For an independently provisioned legacy read-only snapshot, add the explicit
`--snapshot-only` flag to verification. This mode reports `protectedState:false`
and cannot be combined with `--stage`. Do not initialize a new floor over an
existing or lost protected state to bypass this restriction.

This is cooperation-based protection for processes that use this store, not
hardware-backed protection from a privileged or same-identity attacker.
Existing externally provisioned state remains readable only in the explicit verification-only snapshot mode.
The new mutable store requires deliberate provisioning; never use
initialization to reset a previously installed floor. On incomplete provisioning
retain the marker and recover only from an independently trusted floor.
Full power-loss durability, same-principal tamper resistance, and external
OS administrator/key governance are separate qualification gates.

## Explicit Debian upgrade and recovery (engineering preview)

The Linux administrator command upgrades an existing amd64 OpenVeyra DEB of
the same JDK major, **not** a first installation. This runs dpkg, including
package maintainer scripts, as root. It is not a remote operation. Keep an
independent management runtime and CLI outside the target installation.
For activate-deb and recover-deb the CLI refuses a JVM, management code,
classpath, working directory or retained package/key/state paths inside
the selected installation, including redirected aliases. Use a trusted
external maintenance CLI or an independently installed, compatible sibling
JDK management CLI. Keep the signed inputs and state outside the selected
package tree; an interrupted operation may replace or remove that tree.
The checks are read-only and do not prohibit separate read-only inspection.
Back up and stop the service first, quiesce clients, and prevent other
package managers, maintenance jobs and trust changes from running concurrently.
Ensure independent recovery of user data; the transaction restores packages,
not an application database.

Use two administrator-controlled directories, each containing a signed
manifest.txt and its exact owner-only payload.bin. The previous signed
package must match the installed version and current positive sequence.
Keep this original package from installation; staging normally refuses a
sequence at or below the floor. Both signatures must still be valid under the
same trusted key. Each versionLabel must equal the full dpkg Version and the
new package version must increase. Use absolute canonical paths rooted in
root-owned, non-group/world-writable directories. Never source trust material
from the candidate. Unsigned development installers alone do not qualify.

    openveyra update activate-deb 21 /root/ov/next /root/ov/prior /root/ov/release.der release-key-1 /root/ov/state --confirm-offline

The offline confirmation flag alone is not proof the service has stopped.
On a booted systemd host the CLI requires the selected openveyra-MAJOR.service
to be loaded, inactive and dead with main PID zero. It checks at preflight,
immediately before installing either package and again before accepting the
result, including interrupted recovery. Active, masked, absent, ambiguous
or unqueryable units are refused. The CLI never stops the service for you.
Keep starts and other maintenance excluded for the entire operation: these
checks are snapshots, not a lock on systemd or on manually started processes.

Without a running systemd manager, package-only images are supported only
when the selected major has no packaged or administrator unit in the checked
system paths, no service configuration and no service data directory. A
remaining per-major unit drop-in or boot enablement link under
`multi-user.target.wants` / `multi-user.target.requires` is also service
evidence, even if the referenced unit was removed. These known paths are
checked without following a dangling final link; sibling JDK artifacts are
not a reason to refuse the selected JDK. Do not
remove state to make a check pass. If the service or manager state becomes
uncertain during a transaction, automatic repair is withheld. Preserve the
pending marker, resolve service state and use the recovery procedure below.

The protected lock covers both payload checks, package identity and current
installation checks, replacement, verification and floor commit. New direct
native transactions record a NATIVE_V2 journal binding both canonical signed
statements (including version labels, payload digests and expiry) and the
independently provisioned verification key fingerprint. A different key
with the same identifier or a re-signed changed statement cannot resume
the interrupted transaction. The retained
signed package pair is authenticated again after preflight and before a
successful commit. Recovery rechecks only the required prior or committed
candidate package after its installed-state check, and confirms the original
journal before clearing it. A changed payload or journal leaves an uncertain
operation uncommitted or the committed floor unchanged. Keep the original
files immutable throughout maintenance: these boundary checks do not lock
the package files against other processes. Checks cover
dpkg status/architecture/version and file verification, package properties,
both Java executables and the management archive. This does **not** start a
service or prove application readiness. After a successful commit, review
the package and perform the normal service health and data checks.

Exit 0 means committed or explicit prior confirmation/restoration; exit 3
means a failed candidate left or was replaced by the verified previous package.
Exit 2 means refusal or an uncertain result:
inspect package manager state and the protected sibling .state.pending
marker (for a state filename of state). If the native dpkg wait times out
or is interrupted, or its input pipe cannot be closed reliably, the command
does not forcibly terminate dpkg or attempt automatic rollback. The
original package operation may still be running. Before any recovery, ensure
no package operations or post-install scripts are still running. Resolve any
dpkg lock or database issues through normal system administration. Keep the
marker intact and invoke the same command with **recover-deb** instead of
activate-deb. Use exactly the original package pair and trust material.
Recovery confirms the exact retained prior package without replay when it
is already installed, or restores the authenticated prior at the unchanged
sequence when an exact signed candidate is verified installed. It checks
only the committed candidate at the newer sequence; it cannot lower the
protected sequence. A candidate replacement during the same authenticated
invocation that completed but failed layout checks may still be restored,
provided the observed selected package status matches that attempted candidate.
Unrecognized versions, same-version prior drift, absent/partial installations
not attributable to the completed attempt, unsafe paths, or uncertain package
queries need manual review instead of automatic reinstall or downgrade.
Both original manifests, the trusted key and journal are still required.
Only for explicit recovery, a positively absent payload.bin in the unneeded
stage may be tolerated: the candidate when the exact prior installation is
confirmed at the prior floor, or the prior package at the committed floor.
An installed candidate at the prior floor requires both original signed
payloads and exact candidate installation evidence before explicit restoration.
It also requires evidence that the prior and candidate embedded H2 engine
and full ordered migration layout are exactly identical. The previous package
must not introduce a schema downgrade merely because the service is currently
stopped. Identical authenticated collector archive digests are sufficient
for this layout gate. For different collector bytes, retain the prior
collector JAR before upgrading (copy the package's installed
bin/openveyra-enterprise.jar into an independent protected location). For
explicit interrupted candidate recovery only, append:

    --prior-collector /root/ov/previous-collector.jar

Use the original recover-deb arguments including --confirm-offline before
this option. The retained JAR must be an absolute, canonical, root-controlled
regular file outside the target installation and match the collector SHA-256
from the authenticated prior DEB. Its bounded archive layout must match the
verified installed candidate's H2 engine digest and every numbered migration
name and digest exactly. Added, removed, changed or renumbered migrations and
changed H2 engine bytes are refused; physical ZIP entry order is irrelevant.
No DEB contents are unpacked by this check. Keep the retained JAR and both
signed package files immutable throughout maintenance. Missing or differing evidence
leaves the journal and sequence unchanged for independent offline recovery.
Do not supply this option for exact-prior confirmation, committed confirmation,
activation or read-only inspection; these paths do not need it.

If that candidate ever started, do not run package-only restoration until an
administrator has independently established database compatibility or restored
a suitable authenticated offline backup. Matching embedded H2 layouts are
not proof of unchanged H2 contents, compatibility with external/custom
migrations, or absence of application-level data changes.
The CLI does not open or alter the database and cannot establish that the
candidate never started.
The required payload must authenticate;
a present unsafe path (including a dangling link) or uncertain absence
is refused. Activation and read-only inspection still require both files.
An expired or revoked recovery key needs independent operator intervention.
A legacy three-line native journal predates exact statement/key binding and
is not eligible for inspection or recovery with this CLI version. Preserve
its bytes, state, lock and original signed packages and key. A qualified
administrator should independently verify the original evidence and use the
trusted maintenance CLI version that created the journal, if available.
Never replace the marker, initialize new state, or downgrade the installed
package to make the journal compatible; otherwise stop for manual review.
Never use this to reset the floor. Recovery is not protection from disk
failure or a hostile root user.

#### Read-only inspection of interrupted DEB maintenance

After confirming no package manager or maintainer scripts are running,
use the original signed pair and trusted key from the original root
maintenance session. Invoke a trusted independent management JVM and CLI
outside the target installation (never its bundled runtime):

    openveyra update inspect-deb 21 /root/ov/next /root/ov/prior /root/ov/release.der release-key-1 /root/ov/state --json

Inspection requires the exact pending native journal, both authenticated
payloads, matching selected DEB architecture, name and version ordering,
and a confirmed offline service before and after read-only package
queries. Both packages must carry the signed collector digest field.
The installed collector/runtime must match the selected retained package
and pass the existing dpkg and layout checks. There is no install, repair,
service-control, journal cleanup or floor change.

- CONFIRM_PREVIOUS: the prior signed package is still verified installed,
  and its prior floor remains. A later **explicit** recover-deb rechecks the
  exact prior installation and can clear the marker without replaying dpkg.
  Inspection itself does not clear anything.
- CONFIRM_COMMITTED: the signed candidate is verified installed and its
  sequence has already been committed. Downgrade is not eligible.

If the candidate appears installed but the previous floor remains, or the
installation is absent, partially configured, ambiguous or the service
state cannot be confirmed, inspection refuses (exit 2). Preserve evidence
and review manually. This deliberately conservative read-only check does
not itself authorize explicit recovery. Exit 0 is a point-in-time
observation with activationPerformed=false, never permission to change
the package. The command does not lock dpkg or systemd, inspect customer
data or establish schema downgrade safety. Keep the independent backup
and recovery plan; native lifecycle and power-loss checks remain separate.

The Studio **Update recovery → Separate direct MSI or DEB inspection** panel
can review the bounded (1 KiB) UTF-8 JSON offline. Select **Linux DEB** before
importing the exact `inspect-deb --json` stdout. Studio distinguishes the
reported previous installation from a committed candidate, displays only
fixed fields, and never invokes package commands or reads protected state.
The same three fields are used by direct MSI inspection, so the selected
installation type is operator-supplied context, not proof of origin.
For an intended matching operation, also import the read-only
`update state recovery --state STATE_FILE --json` observation. Studio
compares phase/action compatibility only: RESTORE_PREVIOUS allows the
CONFIRM_PREVIOUS; CHECK_COMMITTED allows CONFIRM_COMMITTED. Studio may display
older DEB REINSTALL_PREVIOUS receipts as legacy evidence, but cannot pair
them for next-step guidance; obtain a fresh inspect-deb receipt. Older
MSI REINSTALL_PREVIOUS receipts are likewise legacy evidence under the
[current direct MSI recovery policy](WINDOWS_MSI_MAINTENANCE.md); an
absent machine product cannot prove unchanged per-user H2 data.
Other phases (including EXE and legacy native phases), a contradictory
action, or simultaneous EXE and direct-native reports withhold next-step
guidance. Preserve evidence and recheck independently on the maintenance
host; clear unrelated inspections before comparing. The state receipt has
the installed sequence but no JDK major; the native inspection has the
JDK major but no sequence or adapter identity. Even compatible phases
cannot prove matching sequence, installation, identity, time or journal.
Neither report proves authenticity, current state, or recovery eligibility; keep the
original trusted inputs and independently recheck them locally. No files are
uploaded or retained; switching type, invalid replacement, leaving the tab,
or disconnecting clears the report.

#### Collector identity and embedded database history

Use packages built with the X-OpenVeyra-Collector-SHA256 DEB control field.
The signed payload covers this digest. The adapter checks the installed
collector against the retained DEB, not just its version label. Missing
metadata is not inferred: keep the original maintenance CLI and signed
pair for recovery of any earlier pending transaction.

Before committing a replacement, while the service remains offline, the
adapter compares the two collectors without running either one. The H2
driver must be byte-identical. Existing numbered H2 SQL migrations must
retain their names and bytes, starting at V1 without gaps. Only additional
consecutive versions are accepted. A confirmed layout mismatch after a
completed signed candidate installation can restore the prior signed package
without advancing the floor, but only for the known attempted candidate.
An already intact prior installation is confirmed without dpkg replay. For
interrupted candidate restoration (not same-invocation rollback), the prior
collector evidence must prove identical H2 engine and exact full migration
layout, as described above. An ambiguous package, schema or IO failure leaves
the marker for manual review. The
check does not inspect a live database, validate new SQL semantics, authorize
schema downgrade or cover custom Flyway locations. Verify a backup and
test the actual data migration separately before service restart.

The separate Windows installer transaction, hardware-backed state, production
signing and power-loss qualification remain out of scope for this adapter.

### Inspect a possible interruption without changing packages

    openveyra update state recovery --state /root/ov/state --json

The local CLI reads the protected sequence and pending marker together under
one lock. It never runs the package manager, prints package hashes or signing
key IDs, removes the marker or changes the floor. Exit 0 means CLEAR (no
marker), **not** proof of a healthy installation. Exit 2 requires attention:

- RESTORE_PREVIOUS: the protected sequence still identifies the previous
  version. Confirm no installer process remains active before recovery.
- CHECK_COMMITTED: the new sequence was recorded. Verify that installed
  version with the original signed pair; never manually lower the floor.
- BUNDLE_PENDING: [operator-managed Windows EXE maintenance](WINDOWS_BUNDLE_EVIDENCE.md)
  was prepared. Determine whether the exact original or candidate is installed
  before confirmation. Neither direct MSI nor Debian recovery applies.
- BUNDLE_COMMITTED: the Windows EXE sequence was advanced. Confirm only
  the exact new candidate to finish cleanup; do not downgrade.
- LEGACY_NATIVE: a legacy three-line direct package journal matches the
  protected floor but lacks exact signed-statement and verification-key
  binding. This version refuses inspection or recovery. Preserve all evidence
  and use the matching trusted maintenance CLI only after independent review.
- MANUAL_REVIEW: marker data is unsafe, inconsistent, malformed or the key
  was revoked. Preserve operator state and investigate before proceeding.
- An invalid or missing protected state or lock can prevent the report
  itself. Treat any error as unknown, never clear.

The marker is evidence of an incomplete operation, not an authorization.
Recovery still requires the signed packages and protected key material.
Initialization refuses a surviving marker even if both other files are gone.

### Check a candidate and its rollback package together

    openveyra update verify-pair NEXT_DIR PRIOR_DIR release.der release-key-1 STATE --json

Use private directories containing manifest.txt and owner-only payload.bin.
Keep the original signed package at installation time for PRIOR_DIR; staging
an upgrade does not recreate it. Supply the independently trusted public key
and expected signing key ID. This read-only command verifies both signatures,
expiry times, payloads, revocation and sequence ordering against locked local
state. The previous package must match the installed sequence, and any
pending transaction blocks the check. Exit 2 means the pair was not verified.

Success is not a native installer compatibility or health check. It grants
no activation permission, does not lower the sequence, and does not execute
either payload. The installer must independently revalidate at activation.
