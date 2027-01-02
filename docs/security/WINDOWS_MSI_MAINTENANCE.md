# Offline Windows MSI maintenance (engineering preview)

The optional Windows adapter uses the same signed-pair journal as Debian.
It targets **direct MSI installs only**, not Burn/EXE-managed products,
portable installations or a first installation. The current identity allowlist
is the x64 Community DEV preview package and its per-JDK upgrade code.
Unsigned development fixtures are not a trusted update source. This path
requires a separately provisioned operator signing key and signed manifests;
it is not a production signing or Windows qualification claim.

## Before activation

1. Back up application data, stop Studio, and stop JVMs using the target.
   Use an already elevated maintenance session and a separate trusted
   Java 17+ CLI installation **outside** the target. Do not run from the
   target directory. Keep other installers and directory writers out of the
   maintenance window. This command cannot coordinate with arbitrary installers.
   Activation and recovery also refuse a detectable running executable under
   the selected JDK's installation directory (including its private Studio JVM).
   A sibling JDK's executable does not itself block maintenance. Rechecks before
   package execution and before confirming state retain the journal when a target
   executable appears mid-transaction. No process is stopped or terminated.
   These checks use available executable paths only: missing process metadata,
   redirected paths, externally hosted code and processes starting later are not
   ruled out. Exclusive operator downtime and backups remain mandatory.
2. Use standard x64 Windows paths on local NTFS. Under
   C:\Program Files\OpenVeyra Maintenance\jdk-21 (use the selected major),
   provision an administrator-controlled tree with no writable access for
   untrusted principals, links, junctions or redirected directories. Use a
   single trusted administrator identity for private state and both payloads.
   The command never requests elevation, changes system policy or fetches tools.
   Windows PowerShell 5.1 and Windows Installer COM must be available.
3. Provision `release.der` from an independent trusted source. Keep the current
   protected state in the file named `state`, with its original .state.lock.
   Follow [state provisioning](OFFLINE_UPDATE_STAGING.md) once at the
   independently known installed sequence. Never reinitialize pending state.
4. Supply candidate/manifest.txt and candidate/package.msi, and the original
   previous/manifest.txt and previous/package.msi. Each package.msi must
   contain the exact signed bytes (the staging payload.bin can be renamed in
   this private directory). Use owner-only ACLs for the payloads and state.
   Both signed manifests must identify the same independently selected key,
   use exact three-part MSI versions, and remain valid throughout maintenance.
   The signed pair is checked again after preflight and before commit. During
   recovery, the required retained package is reverified after the product
   check and the original journal is rechecked before clearing it. Changed
   files after a native action leave the journal intact rather than assigning
   a false success; keep all package writers excluded throughout maintenance.
   This checks operator Ed25519 signatures, not Microsoft Authenticode.

## Explicit local commands

    openveyra update activate-msi 21 release-key-1 --confirm-offline
    openveyra update recover-msi 21 release-key-1 --confirm-offline

The first command uses fixed offline locations and verifies both payloads
under the state lock. It checks MSI identity, embedded cabinets, numeric
version ordering, distinct product codes, installed registration and runtime
files. It requires the bundled candidate to place RemoveExistingProducts
inside the [Windows Installer rollback transaction](https://docs.firegiant.com/wix/schema/wxs/majorupgrade/)
and reject [disabled rollback](https://learn.microsoft.com/en-us/windows/win32/msi/rollbackdisabled).
Only then can Windows Installer run the signed package. Package code
executes with administrator privileges; use only trusted signing keys.

- **0**: committed installation confirmed, or explicit recovery confirmed
  the previous product. Check the printed outcome. No service is started.
- **3**: activation failed but the previous installation was confirmed;
  the protected sequence was not advanced.
- **2**: refused or uncertain. Inspect Windows Installer and the protected
  journal. Do not reset state, discard a pending marker or blindly retry.
  Timeout or a reboot request is not a clean installer failure. The local
  wait does not terminate a live MSI process on timeout, interruption or
  failure to close its stdin. Synthetic adapter tests cover these paths
  with independently retained per-JDK journals; native Windows interruption
  and reboot qualification remain separate.

After an interruption, first ensure no installer is running and resolve
pending OS restarts. Use recover-msi only with the original signed pair.
New direct transactions bind both exact canonical signed statements and the
trusted verification key fingerprint in a NATIVE_V2 marker; replacing the
key under the same ID or re-signing a changed statement is not recovery.
A legacy three-line native marker is reported as LEGACY_NATIVE, and this
CLI version refuses inspection and recovery. Preserve the original marker,
state, lock and signed material. After independent review, a qualified
administrator can use the trusted maintenance CLI version that wrote it,
if available. Do not reset state, replace the marker or downgrade the
installed package to bypass the refusal.
At the prior sequence, explicit interrupted recovery confirms only the exact
prior MSI installation. When both related registration and installation
directory are absent, the CLI refuses reinstallation: their absence does
not establish the compatibility of retained per-user H2 data. Windows Studio
uninstall preserves its per-user data under LocalAppData, including data
belonging to accounts other than the elevated maintenance account. A
candidate that previously ran may have migrated that database. An empty or
absent installation directory (or empty current user profile) is not evidence
that schema is unchanged. Preserve the signed pair, lock, journal and all
user data for independent offline recovery review. This version does not
provide authenticated collector schema evidence for explicit absent-family
rollback. Do not delete data, reinstall a prior version blindly, or lower the
protected floor to bypass the refusal.

Only automatic rollback within the same exclusive signed activation may
reinstall the prior MSI if the candidate returned a completed fatal error
(1603), the selected family and target are independently observed absent,
and process and ownership checks remain satisfied. An interrupted
wait, reboot requirement, claimed successful native installation followed
by absence, or later explicit recovery does not qualify. At the newer
sequence recovery checks the committed installation only. A different,
damaged or uncommitted newer installation requires manual intervention:
there is no forced uninstall or downgrade.
Both original manifests, the trusted key and journal are still required.
Only for explicit recovery, a positively absent package.msi in the unneeded
stage may be tolerated: the candidate when the exact prior product is
confirmed at the prior floor, or the prior package at the committed floor.
Both-absent interrupted recovery is refused even if both payloads remain. The required payload must authenticate;
a present unsafe path (including a dangling link) or uncertain absence
is refused. Activation and read-only inspection still require both files.
Neither operation restores customer data. File and registration checks are
not a service health test. Native lifecycle and power-loss qualification
remain separate from the Java adapter tests.

## Inspect interrupted direct MSI maintenance without changes

After independently confirming no installer is running, no reboot is
pending, and that the maintenance window is still exclusive, run:

    openveyra update inspect-msi 21 release-key-1 --json

This read-only inspection requires a matching pending native-pair journal,
both valid signed MSI payloads, the same per-JDK protected maintenance
root and trusted key, and the same external elevated CLI. It checks both
MSI product identities, the candidate rollback guard, current sequence
and consistent observations from two installed-family queries; it refuses related
Burn registrations. It is not blocked merely by a detectable live target executable; it does not confirm maintenance downtime. It does not inspect or change customer databases,
run any installer, advance the floor, or clear the pending marker.

For Studio review, import the direct MSI inspection and the intended
matching read-only state recovery receipt. RESTORE_PREVIOUS is compatible
only with CONFIRM_PREVIOUS; CHECK_COMMITTED only
with CONFIRM_COMMITTED. Older MSI REINSTALL_PREVIOUS receipts are legacy
observations, not current guidance; obtain a fresh inspect-msi report. Incompatible phases and mixed EXE/direct-native
inspection reports withhold next-step guidance. The reports have no shared
sequence, JDK major, adapter identity or journal identifier. Even compatible
phase/action values do not authenticate the pair or authorize maintenance.

- CONFIRM_PREVIOUS: previous product matches while the prior floor remains.
- Both related product queries and the installation directory reporting
  absence while the prior floor remains is a refusal (exit 2), not a
  REINSTALL_PREVIOUS action. This version cannot establish prior schema
  compatibility from machine product state alone.
- CONFIRM_COMMITTED: new product matches an already committed floor.
  Downgrade is not eligible.

The offline Studio **Update recovery** panel can review this JSON when you
select **Windows direct MSI (not EXE)** under **Separate direct MSI or DEB
inspection**. Import the bounded CLI stdout only. The same field layout is
used by the DEB inspection, so Studio does not verify that the report came
from MSI, from this host, or from the current maintenance window. It cannot
confirm or reinstall a package; the original trusted inputs and explicit
local verification remain necessary. The report is held in memory only and
cleared on invalid replacement, installation-type change, tab exit or disconnect.

The JSON includes the selected JDK major, nextAction, and
activationPerformed=false. Exit 0 is point-in-time guidance only, not
permission to proceed. Exit 2 means uncertainty or refusal; keep all
evidence and review manually. Do not treat a missing package or expired
signature as permission to reset state. A later explicit recover-msi
operation rechecks its own requirements and may perform a native package
operation. The inspection does not change its recovery contract. Real
Windows lifecycle and interruption qualification remain separate.

## Check for an EXE-managed installation first

    openveyra update bundle-status 21 --json

This read-only Windows x64 check needs no package, maintenance key or
candidate process. It checks the operating system's 32- and 64-bit uninstall
registrations for the current account and machine. It matches the per-major
bundle GUID in the four [WiX 5 registration code fields](https://github.com/wixtoolset/wix/blob/v5.0.2/src/burn/engine/registration.h),
including related or incomplete installations, without running uninstall
commands or returning registration details.

- RELATED_BUNDLE: stop. Do not manage the inner MSI separately or remove
  registration keys. This guard also applies to recovery and confirmation.
- NONE_DETECTED: no matching registration was seen. This is **not** proof
  of a direct MSI install. Confirm the original installation method and
  backup independently. Other users' registrations and missing or damaged
  registry data cannot be ruled out.
- Exit 2: unknown or unsupported. Do not proceed.

An exit of 0 only means the query ran. Both outcomes have
activationPerformed=false. The direct MSI adapter checks for related EXE
registrations both before and after inspecting the installed product.
A registration detected during preflight prevents a new journal from being
created. During replacement, rollback or committed-product confirmation,
a late registration or failed query leaves the existing journal intact.
Keep the maintenance window exclusive: these checks do not lock the registry.
EXE recovery is not provided by this command. Burn's [cached engine and
complete bundle](https://docs.firegiant.com/wix/tools/signing/) are different
artifacts. Never treat the signed hash of one as authentication of the other.
