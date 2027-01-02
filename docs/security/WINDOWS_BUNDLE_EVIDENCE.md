# Windows EXE recovery evidence (offline, read-only)

An EXE installation is not a direct MSI installation. Use this check to
compare a retained and a proposed set of files with two independently
signed inventories. Nothing is installed, rolled back or authorized.
The input directories and their ancestors must be private, stable, and
controlled by a trusted operator. Do not mix these records with MSI update
payloads or an existing pending transaction.

## Produce review inputs on the trusted build machine

For each version obtain the final x64 bundle, detached engine and sole
embedded MSI from a trusted build. Inspect the [WiX chain and identifiers](https://docs.firegiant.com/wix/tools/wixexe/),
including the package version, per-JDK upgrade codes and registration IDs.
Verify that the retained engine and MSI actually belong to that bundle.
Use the exact **BundleId** and MSI **ProductCode**, not upgrade codes.
This step requires independent build evidence. Never launch an installer
to collect metadata.

Place the three artifacts as bundle.exe, engine.exe and embedded.msi in a
new private directory. The optional Python helper takes the reviewed facts,
hashes those files and writes a new unsigned payload.bin without overwrite:

    python3 tools/burn_inventory.py STAGE 21 1.2.3 BUNDLE_ID PRODUCT_CODE

For WiX 5 DEV outputs, add **--manifest PATH_TO_MANIFEST_XML** to the
command above. Before creating payload.bin, this cross-checks the registration,
both families, the sole vital machine MSI, its attached container and the
embedded payload's size and SHA-512 digest against embedded.msi. A disabled
rollback chain, external payload or certificate-only payload is refused.
Use the original [WiX build's extracted manifest](https://github.com/wixtoolset/wix/blob/v5.0.2/src/wix/WixToolset.Core.Burn/Bundles/CreateBurnManifestCommand.cs)
from a private build workspace. Only use the pinned build tool on a trusted
output, never on a third-party executable. This XML comparison cannot prove
the manifest came from a particular executable, authenticate a publisher or
authorize running the installer.

Without the option the helper only formats the record. Use only for a reviewed,
single-MSI chain. Inspect its ASCII output, set owner-only permissions and
obtain a separate authorized manifest.txt following the
[offline update format](OFFLINE_UPDATE_STAGING.md). Its payload digest must
cover the exact record, **not just the EXE**. Bind the same three-part
versionLabel to the record. No private key is accepted by the helper.
Keep the original signed record and all three files.

## Check the pair on a maintenance host

    openveyra update verify-bundle-pair 21 NEXT_DIR PRIOR_DIR release.der release-key-1 STATE --json

The current protected sequence must match the retained record. Both records
must use the independently chosen key and pass expiry, signature and
revocation checks. The new sequence and numeric package version must
increase, bundle and product IDs must be distinct and the bundle and MSI
digests must change. Both records require the selected major's upgrade codes,
exact field order and LF endings. All six artifacts must match their signed
digests. A shared engine version is allowed. No paths are accepted from the
signed record. Missing, linked or empty artifact files are refused.

Exit 0 means that the supplied evidence matches only. Exit 2 means refusal.
A successful check does not verify the installed registry, actual cached
engine, Authenticode or rollback transaction. It cannot authenticate the
relationship of the three files beyond the signing authority's attestation.
Do not use the result to run a bundle or to authorize direct MSI recovery.

## Check the installed Windows copy (engineering preview)

From a separate trusted maintenance installation, in an already elevated
x64 Windows session with other installers and writers stopped, run:

    openveyra update verify-installed-bundle 21 release-key-1 --json

This check uses the same protected maintenance root, administrator identity,
key and current sequence as [MSI maintenance](WINDOWS_MSI_MAINTENANCE.md).
Put NEXT_DIR and PRIOR_DIR above at the fixed subdirectories candidate and
previous respectively. Each must contain the complete signed bundle inventory
and its three artifacts, not a direct-MSI package. Do not reset state or
replace pending evidence. Protect the complete directories and ancestors.
The verifier never accepts a cache path, command or installer option.

Before looking up the installed version, the verifier checks both inventories.
The native check also opens both authenticated embedded.msi files using
[read-only Windows Installer database access](https://learn.microsoft.com/en-us/windows/win32/msi/installer-opendatabase).
It checks the product codes against the respective inventories, package
version, family, manufacturer, x64 machine scope and embedded cabinets.
The candidate must also satisfy the [rollback sequence and launch guard](WINDOWS_MSI_MAINTENANCE.md).
This is not a check of the link between the full EXE and the extracted MSI:
the signing authority must still attest the extraction. The portable
verify-bundle-pair command does not parse Windows Installer databases.

It then requires a unique, fully installed machine registration for the prior
BundleId, version and JDK family, with normal ARP resume state. It inspects
both registry views for this machine and account. It requires the matching
Windows Installer product, version, runtime metadata and expected files.
The cache is limited to the original x64 DEV naming convention on local NTFS
at C:\ProgramData\Package Cache\{BundleId}. A redirected or writable cache
is not supported. WiX [registers the cached engine](https://github.com/wixtoolset/wix/blob/v5.0.2/src/burn/engine/registration.cpp),
so its bytes must match the retained **engine** digest, not the full EXE
digest. Retain the exact final [detached engine](https://docs.firegiant.com/wix/tools/signing/).
All six retained artifacts and the protected state are checked again after
the probe; both originally parsed signed manifests are revalidated against
the inventory payloads. The manifest text is not reopened.

Exit 0 and installedBundleMatched=true are a read-only snapshot, not proof
of every installed file, Authenticode trust or safe activation. On refusal
(exit 2), keep the evidence unchanged and inspect locally. No installer,
uninstall, recovery or other change to the installed product is performed.

## Record and reconcile operator-managed maintenance

These three commands change **protected update state only**. They never
launch an installer, schedule a task, change a registry entry, or perform
an uninstall or downgrade. They are for an administrator managing an EXE
installation through an independently approved offline maintenance process.
Do not use them for direct MSI or Debian installations. Existing unsigned
development fixtures are not release authorization.

Keep the verified original pair, its independently provisioned public key,
and the protected maintenance tree unchanged throughout. Use the same
external trusted CLI, elevated account and JDK major as above. Stop writers
and exclude competing maintenance. The store lock serializes cooperating
state commands, not Windows Installer or other administrators. After each
installed-state probe, all six retained artifact digests are checked again
before reporting an eligible action or changing the journal or floor. A
changed chain is refused, retaining any existing journal. This boundary
check is not a filesystem lock; keep the evidence immutable throughout.

1. Before the planned change, record the exact installed original:

       openveyra update prepare-bundle 21 release-key-1 --confirm-offline

   This checks both signed inventories and all six files, both MSI
   databases (also checked at each confirmation), the previous
   registration, product, engine and protected sequence. It writes an
   owner-only intent binding both signed statements and the trusted key.
   The sequence stays unchanged. A second preparation or a different
   package operation cannot replace an unresolved intent.
2. Keep the operator's native maintenance separate. A successful preparation
   is not proof of Authenticode, authorization to run arbitrary code or a
   substitute for approval, service checks, backups and a rollback plan.
3. Once Windows has settled, no installer is active, any required reboot
   is complete, and the administrator has independently checked the outcome,
   inspect the pending transaction from the same external admin runtime:

       openveyra update inspect-bundle 21 release-key-1 --json

   This read-only command requires the protected EXE journal. Under the
   state lock it authenticates the original pair, checks both MSI roles,
   and requires one exact installed identity with matching Burn registration,
   cached engine and runtime metadata. Exit 0 reports an eligible
   `nextAction`, **not** a completed confirmation. On exit 2, stop for
   manual review. An absent or mismatched journal, untrusted evidence,
   ambiguous installation or original product after commitment cannot
   authorize a confirmation. No installer starts and no marker is cleared.
   The lock cannot freeze Windows; confirmation repeats the checks.

4. Select **one** operation based on what actually remains installed:

   - Exact new candidate: use
     **openveyra update confirm-bundle 21 release-key-1 --confirm-offline**.
     The verifier now expects the *new* bundle registration, MSI identity
     and cached engine. Success advances the sequence and clears the intent.
   - Unchanged original, including a completed native rollback or a cancelled
     change: use
     **openveyra update confirm-bundle-rollback 21 release-key-1 --confirm-offline**.
     This confirms the *previous* installation and clears the intent without
     advancing the sequence. It does not restore missing files.
   - Anything else: preserve the evidence for manual review. Do not retry
     a package, force a rollback or change the sequence to make it match.

Exit 0 confirms the requested state operation only. On exit 2 or interruption,
inspect the protected state using **update state recovery**. BUNDLE_PENDING
means the prior sequence is still recorded; check the actual installation
before choosing a confirmation. BUNDLE_COMMITTED means publication already
succeeded but cleanup is pending: only confirm-bundle is eligible. Never
confirm a rollback after the new sequence was committed. Missing or
altered evidence, expired signatures, revoked keys and unknown installations
require administrator review. Do not delete a pending marker manually.

### Offline Studio review of the inspection result

Save the output of the read-only inspection command as a private JSON file,
then use Studio → Update recovery → **Separate Windows EXE inspection**.
 Import the read-only
state recovery receipt for the same intended maintenance session to
compare phase/action compatibility. BUNDLE_PENDING can accompany either
eligible EXE confirmation action; BUNDLE_COMMITTED only the candidate
confirmation. Other phases are contradictory, a MANUAL_REVIEW result
always requires preserving evidence and manual review, and without a
state report no compatible next-step guidance is shown. Clear unrelated
direct MSI/DEB inspections before comparing an EXE report. None of these
receipts shares a sequence, JDK major or transaction identifier; compatible
phase/action values cannot authenticate identity or authorize maintenance.
It accepts the exact three-field CLI output (up to 1 KiB) and distinguishes
candidate eligibility, previous-installation eligibility and manual review.
No confirmation, package operation or upload is available from this view.
The independent state recovery report is not replaced by this file. Only
reported phase/action compatibility is compared; neither includes a
common identity or timestamp, so Studio cannot
establish the same host, installation or inspection time. Do not act on a
browser report as authorization. Repeat the documented checks using your
trusted maintenance CLI and original signed inventories and protected
state. Both imports are cleared on tab exit or disconnect.
