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

The helper is a formatter, not a binary parser. Use only for a reviewed,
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
