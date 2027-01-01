# Local signed-update verification and staging

Community Edition's optional management CLI can verify a detached Ed25519
manifest against a separately trusted operator key and anti-rollback floor.
This feature never downloads, extracts, executes, or installs an update.

**Trust setup is an operator responsibility.** Supply a trusted Ed25519
X.509 SubjectPublicKeyInfo public key (DER or PEM), its expected key ID, and
the current protected state file from an independently authenticated source.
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

Verify without changing files (Linux uses the selected version-specific CLI,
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
automatic state advancement, or installer activation command.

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
The verification-only CLI accepts independently provisioned strict snapshots
without creating a lock or modifying state; it does not promise that a staged
candidate will remain valid if the operator subsequently advances or revokes
trust. Activation must reverify under the protected lifecycle transaction.

This is cooperation-based protection for processes that use this store, not
hardware-backed protection from a privileged or same-identity attacker.
Existing externally provisioned state remains readable for verification.
The new mutable store requires deliberate provisioning; never use
initialization to reset a previously installed floor. On incomplete provisioning
retain the marker and recover only from an independently trusted floor.
Full power-loss durability, same-principal tamper resistance, and external
OS administrator/key governance are separate qualification gates.

## Remaining boundary

No production signing key is provisioned by this project. The local command
does not enforce OS trust-file ACLs or resistant storage against the same
OS principal; maintain the public key and monotonic state under a trusted
administrator's control. The staging operation is deliberately separate
from activation, so there is no active runtime rollback or committed
sequence update. Key rotation ceremonies, interruption/power-loss durability,
native installer activation, hardware-backed anti-rollback protection,
TUF evaluation, and production signing/qualification are still separate
release gates. Never install unsigned engineering previews into production.
