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

## Remaining boundary

No production signing key is provisioned by this project. The local command
does not enforce OS trust-file ACLs or resistant storage against the same
OS principal; maintain the public key and monotonic state under a trusted
administrator's control. The staging operation is deliberately separate
from activation, so there is no active runtime rollback or committed
sequence update. Key rotation ceremonies, interruption/power-loss durability,
native installer activation, protected multi-process anti-rollback state,
TUF evaluation, and production signing/qualification are still separate
release gates. Never install unsigned engineering previews into production.
