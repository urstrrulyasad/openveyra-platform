# Community offline Exchange inventory

Community Studio exposes a read-only snapshot at `GET /api/v1/platform/exchange` (the existing read-access authentication applies). The collector verifies local **signed metadata** and optional digest-bound files at startup, without loading executable packages. Nothing here imports binary payloads, grants capabilities, runs a skill, loads a plugin, invokes AI, accesses networks, or registers Enterprise/private catalogs. A signature authenticates the metadata from its configured publisher; it does not establish that an extension is safe. Wasm/OS plugin execution is not implemented by this inventory.

## Operator setup (local, offline)

Use a trusted management account and a dedicated private directory on a local filesystem. On Linux, for example:

```sh
mkdir -m 700 "$HOME/openveyra-exchange"
# Copy the publisher-signed JSON described below to this directory as inventory.json.
chmod 600 "$HOME/openveyra-exchange/inventory.json"
export OPENVEYRA_EXCHANGE_INVENTORY_FILE="$HOME/openveyra-exchange/inventory.json"
export OPENVEYRA_EXCHANGE_TRUSTED_KEY_ID='publisher-2026'
export OPENVEYRA_EXCHANGE_TRUSTED_KEY_DER_BASE64='<trusted Ed25519 X.509 public key in base64>'
export OPENVEYRA_EXCHANGE_REVOKED_IDS='' # explicit empty list after checking current advisories
# Start/restart the existing collector using its usual authenticated startup procedure.
```

The signing private key stays offline with the publisher. Do not place it in the inventory, Collector environment, or Git. Check and obtain the public key and revocation list through your independently trusted channel, not a field supplied by an extension. One trusted publisher key is supported per snapshot. To revoke IDs use a literal comma-separated list such as `org.example.gc,org.example.sbom` (no spaces, wildcards, or duplicates). A missing revocation setting is invalid, not an empty list. Rotate the key or revoke a publisher by replacing/removing the configured key and its signed inventory. Restart is necessary after metadata, key, or revocation changes; there is no automatic online revocation feed or freshness guarantee. The old snapshot persists until restart, so do not treat it as a live authorization source.

The path must be absolute and canonical, with no symbolic links/aliases, with a private service-owned file and immediate containing directory. On POSIX, the file may be 0600 or 0400 and the directory 0700 or 0500; a hard-linked file is rejected. Every ancestor must be owned by root or the service account and not group/other writable, including sticky shared directories (such as /tmp). On Windows the file and its directory must have the service account as owner and allow no other principals. Ancestors must be owned by the service account, SYSTEM or Administrators and cannot permit untrusted principals to delete, replace, or change ownership/attributes/ACLs. If principal resolution or permissions cannot be verified, the inventory remains invalid; the Windows ACL path has not been qualified on native Windows. Run the collector as the account owning the inventory. Do not relax ACLs or trust an inventory from a writable share to clear an error.

## Signed JSON schema

The file is a JSON array of up to 100 records, maximum 128 KiB, with the following required fields and only the optional digest described below:

```json
[
  {
    "id": "org.example.gc",
    "version": "1.0.0",
    "publisher": "Example Publisher",
    "catalog": "community",
    "declaredPermissions": ["READ_TELEMETRY"],
    "keyId": "publisher-2026",
    "signatureBase64": "<base64 of 64 Ed25519 signature bytes>"
  }
]
```

Use a unique lowercase identifier (2–64 characters of `a-z0-9.-`), bounded version and publisher strings, literal `community` catalog, at most three unique permission names chosen from `READ_TELEMETRY`, `READ_SBOM`, `PROPOSE_TUNING`, and the configured key ID. Permission declarations are informational, never grants. Unknown fields, duplicate JSON keys or IDs, unrecognized capabilities, malformed values, mismatched key IDs, or bad signatures invalidate the inventory. Matching revoked IDs are excluded even if re-supplied; their metadata is never returned. Every record must pass signature verification, including records excluded by revocation.

Sign the exact canonical bytes from the existing `ExchangeRegistry.ExtensionPackage.canonicalBytes()` implementation using Ed25519. The length-prefixed fields in order are ID, version, publisher, catalog, comma-joined sorted permissions, key ID; each field is encoded as `length:value;` before the full string is encoded UTF-8. Strict field restrictions prevent ambiguous permission delimiters.

For a temporary **development-only** fixture, this minimal Java example constructs actual canonical bytes and signs them against an ephemeral key (the printed public key and signature can be used in the sample inventory). It intentionally does not persist or export the private key. Use your separately managed signing key for real inventory.

```java
import org.openveyra.exchange.ExchangeRegistry;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.Set;

var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
var pkg = new ExchangeRegistry.ExtensionPackage("org.example.gc", "1.0.0",
    "Example Publisher", "community", Set.of("READ_TELEMETRY"), "publisher-2026", "");
var signer = Signature.getInstance("Ed25519");
signer.initSign(pair.getPrivate());
signer.update(pkg.canonicalBytes());
System.out.println(Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));
System.out.println(Base64.getEncoder().encodeToString(signer.sign()));
```

These statements run in JShell with the locally compiled `openveyra-agent-flow` and `openveyra-security-core` JARs on its classpath; the included `ExchangeInventoryTest` uses real ephemeral signatures without manual fixture generation.

## Optional offline file verification

For each record with a file, the publisher adds an eighth field, **artifactSha256**,
the 64 lowercase hex characters of the SHA-256 of the exact opaque file.
Use the eight-argument ExtensionPackage constructor with this digest after
signatureBase64 when generating the unsigned record. Sign canonicalBytes()
as above: it appends the two length-prefixed strings "artifact-sha256-v1" and
the digest to the original canonical metadata. Changing or removing the
digest invalidates that signature. For existing metadata-only signatures,
omit the field entirely, not JSON null. Use a serializer that omits nulls.
Older collectors reject the extra field; update the collector first.

The operator places the file alongside inventory.json under the exact filename
<digest>.bin with the same private ownership and permissions as the inventory.
No URL, relative path or archive entry is accepted from a publisher. Each
file must contain 1 byte to 4 MiB, with at most 16 MiB across active records
(including repeated references). All metadata signatures are checked first.
Revoked records remain excluded and their files need not be present. Missing,
linked, oversized, empty, permission-invalid or mismatching active files
invalidate the whole snapshot. Files are never unpacked, loaded or executed.

The read-only response marks each active record with artifactVerified: true
only for a matching file at startup. False or absent means metadata only.
This is not malware screening, admission to execute, or a live file monitor.
A publisher can still issue a metadata-only record; do not use inventory
presence alone as proof of file integrity. Restart to refresh.

## Studio and API interpretation

- `UNCONFIGURED`: no settings provided; count unavailable rather than zero.
- `INVALID`: partial configuration, inaccessible/insecure file or malformed/untrusted metadata; no records shown, no local paths or key material disclosed. Consult the operator configuration.
- `VERIFIED`: startup snapshot verified. Its count may genuinely be zero. Each returned record contains only bounded ID, version, publisher, catalog, declared permissions and key ID. `revokedCount` counts excluded records, not global revocations.
- Older collectors lack verification state; Studio renders inventory unavailable instead of assuming an empty verified list.

`executionEnabled` is always false. No installation, enable, mutation, or quarantine operation is exposed. This local inventory is not an extension marketplace, OS code-signing verification, VAPT, or native Windows qualification. Standard Java execution and essential security controls are unaffected if Exchange is unconfigured or invalid.
