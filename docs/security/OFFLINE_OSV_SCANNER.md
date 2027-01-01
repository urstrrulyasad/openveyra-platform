# Offline vulnerability assessment from the installed CLI

`openveyra scan --file application.jar` inventories recognized Maven metadata in the supplied archive and the supported nested library directories. It does not contact a network service or interpret inventory as runtime reachability.

To evaluate an offline advisory dataset:

```sh
openveyra scan --file application.jar --osv-db advisories.json --json
```

Supported input: a single OSV advisory, a JSON array of OSV advisories, or an object with a `vulns` array. Use a trusted, current dataset containing Maven package records with exact `groupId:artifactId` identity. For compatibility the old map of exact Maven package URLs to advisory IDs is still accepted and reported as `legacy-exact-map`, not as a structured OSV database.

- Exact affected versions are matched independently of ranges. Withdrawn advisories are ignored.
- ECOSYSTEM ranges support dot-separated Maven numeric versions and common hyphenated qualifiers (alpha, beta, milestone, rc/cr, snapshot, final/ga/release, sp); uncommon or ambiguous Maven version forms require manual review. This is intentionally not a full Maven ComparableVersion implementation.
- SEMVER ranges use SemVer 2 precedence, including prereleases and ignoring build metadata. Ranges support introduced, fixed, last_affected and limit. Git ranges are not resolved.
- Unknown, unsupported or malformed matching ranges produce `requiresReview`. Exact affected evidence takes precedence. Invalid datasets, duplicate JSON keys/IDs, excessive size or structure, and invalid UTF-8 are refused. No network fallback.
- Root archive input and the aggregate inflated data are bounded. Nested depth/size/count limits and unrecognized Maven metadata are warnings. Opaque components prevent a complete coverage result.

Exit status: **0** for inventory-only or a supplied dataset with no matches and no identified coverage gaps; **2** for invalid advisory input or incomplete evaluation without a definite match; **3** for a definite advisory match. Findings and review items remain separate. When both exist, exit status 3 takes precedence; consumers must inspect coverage and review fields. Generic archive/CLI errors are nonzero.

`coverageCompleteForSuppliedData` refers only to the specified advisories and recognized archive metadata; it does not attest dataset freshness, completeness, artifact authenticity, loaded classes, exploitability or a secure application. An empty or unidentified inventory cannot produce complete coverage. The CLI never automatically changes application dependencies. Automatic publisher discovery, full Maven version semantics, formal VEX interchange and authenticated review/remediation workflows remain separate work. An operator-supplied advisory file is not a verified signed feed.

Specification references: [OSV schema](https://ossf.github.io/osv-schema/), [Maven version ordering](https://maven.apache.org/pom.html#version-order-specification), [Semantic Versioning 2.0](https://semver.org/).


## Require a signed offline feed

    openveyra scan --file application.jar --osv-db envelope.json --osv-signature feed.sig --osv-key trusted-public.der --json

Provision the **trusted publisher public key independently**, not alongside an
untrusted download. Use DER-encoded Ed25519 SubjectPublicKeyInfo, not PEM or
a private key. The detached signature is exactly 64 raw bytes over the exact
UTF-8 file bytes, including any whitespace. The envelope contains only:

- "format": "openveyra.osv.v1"
- "issuedAt" and "expiresAt": UTC instants such as 2027-01-02T00:00:00Z
- "vulns": a nonempty array of OSV advisory objects

The clock must lie inside the signed interval (start inclusive, end exclusive),
with a maximum interval of 30 days. The feed is bounded to 8 MiB. Missing,
ambiguous, invalid or expired signed input fails without retrying as unsigned.
The signed envelope cannot be passed to the plain dataset reader. Ordinary
legacy datasets are still supported for explicit unverified analysis; supply
both signature options every time when authentication is required.

Only a successful signed evaluation sets
vulnerabilityScan.advisoryReview.advisoryAuthenticityVerified to true. It
means the exact bytes were signed by the selected key and current at the time
of verification, not that they are the newest available revision. No automatic
revocation service or sequence counter is used. Manage key retirement and
feed selection using the local operator's trusted offline process.

## Local review annotations and VEX status

Add an optional, local review file to the same scan:

```sh
openveyra scan --file application.jar --osv-db advisories.json --reviews reviews.json --json
```

Example `reviews.json` (synthetic data, not a trusted decision):

```json
[
  {
    "advisory": "OSV-EXAMPLE",
    "component": "org.example:lib",
    "version": "1.0.0",
    "decision": "false_positive",
    "reason": "Operator review pending verification",
    "expires": "2027-01-31"
  }
]
```

The file uses exact Maven group/artifact/version and advisory ID, rejects ambiguous or duplicate decisions and is read-only. Expiry is inclusive of its given UTC date, using the system UTC date at scan time; the next day is `expired`. Up to 30 days before expiry (including the expiry date) is `expiring`, otherwise `active`. The status and counts apply only to matched/inconclusive advisory pairs. Reviews not matching current evidence are listed separately, with expiry state; they do not imply the advisory is resolved.

Every matched or ambiguous advisory pair is included in `vulnerabilityScan.advisoryReview.statusItems` with conservative VEX status `under_investigation`. This is a status preview, not an interoperable or signed VEX document. No `not_affected`, `fixed`, exploitability or reachability assumptions are generated. Neither active nor expired annotations ever hide findings, relax coverage or change their exit-code priority. Malformed review content is refused, reported as `reviewInputInvalid: true`, and the underlying scan results remain visible. In that case exit 3 still takes precedence for definite matches; exit 2 otherwise.

Plain datasets and local reviews are unverified. Authenticating a feed never authenticates an operator review. Obtain a trusted, signed and current advisory dataset through separately verified provenance; use the exact package/version and advisory evidence to investigate upstream fixes and validate replacement versions in a test environment. No dependencies are modified, no network is contacted, and no production mitigation is assumed.
