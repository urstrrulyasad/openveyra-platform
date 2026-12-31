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

`coverageCompleteForSuppliedData` refers only to the specified advisories and recognized archive metadata; it does not attest dataset freshness, completeness, artifact authenticity, loaded classes, exploitability or a secure application. An empty or unidentified inventory cannot produce complete coverage. The CLI never automatically changes application dependencies. Integrated signed advisory provenance, full Maven version semantics and VEX/review/remediation workflows are separate work.

Specification references: [OSV schema](https://ossf.github.io/osv-schema/), [Maven version ordering](https://maven.apache.org/pom.html#version-order-specification), [Semantic Versioning 2.0](https://semver.org/).
