# Upstream JDK maintenance

The source pin matrix and packaging registry must agree on the exact annotated
or lightweight upstream GA tag and commit for JDK 8, 11, 17, 21 and 25.

The **Monitor upstream GA JDK updates** workflow scans all five OpenJDK update
repositories weekly and on demand. It reports whether each pinned release is
current, and creates a reviewable two-file proposal when a newer GA release exists.
Versions are compared numerically. Missing, moved, malformed or ambiguous tags
block the scan; early-access and build-number tags are excluded.

The schedule is read-only. It never changes the checkout or opens a pull request.
A maintainer may explicitly select `open_pr` when dispatching from main. That
workflow verifies the base and pins again, creates a new branch, and opens a draft
PR; it cannot auto-merge. If GitHub disallows Actions-created PRs or suppresses
their CI events, use the report and proposal artifact to open/re-run the review
manually. Never bypass repository protection.

Before accepting an upstream update: check security advisories and source
license notices, reapply and review local patches, run native Linux and Windows
builds, SBOM and compatibility qualification, and exercise all installers.
A new GA tag is not proof that all security issues are fixed.

Run the local tests: `python3 tests/test_upstream_jdks.py`. To inspect actual
upstream tags (requires network and Git):
`python3 scripts/check_upstream_jdks.py --output /tmp/openveyra-jdk-review`.
Choose a new output directory. No current source pin is modified.

Future Java major releases require separate registry additions and qualification.
