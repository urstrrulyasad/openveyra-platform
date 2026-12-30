# Experimental upstream OpenJDK builds

This is a source-build pipeline, not a commercial JVM fork, a binary mirror, or a certified distribution. It uses the upstream OpenJDK update repositories `openjdk/jdk21u` and `openjdk/jdk25u`, with the selected tags in `runtime/sources.tsv`. Those tags are candidate experimental baselines, not a claim of latest security patches. CI resolves official tag refs and archives exact commit SHA values before build; the build fails if a tag moves between resolution and checkout. For a release, review and commit immutable reviewed SHA pins and verify the current upstream security baseline before building. See upstream [build documentation](https://github.com/openjdk/jdk/blob/master/doc/building.md).

Linux x64 with compatible full boot JDK and upstream system dependencies:

    sha=$(bash runtime/build-openjdk.sh 21 resolve)
    bash runtime/build-openjdk.sh 21 build target/runtime-21 "$sha"

Repeat with 25. The GitHub workflow resolves both tags on PRs, then builds both from sources on merge or manual dispatch, runs javac/java/JFR smoke verification, archives binaries and matching upstream source, copies the upstream license and retains the complete JDK legal directory. Artifacts contain version output, toolchain/provenance metadata and SHA-256 manifests. The normalized tar packaging does not guarantee byte-reproducible JDK builds.

**Release gate:** no publishing to distribution registries until source/build artifacts are examined, upstream patch versions approved, license and trademark review complete, test/compatibility qualification done, and artifacts signed. Proposed signature mechanism: Sigstore keyless build provenance attestation on protected release tags, independent verification with repository identity constraints, and publish signed checksum manifests. This workflow intentionally publishes only short-lived CI artifacts, not official releases. Linux ARM and Windows builds, jtreg/JCK qualification, cryptographic signing and upstream maintenance are still open.
