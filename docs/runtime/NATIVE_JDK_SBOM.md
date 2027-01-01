# Native OpenJDK file inventories

Each new native Community candidate package now includes two CycloneDX 1.5
JSON inventories, bound to the existing source roles in the package manifest:

- `native-sbom-jdk<major>.cdx.json`: full application JDK image archive.
- `management-native-sbom-jdk<major>.cdx.json`: full source-built JDK 21
  image archive used as the input to management jlink.

The inventory generator first verifies the workflow-owned build bundle against
its SHA-256 manifest and the checked-in source pin, then streams the binary
archive without extracting or executing its contents. Regular file components
contain the actual SHA-256 and byte size; Linux links retain normalized target
paths (hardlinks also inherit the resolved regular-file digest). Symbolic
links do not claim hashes of target bytes. The root component identifies the
observed JAVA_VERSION, selected major, source commit, platform and native
archive SHA-256. Unsafe duplicate paths, ambiguous roots, escaping or cyclic
links, unknown archive entry types, missing Java/compiler/release entries,
wrong JDK major and oversized inventories are rejected.

The assembler requires the two inventory files for every package, checks
their binding to the source-build checksum evidence, and includes them in the
final flat release checksum inventory. The pre-draft validation checks the
same identities and evidence associations after downloading staged artifacts.
A new candidate must be assembled with this version of the workflow; older
previews are not retroactively modified.

These are **native source-build image file inventories**, not a dependency
graph, a full contribution/license audit, a complete installer SBOM, or a
precise inventory of the trimmed private jlink runtime. They do not establish
vulnerability reachability, signed provenance, certification or qualification.
The release remains an unsigned engineering preview.
