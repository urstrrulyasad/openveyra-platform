# Native Windows OpenJDK builds

The Native Windows OpenJDK source builds workflow uses Windows Server 2022
GitHub-hosted x64 runners, Cygwin and Visual Studio 2022. The pinned upstream
8u, 11u, 17u, 21u and 25u configure sources support that toolchain. The older
build documentation may list earlier Visual Studio releases; the pinned
configuration tables take precedence. Each matrix job uses the corresponding
full boot JDK only for compilation and never substitutes it into the result.

Cygwin's initial setup executable and detached signature are obtained from
the official Cygwin site and checked against the documented primary GPG
fingerprint (see https://www.cygwin.com/install.html). Cygwin package signature
checks remain enabled. A fresh, short native source directory is used.

The source-workflow verifies the exact checked-in GA tag and SHA before a
shallow checkout, compiles an actual x64 JVM and JDK tools, builds and executes
a Java smoke program, checks JFR on 11+, then archives the binary, exact
upstream source, license and provenance with SHA-256 checksums. The extracted
binary is smoke-tested again. The workflow has no vendor-JDK binary fallback.

Downstream jobs consume only source artifacts from the same run, stage the
selected application JDK, and use the source-built JDK 21 for the independent
jlink management runtime. They build the platform and Studio, exercise both
MSI and offline Burn EXE installation/uninstallation, and check Community
license, essential security and agent catalog invariants.

Outputs are explicitly unsigned engineering-preview artifacts; production
qualification still requires full compatibility tests, native SBOM and
branding review, unique installer versioning, clean-machine lifecycle tests,
security assurance and signing. The workflow is not a public release.
