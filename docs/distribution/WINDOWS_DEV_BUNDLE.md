# Windows bundled development installers

The Windows development-fixture build accepts one physically supplied application JDK and an
independent Java 17+ management image. Use a full JDK matching 8, 11, 17, 21 or 25, a jlink image
with the required modules, the embedded Studio build and a WiX 5 toolchain plus its Burn
extension. Building the fixed heap diagnostic requires the Visual Studio 2022
x64 C++ toolchain and Windows SDK in the standard installation directory.
These are build-time only. The staging script records SHA-256 digests of the
two helper executables in the staged security-core JAR before packaging.
See [isolated heap diagnostic](SENTINEL_SANDBOX.md#fixed-local-heap-diagnostic).
Set format to "msi" for a real MSI or "exe" for a Burn bootstrapper with an embedded
MSI. The earlier incomplete fixture remains separate.

Example, from a prepared developer checkout in PowerShell:

    .\build.ps1 -JdkVersion 21 -Mode dev -Format exe -AppJdkHome C:\build-inputs\jdk21 -MgmtRuntimeHome C:\build-inputs\management-image

The installer contains both runtimes and the platform JARs. It does not change the system
JAVA_HOME or PATH. It installs to Program Files\OpenVeyra\jdk-21 (one per selected major).
Use app-jdk\bin\java.exe or openveyra.cmd in the installation directory. The management service
is not yet registered or configured automatically on Windows; the smoke test starts it in a
disposable working directory with synthetic CI tokens.

The dedicated Windows fixture workflow attempts real MSI and EXE installation, application
compiler/JVM smoke, private-runtime doctor, H2-backed service, live Studio and uninstall on
each major. Artifacts are uploaded only after both formats pass. The inputs in this fixture
workflow are vendor-provided development JDKs, not native OpenVeyra source builds.

These unsigned files are named DEV-BUNDLED-NOT-FOR-RELEASE and must not be distributed as
verified production installers. Native Windows OpenJDK source builds, reproducible
corresponding source, Windows service configuration, offline clean-machine tests, upgrades,
side-by-side coexistence, release legal review, qualification and Authenticode remain gated.
