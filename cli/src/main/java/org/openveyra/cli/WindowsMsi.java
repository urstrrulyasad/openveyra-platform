package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;
import org.openveyra.security.PersistentAntiRollbackStore.BundleStep;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Fixed, machine-local Windows Installer bridge. No caller-supplied commands, options or paths. */
final class WindowsMsi implements MsiUpdateCommand.Installer {
    private static final LinkOption NOFOLLOW = LinkOption.NOFOLLOW_LINKS;
    private static final Path PROGRAMS = Path.of("C:\\Program Files");
    private static final Path SYSTEM = Path.of("C:\\Windows\\System32");
    private static final String GUID = "\\{[0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12}\\}";
    private static final Set<AclEntryPermission> MUTATING = Set.of(AclEntryPermission.WRITE_DATA,
            AclEntryPermission.APPEND_DATA, AclEntryPermission.WRITE_ATTRIBUTES, AclEntryPermission.WRITE_NAMED_ATTRS,
            AclEntryPermission.DELETE, AclEntryPermission.DELETE_CHILD, AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_OWNER);
    private final Path root, target;
    private final String major;
    private Set<UserPrincipal> trusted;

    WindowsMsi(String major) {
        if (!major.matches("8|11|17|21|25")) throw new IllegalArgumentException();
        this.major = major;
        root = PROGRAMS.resolve("OpenVeyra Maintenance").resolve("jdk-" + major);
        target = PROGRAMS.resolve("OpenVeyra").resolve("jdk-" + major);
    }

    private static final String ADMIN = """
            $ErrorActionPreference='Stop'
            $id=[Security.Principal.WindowsIdentity]::GetCurrent()
            $principal=[Security.Principal.WindowsPrincipal]::new($id)
            if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
                ![Environment]::Is64BitProcess -or [Environment]::GetFolderPath('ProgramFiles') -ne 'C:\\Program Files') {exit 2}
            """;

    // Burn may own the same inner MSI. Match related registrations even during
    // interrupted upgrades, not just the currently displayed product/version.
    private static final String BUNDLES = """
            $ErrorActionPreference='Stop'
            if (![Environment]::Is64BitProcess) {exit 2}
            $code=[Guid]::ParseExact($env:OV_BUNDLE,'B')
            $path='SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall'
            $found=$false
            foreach ($hive in @('LocalMachine','CurrentUser')) {
              foreach ($view in @('Registry32','Registry64')) {
                $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,$view)
                try {
                  $uninstall=$base.OpenSubKey($path,$false)
                  if ($null -eq $uninstall) {
                    if ($hive -eq 'LocalMachine') {exit 3}
                    continue
                  }
                  try {
                    $keys=$uninstall.GetSubKeyNames()
                    if ($keys.Length -gt 8192) {exit 4}
                    foreach ($name in $keys) {
                      $entry=$uninstall.OpenSubKey($name,$false)
                      if ($null -eq $entry) {exit 5}
                      try {
                        foreach ($field in @('BundleUpgradeCode','BundleDetectCode','BundleAddonCode','BundlePatchCode')) {
                          $raw=$entry.GetValue($field,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                          if ($null -eq $raw) {continue}
                          if ($raw -isnot [string] -and $raw -isnot [string[]]) {exit 6}
                          foreach ($value in @($raw)) {
                            $candidate=[Guid]::Empty
                            if ([Guid]::TryParse($value,[ref]$candidate) -and $candidate -eq $code) {$found=$true}
                          }
                        }
                      } finally { $entry.Dispose() }
                    }
                  } finally { $uninstall.Dispose() }
                } finally { $base.Dispose() }
              }
            }
            if ($found) { [Console]::WriteLine('RELATED_BUNDLE') }
            else { [Console]::WriteLine('NONE_DETECTED') }
            """;

    static String bundleCode(String major) {
        if (!major.matches("8|11|17|21|25")) throw new IllegalArgumentException();
        return "{D4B2C9A1-5A18-4F6D-9B72-3C8C4E12" + "0".repeat(4 - major.length()) + major + "}";
    }

    static int bundleStatus(String[] args, java.io.PrintStream out, java.io.PrintStream err) {
        if (!LocalWindowsStudio.windows() || !(args.length == 3 || args.length == 4 && "--json".equals(args[3]))
                || !args[2].matches("8|11|17|21|25")) {
            err.println("Expected Windows bundle-status with one supported JDK major and optional --json.");
            return 2;
        }
        try {
            boolean managed = new WindowsMsi(args[2]).relatedBundle();
            String state = managed ? "RELATED_BUNDLE" : "NONE_DETECTED";
            if (args.length == 4) out.println("{\"jdkMajor\":" + args[2] + ",\"bundleRegistration\":\""
                    + state + "\",\"activationPerformed\":false}");
            else out.println("Windows EXE registration: " + state + ". Not proof of MSI ownership or package health.");
            return 0;
        } catch (Exception unavailable) {
            err.println("Cannot determine Windows bundle registration. Do not proceed with direct MSI maintenance.");
            return 2;
        }
    }

    @Override public boolean relatedBundle() throws IOException {
        return switch (query(BUNDLES, Map.of("OV_BUNDLE", bundleCode(major)))) {
            case "NONE_DETECTED" -> false;
            case "RELATED_BUNDLE" -> true;
            default -> throw new IOException("Unknown Windows bundle state");
        };
    }

    /**
     * A detectable live executable in the selected JDK is a hard refusal,
     * even if the operator has confirmed downtime. This is not a complete
     * process inventory: Windows may conceal command paths, and code/data
     * can be held open by executables outside the installation.
     */
    @Override public void requireNoKnownTargetProcess() throws IOException {
        try (var processes = ProcessHandle.allProcesses()) {
            if (processes.filter(ProcessHandle::isAlive)
                    .map(process -> process.info().command())
                    .flatMap(java.util.Optional::stream)
                    .map(Path::of)
                    .anyMatch(executable -> underTarget(target, executable)))
                throw new IOException("Selected JDK still has a running executable");
        } catch (RuntimeException uncertain) {
            throw new IOException("Cannot inspect selected JDK process state", uncertain);
        }
    }

    static boolean underTarget(Path target, Path executable) {
        return executable.isAbsolute() && executable.normalize().startsWith(target.normalize());
    }

    Path protectedRoot(boolean recover) throws Exception {
        return protectedRoot(List.of("manifest.txt", "package.msi"), recover);
    }

    Path protectedBundleRoot() throws Exception {
        return protectedRoot(List.of("manifest.txt", "payload.bin", "bundle.exe", "embedded.msi", "engine.exe"), false);
    }

    private Path protectedRoot(List<String> artifacts, boolean recoverDirectMsi) throws Exception {
        requireMaintenanceHost();
        protect(root, true);
        for (String file : List.of("release.der", "state", ".state.lock")) protect(root.resolve(file), false);
        for (String stage : List.of("candidate", "previous"))
            checkStage(root.resolve(stage), artifacts, recoverDirectMsi, file -> { protect(file, false); return file; });
        Path pending = root.resolve(".state.pending");
        if (!Files.notExists(pending, NOFOLLOW)) protect(pending, false);
        return root;
    }

    static void checkStage(Path stage, List<String> artifacts, boolean recoverDirectMsi,
                           RetainedPackagePath.Protection protection) throws IOException {
        for (String file : artifacts)
            RetainedPackagePath.require(stage.resolve(file), recoverDirectMsi && "package.msi".equals(file), protection);
    }

    private void requireMaintenanceHost() throws Exception {
        if (!"C:\\Windows".equalsIgnoreCase(System.getenv("SystemRoot"))
                || !"amd64".equalsIgnoreCase(System.getProperty("os.arch"))
                || !SYSTEM.isAbsolute() || !SYSTEM.toRealPath().equals(SYSTEM))
            throw new SecurityException("Unsupported Windows host");
        for (Path using : List.of(Path.of(ProcessHandle.current().info().command().orElseThrow()),
                Path.of(WindowsMsi.class.getProtectionDomain().getCodeSource().getLocation().toURI()),
                Path.of("").toAbsolutePath()))
            if (using.toRealPath().startsWith(target)) throw new SecurityException("External maintenance runtime required");
        String name = query(ADMIN + "[Console]::WriteLine($id.Name)", Map.of());
        if (name.isBlank() || name.indexOf('?') >= 0) throw new SecurityException();
        var lookup = root.getFileSystem().getUserPrincipalLookupService();
        trusted = Set.copyOf(List.of(lookup.lookupPrincipalByName(name),
                lookup.lookupPrincipalByName("BUILTIN\\Administrators"),
                lookup.lookupPrincipalByName("NT AUTHORITY\\SYSTEM"),
                lookup.lookupPrincipalByName("NT SERVICE\\TrustedInstaller")));
    }

    /** Require protected ancestors and no directory junctions, links or non-administrator writes. */
    private void protect(Path file, boolean directory) throws IOException {
        protectUnder(PROGRAMS, file, directory);
    }

    private void protectUnder(Path anchor, Path file, boolean directory) throws IOException {
        if (!file.startsWith(anchor) || !file.normalize().equals(file)) throw new SecurityException();
        for (Path p = file; p != null && p.startsWith(anchor); p = p.getParent()) {
            if ((directory || !p.equals(file) ? !Files.isDirectory(p, NOFOLLOW) : !Files.isRegularFile(p, NOFOLLOW))
                    || !p.toRealPath().equals(p) || Files.isSymbolicLink(p)) throw new SecurityException();
            var view = Files.getFileAttributeView(p, AclFileAttributeView.class, NOFOLLOW);
            if (view == null || view.getAcl().isEmpty() || !trusted.contains(view.getOwner())) throw new SecurityException();
            for (var entry : view.getAcl())
                if (entry.type() == AclEntryType.ALLOW && !entry.flags().contains(AclEntryFlag.INHERIT_ONLY)
                        && !trusted.contains(entry.principal())
                        && entry.permissions().stream().anyMatch(MUTATING::contains)) throw new SecurityException();
        }
    }

    private static ProcessBuilder command(String executable, String... args) throws IOException {
        Path bin = SYSTEM.resolve(executable);
        if (!Files.isRegularFile(bin, NOFOLLOW) || !bin.toRealPath().equals(bin)) throw new SecurityException();
        var cmd = new java.util.ArrayList<String>();
        cmd.add(bin.toString());
        cmd.addAll(List.of(args));
        var process = new ProcessBuilder(cmd).directory(SYSTEM.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD);
        var env = process.environment();
        env.clear();
        env.put("SystemRoot", "C:\\Windows");
        env.put("windir", "C:\\Windows");
        env.put("SystemDrive", "C:");
        env.put("ProgramFiles", PROGRAMS.toString());
        env.put("PATH", SYSTEM.toString());
        env.put("PSModulePath", SYSTEM.resolve("WindowsPowerShell/v1.0/Modules").toString());
        env.put("TEMP", "C:\\Windows\\Temp");
        env.put("TMP", "C:\\Windows\\Temp");
        return process;
    }

    private static int await(Process p, int seconds) throws IOException {
        p.getOutputStream().close();
        try {
            if (!p.waitFor(seconds, TimeUnit.SECONDS)) throw new IOException("Maintenance timed out");
            return p.exitValue();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Maintenance interrupted", e);
        }
        // Never terminate a live MSI transaction or launch a second installer on timeout.
    }

    /** Synthetic fixture seam for the bounded native wait; never start an installer here. */
    static int awaitNativeInstall(Process process) throws IOException {
        return await(process, 900);
    }

    // PowerShell is restricted to fixed read-only registry and Windows Installer COM queries.
    // Metadata values enter via the process environment, never through script interpolation.
    private static String query(String source, Map<String, String> data) throws IOException {
        var pb = command("WindowsPowerShell/v1.0/powershell.exe",
                "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", source);
        pb.environment().putAll(data);
        Process p = pb.start();
        try (var stdout = p.getInputStream()) {
            // Windows Installer COM can take longer than 30 s to activate just
            // after a bundle finishes. Bound this read, never retry a transaction.
            int deadline = source.equals(PRESENT) || source.equals(INSPECT) ? 90 : 30;
            int exit = await(p, deadline);
            if (exit != 0) throw new IOException("MSI query refused: " + exit);
            byte[] value = stdout.readNBytes(513);
            if (value.length > 512) throw new IOException("Unexpected MSI metadata");
            return new String(value, StandardCharsets.US_ASCII).stripTrailing();
        } finally {
            if (p.isAlive()) p.destroyForcibly();
        }
    }

    private static final String COM = ADMIN + """
            $msi=New-Object -ComObject WindowsInstaller.Installer
            function Prop($obj,$key,[object[]]$params) {
                return ,$obj.GetType().InvokeMember($key,'GetProperty',$null,$obj,$params)
            }
            function CallMethod($obj,$key,[object[]]$params) {
                return ,$obj.GetType().InvokeMember($key,'InvokeMethod',$null,$obj,$params)
            }
            """;

    private static final String INSPECT = COM + """
            $db=CallMethod $msi OpenDatabase @($env:OV_FILE,0)
            function Rows($sql) {
                $view=CallMethod $db OpenView @($sql)
                [void](CallMethod $view Execute @())
                try {
                    while ($r=CallMethod $view Fetch @()) {
                        $key=Prop $r StringData @(1)
                        $value=Prop $r StringData @(2)
                        if ($table.ContainsKey($key)) {exit 3}
                        $table[$key]=$value
                    }
                } finally { [void](CallMethod $view Close @()) }
            }
            $table=@{}
            Rows 'SELECT `Property`, `Value` FROM `Property`'
            if ($table['ProductName'] -cne $env:OV_NAME -or $table['Manufacturer'] -cne 'OpenVeyra Project' -or
                $table['UpgradeCode'] -ne $env:OV_UPGRADE -or $table['ProductVersion'] -cne $env:OV_VERSION -or
                $table['ALLUSERS'] -ne '1') {exit 4}
            $code=$table['ProductCode']
            $summary=Prop $db SummaryInformation @(0)
            if ((Prop $summary Property @(7)) -notlike 'x64;*') {exit 5}
            $table=@{}
            Rows 'SELECT `DiskId`, `Cabinet` FROM `Media`'
            if ($table.Count -eq 0) {exit 8}
            foreach ($cab in $table.Values) {if (!$cab -or !$cab.StartsWith('#')) {exit 8}}
            if ($env:OV_TRANSACTION -eq '1') {
                $table=@{}
                Rows 'SELECT `Action`, `Sequence` FROM `InstallExecuteSequence`'
                $init=[int]$table['InstallInitialize']
                $remove=[int]$table['RemoveExistingProducts']
                $final=[int]$table['InstallFinalize']
                if ($init -le 0 -or $remove -le $init -or $remove -ge $final) {exit 6}
                $table=@{}
                Rows 'SELECT `Condition`, `Description` FROM `LaunchCondition`'
                if (!$table.ContainsKey('Installed OR (NOT RollbackDisabled AND NOT DISABLEROLLBACK)')) {exit 7}
            }
            [Console]::WriteLine($code)
            """;

    private static final String PRESENT = COM + """
            $list=Prop $msi RelatedProducts @($env:OV_UPGRADE)
            $count=Prop $list Count @()
            if ($count -eq 0) { [Console]::WriteLine('ABSENT'); exit 0 }
            if ($count -ne 1 -or (Prop $list Item @(0)) -ne $env:OV_CODE -or
                (Prop $msi ProductState @($env:OV_CODE)) -ne 5 -or
                (Prop $msi ProductInfo @($env:OV_CODE,'VersionString')) -cne $env:OV_VERSION -or
                (Prop $msi ProductInfo @($env:OV_CODE,'ProductName')) -cne $env:OV_NAME) {
                [Console]::WriteLine('OTHER'); exit 0
            }
            [Console]::WriteLine('EXACT')
            """;

    private Map<String,String> environment(String version) {
        var data = new java.util.HashMap<String,String>();
        data.put("OV_NAME", "OpenVeyra JDK " + major + " Community (DEV preview)");
        data.put("OV_VERSION", version);
        data.put("OV_UPGRADE", "{D4B2C9A0-5A18-4F6D-9B72-3C8C4E12" + "0".repeat(4 - major.length()) + major + "}");
        return data;
    }

    @Override public String productCode(SignedPackage item, boolean requireRollback) throws IOException {
        protect(item.payload(), false);
        return inspectDatabase(item.payload(), item.manifest().versionLabel(), requireRollback);
    }

    // Read-only Windows Installer database query. The caller admits the file:
    // protected authenticated bytes in production, original WiX output in CI.
    String inspectDatabase(Path file, String version, boolean requireRollback) throws IOException {
        MsiUpdateCommand.version(version);
        var data = environment(version);
        data.put("OV_FILE", file.toString());
        data.put("OV_TRANSACTION", requireRollback ? "1" : "0");
        String code = query(INSPECT, data).toUpperCase(Locale.ROOT);
        if (!code.matches(GUID)) throw new SecurityException("Invalid MSI ProductCode");
        return code;
    }

    @Override public MsiUpdateCommand.Presence presence(SignedPackage item, String code) throws IOException {
        return presence(item.manifest().versionLabel(), code);
    }

    private MsiUpdateCommand.Presence presence(String version, String code) throws IOException {
        var data = environment(version);
        data.put("OV_CODE", code);
        var state = MsiUpdateCommand.Presence.valueOf(query(PRESENT, data));
        if (state == MsiUpdateCommand.Presence.ABSENT && !Files.notExists(target, NOFOLLOW))
            return MsiUpdateCommand.Presence.OTHER;
        if (state != MsiUpdateCommand.Presence.EXACT) return state;
        for (String leaf : List.of("openveyra-runtime.properties", "app-jdk/bin/java.exe", "app-jdk/bin/javac.exe",
                "mgmt-runtime/bin/java.exe", "bin/openveyra-enterprise.jar")) {
            Path file = target.resolve(leaf);
            protect(file, false);
            if (Files.size(file) == 0 || (leaf.endsWith(".exe") && !Files.isExecutable(file)))
                return MsiUpdateCommand.Presence.OTHER;
        }
        var props = new java.util.Properties();
        byte[] metadata = OfflineUpdateCommand.readBounded(target.resolve("openveyra-runtime.properties"), 65536);
        props.load(new java.io.ByteArrayInputStream(metadata));
        return major.equals(props.getProperty("selectedJdkMajor"))
                && version.equals(props.getProperty("packageVersion"))
                ? state : MsiUpdateCommand.Presence.OTHER;
    }

    // WiX v5: the registered cache file is the engine, NOT the full bundle.
    // A registry value is never used as a filename, a command or an argument.
    private static final String REGISTERED = ADMIN + """
            $expected=[Guid]::ParseExact($env:OV_FAMILY,'B')
            $path='SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall'
            $matchesFound=0
            foreach ($hive in @('LocalMachine','CurrentUser')) {
              foreach ($view in @('Registry32','Registry64')) {
                $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,$view)
                try {
                  $uninstall=$base.OpenSubKey($path,$false)
                  if ($null -eq $uninstall) {
                    if ($hive -eq 'LocalMachine') {exit 3}
                    continue
                  }
                  try {
                    $keys=$uninstall.GetSubKeyNames()
                    if ($keys.Length -gt 8192) {exit 4}
                    foreach ($name in $keys) {
                      $entry=$uninstall.OpenSubKey($name,$false)
                      if ($null -eq $entry) {exit 5}
                      try {
                        $related=$false
                        foreach ($field in @('BundleUpgradeCode','BundleDetectCode','BundleAddonCode','BundlePatchCode')) {
                          $raw=$entry.GetValue($field,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                          if ($null -eq $raw) {continue}
                          if ($raw -isnot [string] -and $raw -isnot [string[]]) {exit 6}
                          foreach ($value in @($raw)) {
                            $family=[Guid]::Empty
                            if ([Guid]::TryParse($value,[ref]$family) -and $family -eq $expected) {
                              if ($related -or $field -ne 'BundleUpgradeCode' -or @($raw).Count -ne 1) {exit 7}
                              $related=$true
                            }
                          }
                        }
                        if (!$related -and $name -ne $env:OV_ID) {continue}
                        if (!$related -or $name -ne $env:OV_ID -or $hive -ne 'LocalMachine' -or
                            $entry.GetValueKind('Installed') -ne 'DWord' -or $entry.GetValue('Installed') -ne 1 -or
                            $entry.GetValueKind('Resume') -ne 'DWord' -or $entry.GetValue('Resume') -ne 3 -or
                            $entry.GetValueKind('BundleVersion') -ne 'String' -or
                            $entry.GetValue('BundleVersion') -notin @($env:OV_VERSION,($env:OV_VERSION+'.0')) -or
                            $entry.GetValueKind('BundleCachePath') -ne 'String' -or
                            ![string]::Equals($entry.GetValue('BundleCachePath'),$env:OV_CACHE,[StringComparison]::OrdinalIgnoreCase)) {exit 8}
                        $matchesFound++
                      } finally { $entry.Dispose() }
                    }
                  } finally { $uninstall.Dispose() }
                } finally { $base.Dispose() }
              }
            }
            if ($matchesFound -ne 1) {exit 9}
            [Console]::WriteLine('EXACT')
            """;

    static String cacheLeaf(String major, String version) {
        if (!major.matches("8|11|17|21|25")) throw new IllegalArgumentException();
        MsiUpdateCommand.version(version);
        return "DEV-BUNDLED-NOT-FOR-RELEASE-openveyra-" + version + "-jdk" + major + "-windows-x64.exe";
    }

    @FunctionalInterface
    interface DatabaseCheck {
        String product(String stage, BundleEvidence.Identity identity, boolean requireRollback) throws IOException;
    }

    static void matchDatabases(BundleEvidence.Pair pair, DatabaseCheck database) throws IOException {
        if (!pair.previous().product().equals(database.product("previous", pair.previous(), false))
                || !pair.candidate().product().equals(database.product("candidate", pair.candidate(), true)))
            throw new SecurityException("Retained MSI product mismatch");
    }

    BundleStep inspectInstalled(BundleEvidence.Pair pair) throws Exception {
        // Only select the role from MSI state. Recheck the complete identity, including
        // registration, both retained databases and cached engine, before advising.
        var next = pair.candidate();
        var prior = pair.previous();
        BundleStep role = installedRole(presence(next.version(), next.product()),
                presence(prior.version(), prior.product()));
        checkBundle(pair, role == BundleStep.CONFIRM_CANDIDATE);
        return role;
    }

    static BundleStep installedRole(MsiUpdateCommand.Presence next, MsiUpdateCommand.Presence prior) {
        // Both queries cover the same upgrade family, so ABSENT is never consistent with EXACT.
        if (next == MsiUpdateCommand.Presence.EXACT && prior == MsiUpdateCommand.Presence.OTHER)
            return BundleStep.CONFIRM_CANDIDATE;
        if (next == MsiUpdateCommand.Presence.OTHER && prior == MsiUpdateCommand.Presence.EXACT)
            return BundleStep.CONFIRM_PREVIOUS;
        throw new SecurityException("Ambiguous or absent installation");
    }

    void checkBundle(BundleEvidence.Pair pair, boolean candidate) throws Exception {
        matchDatabases(pair, (stage, identity, requireRollback) -> {
            Path file = root.resolve(stage).resolve("embedded.msi");
            protect(file, false);
            BundleEvidence.verify(file, identity.msi());
            String code = inspectDatabase(file, identity.version(), requireRollback);
            BundleEvidence.verify(file, identity.msi());
            return code;
        });
        var expected = candidate ? pair.candidate() : pair.previous();
        checkBurnCache(expected.bundle(), expected.product(), expected.version(), expected.engine());
    }

    void checkBurnCache(String id, String product, String version, String digest) throws Exception {
        if (!id.matches(GUID) || !product.matches(GUID) || id.equals(product) || !digest.matches("[0-9a-f]{64}"))
            throw new SecurityException();
        String leaf = cacheLeaf(major, version);
        requireMaintenanceHost();
        Path cache = Path.of("C:\\ProgramData\\Package Cache");
        Path engine = cache.resolve(id).resolve(leaf);
        var data = environment(version);
        data.put("OV_FAMILY", data.get("OV_UPGRADE").replace("{D4B2C9A0-", "{D4B2C9A1-"));
        data.put("OV_ID", id);
        data.put("OV_CACHE", engine.toString());
        if (!"EXACT".equals(query(REGISTERED, data))) throw new SecurityException("Bundle registration mismatch");
        if (!cache.getParent().toRealPath().equals(cache.getParent())
                || !Files.getFileStore(cache).type().equalsIgnoreCase("NTFS")) throw new SecurityException();
        protectUnder(cache, engine, false);
        BundleEvidence.verify(engine, digest);
        if (presence(version, product) != MsiUpdateCommand.Presence.EXACT)
            throw new SecurityException("Installed MSI mismatch");
    }

    @Override public int install(SignedPackage item) throws IOException {
        protect(item.payload(), false);
        requireNoKnownTargetProcess();
        return awaitNativeInstall(command("msiexec.exe", "/i", item.payload().toString(), "/qn", "/norestart",
                "REBOOT=ReallySuppress", "MSIRESTARTMANAGERCONTROL=DisableShutdown")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start());
    }
}
