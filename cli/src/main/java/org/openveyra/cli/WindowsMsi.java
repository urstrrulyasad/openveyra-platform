package org.openveyra.cli;

import org.openveyra.security.PersistentAntiRollbackStore.SignedPackage;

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

    Path protectedRoot() throws Exception {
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
        protect(root, true);
        for (String file : List.of("release.der", "state", ".state.lock",
                "candidate/manifest.txt", "candidate/package.msi", "previous/manifest.txt", "previous/package.msi"))
            protect(root.resolve(file), false);
        Path pending = root.resolve(".state.pending");
        if (!Files.notExists(pending, NOFOLLOW)) protect(pending, false);
        return root;
    }

    /** Require protected ancestors and no directory junctions, links or non-administrator writes. */
    private void protect(Path file, boolean directory) throws IOException {
        if (!file.startsWith(PROGRAMS) || !file.normalize().equals(file)) throw new SecurityException();
        for (Path p = file; p != null && p.startsWith(PROGRAMS); p = p.getParent()) {
            if ((directory || !p.equals(file) ? !Files.isDirectory(p, NOFOLLOW) : !Files.isRegularFile(p, NOFOLLOW))
                    || !p.toRealPath().equals(p) || Files.isSymbolicLink(p)) throw new SecurityException();
            var view = Files.getFileAttributeView(p, AclFileAttributeView.class, NOFOLLOW);
            if (view == null || !trusted.contains(view.getOwner())) throw new SecurityException();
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

    // PowerShell is restricted to fixed read-only registry and Windows Installer COM queries.
    // Metadata values enter via the process environment, never through script interpolation.
    private static String query(String source, Map<String, String> data) throws IOException {
        var pb = command("WindowsPowerShell/v1.0/powershell.exe",
                "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", source);
        pb.environment().putAll(data);
        Process p = pb.start();
        try (var stdout = p.getInputStream()) {
            if (await(p, 30) != 0) throw new IOException("MSI query refused");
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

    private Map<String,String> environment(SignedPackage item) {
        var data = new java.util.HashMap<String,String>();
        data.put("OV_NAME", "OpenVeyra JDK " + major + " Community (DEV preview)");
        data.put("OV_VERSION", item.manifest().versionLabel());
        data.put("OV_UPGRADE", "{D4B2C9A0-5A18-4F6D-9B72-3C8C4E12" + "0".repeat(4 - major.length()) + major + "}");
        return data;
    }

    @Override public String productCode(SignedPackage item, boolean requireRollback) throws IOException {
        protect(item.payload(), false);
        var data = environment(item);
        data.put("OV_FILE", item.payload().toString());
        data.put("OV_TRANSACTION", requireRollback ? "1" : "0");
        String code = query(INSPECT, data).toUpperCase(Locale.ROOT);
        if (!code.matches(GUID)) throw new SecurityException("Invalid MSI ProductCode");
        return code;
    }

    @Override public MsiUpdateCommand.Presence presence(SignedPackage item, String code) throws IOException {
        var data = environment(item);
        data.put("OV_CODE", code);
        var state = MsiUpdateCommand.Presence.valueOf(query(PRESENT, data));
        if (state == MsiUpdateCommand.Presence.ABSENT && !Files.notExists(target, NOFOLLOW))
            return MsiUpdateCommand.Presence.OTHER;
        if (state != MsiUpdateCommand.Presence.EXACT) return state;
        for (String leaf : List.of("openveyra-runtime.properties", "app-jdk/bin/java.exe",
                "mgmt-runtime/bin/java.exe", "bin/openveyra-enterprise.jar")) {
            Path file = target.resolve(leaf);
            protect(file, false);
            if (Files.size(file) == 0) return MsiUpdateCommand.Presence.OTHER;
        }
        var props = new java.util.Properties();
        try (var in = Files.newInputStream(target.resolve("openveyra-runtime.properties"), NOFOLLOW)) {
            props.load(in);
        }
        return major.equals(props.getProperty("selectedJdkMajor"))
                && item.manifest().versionLabel().equals(props.getProperty("packageVersion"))
                ? state : MsiUpdateCommand.Presence.OTHER;
    }

    @Override public int install(SignedPackage item) throws IOException {
        protect(item.payload(), false);
        return await(command("msiexec.exe", "/i", item.payload().toString(), "/qn", "/norestart",
                "REBOOT=ReallySuppress", "MSIRESTARTMANAGERCONTROL=DisableShutdown")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start(), 900);
    }
}
