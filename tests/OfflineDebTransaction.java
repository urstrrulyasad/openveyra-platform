import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import org.openveyra.security.UpdateVerifier;
import org.openveyra.cli.OpenVeyraCli;

/** Standalone integration fixture for the disposable, network-disabled CI container only. */
public class OfflineDebTransaction {
    static final Path ROOT = Path.of("/root/ov-fixture");
    static final Path KEY = ROOT.resolve("test.der"), STATE = ROOT.resolve("floor");

    static void command(String... argv) throws Exception {
        if (new ProcessBuilder(argv).inheritIO().start().waitFor() != 0)
            throw new AssertionError("Fixture generation failed");
    }

    static Path fixture(KeyPair pair, int n, boolean healthy) throws Exception {
        String version = "0.1." + n;
        Path dir = Files.createDirectory(ROOT.resolve("stage" + n));
        Path source = Files.createDirectory(ROOT.resolve("src" + n));
        Path control = Files.createDirectory(source.resolve("DEBIAN"));
        Path app = Files.createDirectories(source.resolve("opt/openveyra/jdk-21"));
        Files.writeString(app.resolve("openveyra-runtime.properties"),
                "selectedJdkMajor=" + (healthy ? 21 : 8) + "\npackageVersion=" + version + "\n");
        for (String role : List.of("app-jdk", "mgmt-runtime")) {
            Path launcher = Files.createDirectories(app.resolve(role + "/bin")).resolve("java");
            Files.copy(Path.of("/usr/bin/true"), launcher);
            if (!launcher.toFile().setExecutable(true)) throw new IOException();
        }
        if (n != 6) {
            Path compiler = app.resolve("app-jdk/bin/javac");
            Files.copy(Path.of("/usr/bin/true"), compiler);
            if (!compiler.toFile().setExecutable(true)) throw new IOException();
        }
        Path collector = Files.createDirectory(app.resolve("bin")).resolve("openveyra-enterprise.jar");
        try (var zip = new java.util.zip.ZipOutputStream(Files.newOutputStream(collector))) {
            zip.putNextEntry(new java.util.zip.ZipEntry("BOOT-INF/lib/h2-2.4.240.jar"));
            zip.write(1);
            zip.putNextEntry(new java.util.zip.ZipEntry("BOOT-INF/classes/db/migration-h2/V1__initial.sql"));
            zip.write(n == 4 ? 42 : 1);
            if (n > 1) {
                zip.putNextEntry(new java.util.zip.ZipEntry("BOOT-INF/classes/db/migration-h2/V2__index.sql"));
                zip.write(2);
            }
        }
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(collector)));
        Files.writeString(control.resolve("control"), "Package: openveyra-21\nVersion: " + version
                + "\nX-OpenVeyra-Collector-SHA256: " + (n == 5 ? "0".repeat(64) : sha)
                + "\nArchitecture: amd64\nMaintainer: Test <fixture@example.invalid>\nDescription: Synthetic CI layout\n");
        Path payload = dir.resolve("payload.bin");
        command("/usr/bin/dpkg-deb", "--build", source.toString(), payload.toString());
        Files.setPosixFilePermissions(payload, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(payload)));
        Instant expiry = Instant.now().plusSeconds(3600);
        var m = new UpdateVerifier.Manifest("openveyra", n, version, "fixture", digest, expiry, "");
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(m.canonicalBytes());
        Files.writeString(dir.resolve("manifest.txt"), "product=openveyra\nversionSequence=" + n + "\nversionLabel="
                + version + "\nkeyId=fixture\npayloadSha256=" + digest + "\nexpiresAtEpochMs=" + expiry.toEpochMilli()
                + "\nsignatureBase64=" + Base64.getEncoder().encodeToString(signer.sign()) + "\n");
        return dir;
    }

    static void cli(int expected, String... args) throws Exception {
        var cmd = new ArrayList<>(List.of(System.getProperty("java.home") + "/bin/java", "-cp",
                System.getProperty("java.class.path"), OpenVeyraCli.class.getName()));
        cmd.addAll(Arrays.asList(args));
        int rc = new ProcessBuilder(cmd).inheritIO().start().waitFor();
        if (rc != expected) throw new AssertionError("CLI exit " + rc + ", expected " + expected);
    }

    static void apply(int code, Path candidate, Path prior) throws Exception {
        cli(code, "update", "activate-deb", "21", candidate.toString(), prior.toString(),
                KEY.toString(), "fixture", STATE.toString(), "--confirm-offline");
    }

    public static void main(String[] args) throws Exception {
        if (!"1".equals(System.getenv("OV_DISPOSABLE_DEB_TEST")) || !Files.exists(Path.of("/.dockerenv"))
                || Files.exists(Path.of("/opt/openveyra")) || !Files.exists(Path.of("/usr/bin/dpkg")))
            throw new IllegalStateException("Requires a fresh disposable CI container");
        Files.createDirectory(ROOT);
        var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.write(KEY, key.getPublic().getEncoded());
        Path initial = fixture(key, 1, true), next = fixture(key, 2, true), bad = fixture(key, 3, false);
        command("/usr/bin/dpkg", "--install", initial.resolve("payload.bin").toString());
        cli(0, "update", "state", "init", "--state", STATE.toString(), "--installed-sequence", "1");
        apply(0, next, initial);
        apply(2, next, initial);
        apply(3, bad, next);
        apply(3, fixture(key, 4, true), next); // Same names, different V1 contents.
        apply(3, fixture(key, 5, true), next); // Signed control digest does not match installed bytes.
        apply(3, fixture(key, 6, true), next); // Runtime present, but missing the JDK compiler.
        if (!Files.isExecutable(Path.of("/opt/openveyra/jdk-21/app-jdk/bin/javac")))
            throw new AssertionError("Compiler not restored");
        if (!Files.readString(STATE).equals("seq=2\n")
                || !Files.readString(Path.of("/opt/openveyra/jdk-21/openveyra-runtime.properties"))
                    .contains("packageVersion=0.1.2")) throw new AssertionError("Package and floor disagree");
        System.out.println("PASS: dpkg upgrade, replay refusal and automatic restoration after failed layout check");
    }
}
