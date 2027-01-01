package org.openveyra.agent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;

class RemoteOtlpExporterTest {
    @TempDir Path temp;
    @Test void explicitHttpsPolicyAndRealTlsTransport() throws Exception {
        String suffix = System.getProperty("os.name").toLowerCase(java.util.Locale.ROOT).contains("win") ? ".exe" : "";
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool" + suffix).toString();
        Path keys = temp.resolve("server.p12"), cert = temp.resolve("cert.der"), trust = temp.resolve("trust.p12");
        execute(keytool, "-genkeypair", "-alias", "tls", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "2", "-dname", "CN=remote-otlp-test.invalid", "-ext", "SAN=IP:127.0.0.1",
                "-storetype", "PKCS12", "-keystore", keys.toString(), "-storepass", "testonly", "-keypass", "testonly", "-noprompt");
        execute(keytool, "-exportcert", "-alias", "tls", "-keystore", keys.toString(), "-storepass", "testonly", "-file", cert.toString());
        execute(keytool, "-importcert", "-alias", "tls", "-file", cert.toString(), "-storetype", "PKCS12",
                "-keystore", trust.toString(), "-storepass", "testonly", "-noprompt");
        RemoteOtlpSmoke.exercise(keys, trust);
    }
    private static void execute(String executable, String... args) throws Exception {
        var command = new ArrayList<String>();
        command.add(executable); command.addAll(List.of(args));
        Process process = new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try { assertTrue(process.waitFor(30, TimeUnit.SECONDS), "keytool timeout"); assertEquals(0, process.exitValue()); }
        finally { if (process.isAlive()) process.destroyForcibly(); }
    }
}
