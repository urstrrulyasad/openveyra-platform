package org.openveyra.shield;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ObjectInputFilter;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ShieldEngineTest {
    @TempDir
    Path root;

    @Test
    void bankingProtectModeBlocksAllCoreAttackVectors() throws Exception {
        ShieldEngine shield = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(root));

        // JNDI
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkJndiLookup("ldap://evil.example/exploit").action());
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkJndiLookup("rmi://evil.example/obj").action());
        assertEquals(ShieldEngine.Action.ALLOW, shield.checkJndiLookup("java:comp/env/jdbc/ledger").action());

        // Process execution
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkProcessExec("cmd.exe").action());
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkProcessExec("/bin/sh").action());

        // SSRF including metadata IP and IPv6-mapped loopback
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkOutboundUri(
                URI.create("http://169.254.169.254/latest/meta-data/"),
                InetAddress.getByName("169.254.169.254")).action());
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkOutboundUri(
                URI.create("http://[::ffff:127.0.0.1]/admin"),
                InetAddress.getByName("::ffff:127.0.0.1")).action());
        assertEquals(ShieldEngine.Action.ALLOW, shield.checkOutboundUri(
                URI.create("https://example.org/api"),
                InetAddress.getByName("93.184.216.34")).action());

        // Path traversal
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkPathAccess(root.resolve("../../etc/passwd")).action());
        assertEquals(ShieldEngine.Action.ALLOW, shield.checkPathAccess(root.resolve("reports/daily.json")).action());

        // Native load
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkNativeLibrarySha256("deadbeef").action());

        // Weak crypto / TLS
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkCryptoAlgorithm("TLSv1.0").action());
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkCryptoAlgorithm("AES/ECB/PKCS5Padding").action());
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkCryptoAlgorithm("MD5").action());
        assertEquals(ShieldEngine.Action.ALLOW, shield.checkCryptoAlgorithm("TLSv1.3").action());
        assertEquals(ShieldEngine.Action.ALLOW, shield.checkCryptoAlgorithm("AES/GCM/NoPadding").action());

        // SQLi & XSS
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkSqlFragment("1' OR '1'='1").action());
        assertEquals(ShieldEngine.Action.ALLOW, shield.checkSqlFragment("invoice-2026-0042").action());
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkXssPayload("<script>alert(1)</script>").action());
        assertEquals(ShieldEngine.Action.ALLOW, shield.checkXssPayload("{\"status\":\"ok\"}").action());

        // Attach & heap dump
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkDiagnosticAttach().action());
        assertEquals(ShieldEngine.Action.BLOCK, shield.checkHeapDump().action());
    }

    @Test
    void deserializationFilterRejectsDisallowedClassesAndAllowsJdkBasics() {
        ShieldEngine shield = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(root));
        ObjectInputFilter filter = shield.deserializationFilter();
        assertEquals(ObjectInputFilter.Status.ALLOWED, filter.checkInput(infoOf(String.class, 1)));
        assertEquals(ObjectInputFilter.Status.REJECTED, filter.checkInput(infoOf(javax.management.BadAttributeValueExpException.class, 1)));
        assertEquals(ObjectInputFilter.Status.REJECTED, filter.checkInput(infoOf(String.class, 12)));
    }

    @Test
    void monitorModeFailsOpenAndRateLimitShedsFlood() {
        ShieldEngine monitor = new ShieldEngine(new ShieldEngine.ShieldPolicy(
                ShieldEngine.Mode.MONITOR, Set.of("java.lang."), Set.of(), Set.of(), Set.of(), root, true, true, 2));
        assertEquals(ShieldEngine.Action.ALLOW, monitor.checkJndiLookup("ldap://evil.example/x").action());

        ShieldEngine protect = new ShieldEngine(new ShieldEngine.ShieldPolicy(
                ShieldEngine.Mode.PROTECT, Set.of("java.lang."), Set.of(), Set.of(), Set.of(), root, false, false, 2));
        assertEquals(ShieldEngine.Action.ALLOW, protect.checkRateLimit("client-1", 100L).action());
        assertEquals(ShieldEngine.Action.ALLOW, protect.checkRateLimit("client-1", 100L).action());
        assertEquals(ShieldEngine.Action.BLOCK, protect.checkRateLimit("client-1", 100L).action());
        assertEquals(ShieldEngine.Action.ALLOW, protect.checkRateLimit("client-2", 100L).action());
    }

    private static ObjectInputFilter.FilterInfo infoOf(Class<?> clazz, long depth) {
        return new ObjectInputFilter.FilterInfo() {
            @Override public Class<?> serialClass() { return clazz; }
            @Override public long arrayLength() { return -1; }
            @Override public long depth() { return depth; }
            @Override public long references() { return 1; }
            @Override public long streamBytes() { return 10; }
        };
    }
}
