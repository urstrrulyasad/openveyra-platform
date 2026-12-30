package org.openveyra.shield;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InvalidClassException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class ShieldRuntimeGuardsTest {
    @TempDir
    Path root;

    @Test
    void blocksMaliciousHttpBeforeBusinessLogicExecutes() {
        ShieldEngine engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(root));
        ShieldRuntimeGuards guards = new ShieldRuntimeGuards(engine);
        AtomicBoolean ran = new AtomicBoolean(false);

        var sqli = guards.guardHttpRequest(
                new ShieldRuntimeGuards.HttpRequestContext("c1", "GET", "/api/users", Map.of("q", "1' OR '1'='1"), 10L),
                () -> { ran.set(true); return "ok"; });
        assertFalse(sqli.executed());
        assertFalse(ran.get());
        assertEquals(ShieldEngine.Action.BLOCK, sqli.event().action());

        var trav = guards.guardHttpRequest(
                new ShieldRuntimeGuards.HttpRequestContext("c1", "GET", "/files/../../etc/passwd", Map.of(), 10L),
                () -> { ran.set(true); return "ok"; });
        assertFalse(trav.executed());
        assertFalse(ran.get());

        var ok = guards.guardHttpRequest(
                new ShieldRuntimeGuards.HttpRequestContext("c1", "GET", "/api/users", Map.of("q", "alice"), 10L),
                () -> { ran.set(true); return "allowed-response"; });
        assertTrue(ok.executed());
        assertTrue(ran.get());
        assertEquals("allowed-response", ok.value());
    }

    @Test
    void enforcesContextualJdbcPreparedStatementPolicy() {
        ShieldEngine engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(root));
        ShieldRuntimeGuards guards = new ShieldRuntimeGuards(engine);
        AtomicBoolean ran = new AtomicBoolean(false);

        // Unparameterized quoted literal blocked in PROTECT mode
        var dyn = guards.guardJdbcQuery("SELECT * FROM accounts WHERE owner='alice'", false,
                () -> { ran.set(true); return 1; });
        assertFalse(dyn.executed());
        assertFalse(ran.get());

        // Parameterized PreparedStatement allowed even with quotes in user data
        var param = guards.guardJdbcQuery("SELECT * FROM accounts WHERE owner=?", true,
                () -> { ran.set(true); return 1; });
        assertTrue(param.executed());
        assertTrue(ran.get());
    }

    @Test
    void blocksRealJdkDeserializationOfDisallowedClassBeforeInstantiation() throws Exception {
        ShieldEngine engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(root));
        ShieldRuntimeGuards guards = new ShieldRuntimeGuards(engine);

        // Allowed JDK String passes
        byte[] okBytes = ShieldRuntimeGuards.serializeForTest("safe-payload");
        assertEquals("safe-payload", guards.deserializeSafely(okBytes));

        // Disallowed class blocked by real JDK ObjectInputFilter (JEP 290)
        byte[] blockedBytes = ShieldRuntimeGuards.serializeForTest(
                new javax.management.BadAttributeValueExpException("gadget"));
        assertThrows(InvalidClassException.class, () -> guards.deserializeSafely(blockedBytes));
    }

    @Test
    void blocksProcessJndiAndSsrfBeforeSideEffects() throws Exception {
        ShieldEngine engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(root));
        ShieldRuntimeGuards guards = new ShieldRuntimeGuards(engine);
        AtomicBoolean ran = new AtomicBoolean(false);

        assertFalse(guards.guardProcess(List.of("cmd.exe", "/c", "echo pwn")).executed());
        assertFalse(guards.guardJndi("ldap://attacker.example/a", () -> { ran.set(true); return "x"; }).executed());
        assertFalse(guards.guardOutbound(
                URI.create("http://169.254.169.254/latest/meta-data/"),
                InetAddress.getByName("169.254.169.254"),
                () -> { ran.set(true); return "x"; }).executed());
        assertFalse(ran.get());
    }

    @Test
    void monitorModeAllowsWithZeroBlocking() {
        ShieldEngine monitor = new ShieldEngine(new ShieldEngine.ShieldPolicy(
                ShieldEngine.Mode.MONITOR, Set.of("java.lang."), Set.of(), Set.of(), Set.of(), root, true, true, 100));
        ShieldRuntimeGuards guards = new ShieldRuntimeGuards(monitor);
        var res = guards.guardHttpRequest(
                new ShieldRuntimeGuards.HttpRequestContext("c1", "GET", "/api", Map.of("q", "<script>x</script>"), 1L),
                () -> "monitor-ok");
        assertTrue(res.executed());
        assertEquals("monitor-ok", res.value());
    }
}
