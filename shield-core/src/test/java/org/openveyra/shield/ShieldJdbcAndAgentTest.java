package org.openveyra.shield;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class ShieldJdbcAndAgentTest {
    private AtomicInteger delegateExecCount;
    private Connection stubConnection;

    @BeforeEach
    void setup() {
        ShieldJdbcDriver.clearEvents();
        delegateExecCount = new AtomicInteger(0);
        PreparedStatement stubPs = (PreparedStatement) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{PreparedStatement.class},
                (proxy, method, args) -> {
                    if ("executeQuery".equals(method.getName())) {
                        delegateExecCount.incrementAndGet();
                        return null;
                    }
                    return defaultReturn(method.getReturnType());
                });
        Statement stubStmt = (Statement) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{Statement.class},
                (proxy, method, args) -> {
                    if (method.getName().startsWith("execute")) {
                        delegateExecCount.incrementAndGet();
                        return null;
                    }
                    return defaultReturn(method.getReturnType());
                });
        stubConnection = (Connection) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, args) -> {
                    if ("createStatement".equals(method.getName())) return stubStmt;
                    if ("prepareStatement".equals(method.getName())) return stubPs;
                    return defaultReturn(method.getReturnType());
                });
    }

    @Test
    void blocksSqlInjectionBeforeDelegateExecution() throws Exception {
        ShieldEngine engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of(".")));
        Connection guarded = ShieldJdbcDriver.wrap(stubConnection, new ShieldRuntimeGuards(engine));
        Statement st = guarded.createStatement();

        assertThrows(SQLException.class, () -> st.executeQuery("SELECT * FROM users WHERE id = '1' OR '1'='1'"));
        assertThrows(SQLException.class, () -> st.executeUpdate("DELETE FROM ledger; DROP TABLE ledger; --"));
        assertEquals(0, delegateExecCount.get(), "Malicious SQL must be blocked BEFORE reaching delegate JDBC driver");
        assertEquals(2, ShieldJdbcDriver.recentEvents().size());
    }

    @Test
    void allowsCleanAndParameterizedQueries() throws Exception {
        ShieldEngine engine = new ShieldEngine(ShieldEngine.ShieldPolicy.bankingDefault(Path.of(".")));
        Connection guarded = ShieldJdbcDriver.wrap(stubConnection, new ShieldRuntimeGuards(engine));

        Statement st = guarded.createStatement();
        st.executeQuery("SELECT count(*) FROM health");
        assertEquals(1, delegateExecCount.get());

        PreparedStatement ps = guarded.prepareStatement("SELECT * FROM users WHERE email = ?");
        ps.executeQuery();
        assertEquals(2, delegateExecCount.get());
        assertTrue(ShieldJdbcDriver.recentEvents().isEmpty());
    }

    @Test
    void monitorModeAllowsWithoutBlocking() throws Exception {
        ShieldEngine.ShieldPolicy monitorPolicy = new ShieldEngine.ShieldPolicy(
                ShieldEngine.Mode.MONITOR,
                java.util.Set.of("java.lang."),
                java.util.Set.of(),
                java.util.Set.of(),
                java.util.Set.of(),
                Path.of("."),
                false,
                false,
                100
        );
        Connection guarded = ShieldJdbcDriver.wrap(stubConnection, new ShieldRuntimeGuards(new ShieldEngine(monitorPolicy)));
        Statement st = guarded.createStatement();
        st.executeQuery("SELECT * FROM users WHERE name = 'alice'");
        assertEquals(1, delegateExecCount.get());
    }

    @Test
    void agentParsesArgsAndConfiguresDefaultJdbcGuards() {
        ShieldEngine engine = ShieldAgent.buildEngineFromArgs("mode=protect,allowAttach=false,allowHeapDump=false,maxRps=50");
        assertEquals(ShieldEngine.Mode.PROTECT, engine.policy().mode());
        assertEquals(50, engine.policy().maxRequestsPerSecondPerKey());
        assertFalse(engine.policy().allowDynamicAttach());
        assertFalse(engine.policy().allowHeapDump());
        ShieldAgent.activate(engine, false);
        assertNotNull(ShieldJdbcDriver.defaultGuards());
    }

    @Test
    void driverAcceptsOnlyOpenVeyraPrefix() {
        ShieldJdbcDriver driver = new ShieldJdbcDriver();
        assertTrue(driver.acceptsURL("jdbc:openveyra:h2:mem:test"));
        assertFalse(driver.acceptsURL("jdbc:h2:mem:test"));
    }

    private static Object defaultReturn(Class<?> type) {
        if (type == boolean.class) return false;
        if (type == int.class) return 0;
        if (type == long.class) return 0L;
        return null;
    }
}
