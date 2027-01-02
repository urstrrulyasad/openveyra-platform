package org.openveyra.agent;

import java.lang.management.ManagementFactory;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import javax.management.Attribute;
import javax.management.AttributeList;
import javax.management.MBeanServer;
import javax.management.ObjectName;

/**
 * Opt-in current HikariCP gauges; never acquisition timings or identities.
 * Keep this allowlist and bounds aligned with the independent Java 8 agent.
 * Both agent jars remain self-contained for their supported JVMs.
 */
final class HikariPoolPressure {
    private static final int MAX_POOLS = 64;
    private static final long MAX_GAUGE = 1_000_000L;
    private static final String[] SOURCE = {"ActiveConnections", "IdleConnections", "ThreadsAwaitingConnection"};
    private static final String[] FIELDS = {"hikariActive", "hikariIdle", "hikariWaiting"};

    private HikariPoolPressure() {}

    static String sample() {
        try {
            if (!Boolean.getBoolean("openveyra.observe.pool.enabled")) return "";
            return collect(ManagementFactory.getPlatformMBeanServer());
        } catch (Exception | LinkageError unavailable) {
            // Optional metrics cannot prevent normal sampling or JVM startup.
            return "";
        }
    }

    private static String collect(MBeanServer server) throws Exception {
        // Known local HikariCP JMX ObjectName shapes only. Newer releases can
        // use either a single type property or explicit type and name properties.
        Set<ObjectName> oldNames = server.queryNames(new ObjectName("com.zaxxer.hikari:type=Pool (*)"), null);
        Set<ObjectName> newNames = server.queryNames(new ObjectName("com.zaxxer.hikari:type=Pool,name=*"), null);
        // A process configured with both conventions may alias the same pool.
        // Fail closed rather than trying to equate or export names.
        if (!oldNames.isEmpty() && !newNames.isEmpty()) return "";
        Set<ObjectName> names = oldNames.isEmpty() ? newNames : oldNames;
        if (names.isEmpty() || names.size() > MAX_POOLS) return "";
        long[] totals = new long[SOURCE.length];
        for (ObjectName name : names) {
            // The fixed patterns exclude PoolConfig beans and other attributes.
            if (!"com.zaxxer.hikari".equals(name.getDomain())) return "";
            Map<String, Long> values = numericAttributes(server.getAttributes(name, SOURCE.clone()));
            if (values == null) return "";
            for (int i = 0; i < SOURCE.length; i++) {
                totals[i] += values.get(SOURCE[i]);
                if (totals[i] > MAX_GAUGE) return "";
            }
        }
        StringBuilder result = new StringBuilder(",\"hikariPools\":").append(names.size());
        for (int i = 0; i < SOURCE.length; i++)
            result.append(",\"").append(FIELDS[i]).append("\":").append(totals[i]);
        return result.toString();
    }

    private static Map<String, Long> numericAttributes(AttributeList attributes) {
        if (attributes == null || attributes.size() != SOURCE.length) return null;
        Map<String, Long> values = new HashMap<>();
        for (Object item : attributes) {
            if (!(item instanceof Attribute)) return null;
            Attribute attr = (Attribute) item;
            boolean known = false;
            for (String field : SOURCE) known |= field.equals(attr.getName());
            Object raw = attr.getValue();
            if (!known || !(raw instanceof Integer)) return null;
            int number = (Integer) raw;
            if (number < 0 || number > MAX_GAUGE || values.put(attr.getName(), (long) number) != null)
                return null;
        }
        return values;
    }
}
