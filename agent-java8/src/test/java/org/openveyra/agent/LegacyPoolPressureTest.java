package org.openveyra.agent;

import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.management.ObjectName;
import javax.management.StandardMBean;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class LegacyPoolPressureTest {
    public interface PoolMBean {
        int getActiveConnections(); int getIdleConnections(); int getThreadsAwaitingConnection();
    }
    public static class Pool implements PoolMBean {
        final int active, idle, waiting;
        Pool(int active, int idle, int waiting) { this.active=active; this.idle=idle; this.waiting=waiting; }
        public int getActiveConnections(){ return active; }
        public int getIdleConnections(){ return idle; }
        public int getThreadsAwaitingConnection(){ return waiting; }
    }

    @Test void optInAggregateUnavailableAndNoIdentifierLeak() throws Exception {
        final String flag = "openveyra.observe.pool.enabled", mem="openveyra.observe.memory.enabled",
                ops="openveyra.observe.enabled";
        String old = System.getProperty(flag), oldMem=System.getProperty(mem), oldOps=System.getProperty(ops);
        javax.management.MBeanServer server = ManagementFactory.getPlatformMBeanServer();
        List<ObjectName> registered = new ArrayList<>();
        String id=UUID.randomUUID().toString();
        try {
            System.clearProperty(flag);System.clearProperty(mem);System.clearProperty(ops);
            for(int i=0;i<2;i++){
                ObjectName name=new ObjectName("com.zaxxer.hikari:type=Pool (test-private-name-"+i+")");
                server.registerMBean(new StandardMBean(new Pool(i+1,2,3),PoolMBean.class),name);
                registered.add(name);
            }
            assertTrue(Java8TelemetryAgent.sample(id).contains("\"schemaVersion\":1"));
            assertFalse(Java8TelemetryAgent.sample(id).contains("hikariPools"));
            System.setProperty(flag,"true");
            String data=Java8TelemetryAgent.sample(id);
            assertTrue(data.contains("\"schemaVersion\":5"));
            for(String field:new String[]{"\"hikariPools\":2","\"hikariActive\":3","\"hikariIdle\":4","\"hikariWaiting\":6"})
                assertTrue(data.contains(field));
            assertFalse(data.contains("test-private-name"));
            assertFalse(data.contains("poolCount"));
            System.setProperty(mem,"true");
            assertTrue(Java8TelemetryAgent.sample(id).contains("\"schemaVersion\":7"));
            System.setProperty(ops,"true");
            ObjectName runtime = new ObjectName("org.openveyra.observe:type=Runtime");
            javax.management.openmbean.CompositeData zero = zeroOperations();
            server.registerMBean(new StandardMBean((LegacyOptionalMetricsSmoke.SnapshotMBean) () -> zero,
                    LegacyOptionalMetricsSmoke.SnapshotMBean.class), runtime);
            registered.add(runtime);
            assertTrue(Java8TelemetryAgent.sample(id).contains("\"schemaVersion\":8"));
            System.clearProperty(mem);
            assertTrue(Java8TelemetryAgent.sample(id).contains("\"schemaVersion\":6"));
            System.clearProperty(ops);
            server.unregisterMBean(runtime);
            registered.remove(runtime);
            ObjectName broken = new ObjectName("com.zaxxer.hikari:type=Pool (invalid)");
            server.registerMBean(new StandardMBean(new Pool(-1,2,0),PoolMBean.class),broken);registered.add(broken);
            assertFalse(Java8TelemetryAgent.sample(id).contains("hikariPools"));
            server.unregisterMBean(broken);registered.remove(broken);
            ObjectName over = new ObjectName("com.zaxxer.hikari:type=Pool (over-limit)");
            server.registerMBean(new StandardMBean(new Pool(1_000_000,0,0),PoolMBean.class),over);registered.add(over);
            assertFalse(Java8TelemetryAgent.sample(id).contains("hikariPools"));
            server.unregisterMBean(over);registered.remove(over);
            for(int i=0;i<63;i++){
                ObjectName name=new ObjectName("com.zaxxer.hikari:type=Pool (extra-"+i+")");
                server.registerMBean(new StandardMBean(new Pool(0,0,0),PoolMBean.class),name);registered.add(name);
            }
            assertFalse(Java8TelemetryAgent.sample(id).contains("hikariPools"));
            for(ObjectName name:registered)server.unregisterMBean(name);
            registered.clear();
            assertTrue(Java8TelemetryAgent.sample(id).contains("\"schemaVersion\":1"));
            ObjectName modern = new ObjectName("com.zaxxer.hikari:type=Pool,name=private-modern");
            server.registerMBean(new StandardMBean(new Pool(1,2,3),PoolMBean.class),modern);registered.add(modern);
            assertTrue(Java8TelemetryAgent.sample(id).contains("\"hikariPools\":1"));
        } finally {
            for(ObjectName name:registered)server.unregisterMBean(name);
            restore(flag,old);restore(mem,oldMem);restore(ops,oldOps);
        }
    }
    private static javax.management.openmbean.CompositeData zeroOperations() throws Exception {
        java.util.Map<String,Object> fields = new java.util.LinkedHashMap<>();
        for(String prefix:new String[]{"http","jdbc","pool","kafkaPublish","kafkaConsume"})
            for(String suffix:new String[]{"Count","Errors","TotalMicros","MaxMicros","Le1ms","Le10ms",
                    "Le100ms","Le1000ms","Over1000ms"})fields.put(prefix+suffix,0L);
        String[] keys=fields.keySet().toArray(new String[0]);
        javax.management.openmbean.OpenType<?>[] types=new javax.management.openmbean.OpenType<?>[keys.length];
        java.util.Arrays.fill(types,javax.management.openmbean.SimpleType.LONG);
        return new javax.management.openmbean.CompositeDataSupport(new javax.management.openmbean.CompositeType(
                "test","test",keys,keys,types),fields);
    }
    private static void restore(String key,String old) {
        if(old==null)System.clearProperty(key);else System.setProperty(key,old);
    }
}
