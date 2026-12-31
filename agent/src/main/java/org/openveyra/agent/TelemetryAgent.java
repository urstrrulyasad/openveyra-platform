package org.openveyra.agent;

import java.lang.instrument.Instrumentation;
import java.lang.management.*;
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.util.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.security.MessageDigest;
import java.io.InputStream;
import java.util.concurrent.*;
import javax.management.ObjectName;
import javax.management.openmbean.CompositeData;

public final class TelemetryAgent {
    private TelemetryAgent() {}

    public static void premain(String args, Instrumentation instrumentation) {
        // Fail open: instrumentation must never prevent the host JVM from starting.
        try {
            installRuntimeInventory(instrumentation);
            String endpoint = System.getenv("OPENVEYRA_ENDPOINT");
            if (endpoint == null || endpoint.isBlank()) return;
            URI uri = URI.create(endpoint);
            String token = System.getenv("OPENVEYRA_TOKEN");
            if (!validEndpoint(uri) || token == null || token.isBlank()) {
                System.err.println("[openveyra] disabled: invalid endpoint or missing token");
                return;
            }
            int interval = parseInterval(System.getenv("OPENVEYRA_INTERVAL_SECONDS"));
            String id = UUID.randomUUID().toString();
            HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(2))
                    .followRedirects(HttpClient.Redirect.NEVER).build();
            ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "openveyra-telemetry");
                t.setDaemon(true);
                return t;
            });
            scheduler.scheduleWithFixedDelay(() -> {
                try {
                    HttpRequest request = HttpRequest.newBuilder(uri)
                        .timeout(Duration.ofSeconds(3))
                        .header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + token)
                        .POST(HttpRequest.BodyPublishers.ofString(sample(id))).build();
                    client.send(request, HttpResponse.BodyHandlers.discarding());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (Exception ignored) {
                    // No logging of URLs, payloads, tokens or unbounded retry queues.
                }
            }, 0, interval, TimeUnit.SECONDS);
            Runtime.getRuntime().addShutdownHook(new Thread(scheduler::shutdownNow,
                    "openveyra-shutdown"));
        } catch (Exception e) {
            System.err.println("[openveyra] disabled: initialization failed");
        }
    }

    // Optional local-only shutdown snapshot, with a strict byte/file/class budget.
    static void installRuntimeInventory(Instrumentation instrumentation) {
        String setting=System.getenv("OPENVEYRA_RUNTIME_INVENTORY_DIR");
        if(setting==null||setting.isBlank()||instrumentation==null)return;
        try {
            Path folder=Path.of(setting).toAbsolutePath().normalize();
            if(!Files.isDirectory(folder,LinkOption.NOFOLLOW_LINKS))throw new IllegalArgumentException();
            Set<PosixFilePermission> permissions=Files.getPosixFilePermissions(folder,LinkOption.NOFOLLOW_LINKS);
            if(permissions.stream().anyMatch(x->x.name().startsWith("GROUP_")||x.name().startsWith("OTHERS_")))throw new IllegalArgumentException();
            Runtime.getRuntime().addShutdownHook(new Thread(()->{
                try { writeRuntimeInventory(instrumentation,folder); }
                catch(Exception e){System.err.println("[openveyra] local inventory unavailable");}
            },"openveyra-runtime-inventory"));
        } catch(Exception e) {System.err.println("[openveyra] local inventory disabled: private POSIX directory required");}
    }
    static void writeRuntimeInventory(Instrumentation instrumentation,Path folder) throws Exception {
        Class<?>[] classes=instrumentation.getAllLoadedClasses();
        Map<Path,Integer> counts=new HashMap<>();
        int observed=0,unknown=0;
        for(Class<?> type:classes){
            if(observed>=100_000)break;
            observed++;
            try {
                var source=type.getProtectionDomain().getCodeSource();
                if(source==null||!"file".equals(source.getLocation().getProtocol())){unknown++;continue;}
                Path path=Path.of(source.getLocation().toURI()).toAbsolutePath().normalize();
                if(!Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS)||!path.toString().endsWith(".jar")||(!counts.containsKey(path)&&counts.size()>=256)){unknown++;continue;}
                counts.merge(path,1,Integer::sum);
            }catch(Exception e){unknown++;}
        }
        long bytesLeft=64L*1024*1024;
        StringJoiner entries=new StringJoiner(",","[","]");
        for(var item:counts.entrySet()){
            try{
                long size=Files.size(item.getKey());
                if(size>16L*1024*1024||size>bytesLeft){unknown+=item.getValue();continue;}
                bytesLeft-=size;
                MessageDigest digest=MessageDigest.getInstance("SHA-256");
                long seen=0;
                try(InputStream input=Files.newInputStream(item.getKey(),LinkOption.NOFOLLOW_LINKS)){
                    byte[] buffer=new byte[16384];int n;
                    while((n=input.read(buffer))!=-1){seen+=n;if(seen>size)throw new IllegalArgumentException();digest.update(buffer,0,n);}
                }
                if(seen!=size)throw new IllegalArgumentException();
                entries.add("{\"sha256\":\""+HexFormat.of().formatHex(digest.digest())+"\",\"loadedClassCount\":"+item.getValue()+"}");
            }catch(Exception e){unknown+=item.getValue();}
        }
        Path file=Files.createTempFile(folder,"openveyra-loaded-",".json",PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(file,"{\"observedClasses\":"+observed+",\"unknownOriginClasses\":"+unknown+",\"truncated\":"+(classes.length>observed)+",\"archives\":"+entries+"}");
    }

    static boolean validEndpoint(URI uri) {
        if (uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null
                || uri.getQuery() != null) return false;
        if ("https".equalsIgnoreCase(uri.getScheme())) return true;
        return "http".equalsIgnoreCase(uri.getScheme()) &&
                ("127.0.0.1".equals(uri.getHost()) || "[::1]".equals(uri.getHost()));
    }

    static int parseInterval(String raw) {
        if (raw == null) return 10;
        int value = Integer.parseInt(raw);
        if (value < 1 || value > 300) throw new IllegalArgumentException("interval out of range");
        return value;
    }

    static String sample(String id) {
        MemoryUsage heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
        long gcCount = 0, gcMillis = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            if (gc.getCollectionCount() >= 0) gcCount += gc.getCollectionCount();
            if (gc.getCollectionTime() >= 0) gcMillis += gc.getCollectionTime();
        }
        ThreadMXBean threads = ManagementFactory.getThreadMXBean();
        RuntimeMXBean runtime = ManagementFactory.getRuntimeMXBean();
        long cpuNanos = -1;
        if (ManagementFactory.getOperatingSystemMXBean() instanceof
                com.sun.management.OperatingSystemMXBean os) cpuNanos = os.getProcessCpuTime();
        // id is generated locally as a UUID. No application identifiers, hostnames or dumps.
        String operations = operationMetrics();
        return "{\"schemaVersion\":" + (operations.isEmpty() ? 1 : 2) + ",\"instanceId\":\"" + id +
                "\",\"timestampEpochMs\":" + System.currentTimeMillis() +
                ",\"uptimeMs\":" + runtime.getUptime() +
                ",\"heapUsedBytes\":" + heap.getUsed() +
                ",\"heapCommittedBytes\":" + heap.getCommitted() +
                ",\"heapMaxBytes\":" + heap.getMax() +
                ",\"liveThreads\":" + threads.getThreadCount() +
                ",\"gcCollections\":" + gcCount +
                ",\"gcCollectionTimeMs\":" + gcMillis +
                ",\"processCpuTimeNs\":" + cpuNanos + operations + "}";
    }

    // Only the known local MBean and exact numeric fields can enter the wire format.
    static String operationMetrics() {
        try {
            if (!Boolean.getBoolean("openveyra.observe.enabled")) return "";
            var server = ManagementFactory.getPlatformMBeanServer();
            var name = new ObjectName("org.openveyra.observe:type=Runtime");
            if (!server.isRegistered(name)) return "";
            Object attribute = server.getAttribute(name, "Snapshot");
            if (!(attribute instanceof CompositeData data)) return "";
            String[] prefixes = {"http", "jdbc", "pool", "kafkaPublish", "kafkaConsume"};
            String[] suffixes = {"Count", "Errors", "TotalMicros", "MaxMicros",
                "Le1ms", "Le10ms", "Le100ms", "Le1000ms", "Over1000ms"};
            if (data.getCompositeType().keySet().size() != prefixes.length * suffixes.length) return "";
            StringBuilder result = new StringBuilder();
            for (String prefix : prefixes) {
                for (String suffix : suffixes) {
                    String key = prefix + suffix;
                    if (!(data.get(key) instanceof Long n) || n < 0 || n > 9_007_199_254_740_991L) return "";
                    result.append(",\"").append(key).append("\":").append(n);
                }
            }
            return result.toString();
        } catch (Exception | LinkageError ignored) {
            return "";
        }
    }
}
