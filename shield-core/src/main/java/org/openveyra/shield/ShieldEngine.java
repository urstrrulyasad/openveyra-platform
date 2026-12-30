package org.openveyra.shield;

import java.io.ObjectInputFilter;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Deterministic JVM-native runtime protection engine (OpenVeyra Shield).
 * Zero LLM in the synchronous request path. Supports DISABLED, MONITOR, ALERT, and PROTECT modes.
 * Fail-open in MONITOR/ALERT; fail-closed in PROTECT for mandatory controls.
 *
 * Limitations: Java-layer checks do not stop JNI/native code or compromised OS administrators.
 */
public final class ShieldEngine {
    public enum Mode { DISABLED, MONITOR, ALERT, PROTECT }

    public enum Action { ALLOW, ALERT, BLOCK }

    public record ShieldEvent(String control, Action action, String reason, long timestampEpochMs) {}

    public record ShieldPolicy(
            Mode mode,
            Set<String> allowedDeserializationPrefixes,
            Set<String> allowedProcessCommands,
            Set<String> allowedOutboundHosts,
            Set<String> allowedNativeLibSha256,
            Path allowedFsRoot,
            boolean allowDynamicAttach,
            boolean allowHeapDump,
            int maxRequestsPerSecondPerKey
    ) {
        public static ShieldPolicy bankingDefault(Path fsRoot) {
            return new ShieldPolicy(
                    Mode.PROTECT,
                    Set.of("java.lang.", "java.util.", "java.time.", "java.math."),
                    Set.of(),
                    Set.of(),
                    Set.of(),
                    fsRoot,
                    false,
                    false,
                    100
            );
        }
    }

    private static final Set<String> BLOCKED_JNDI_SCHEMES = Set.of("ldap", "ldaps", "rmi", "iiop", "corba", "dns");
    private static final Set<String> WEAK_CIPHERS = Set.of("MD5", "SHA-1", "SHA1", "DES", "DESEDE", "3DES", "RC4", "ARCFOUR", "ECB");
    private static final Pattern SQLI_PATTERN = Pattern.compile(
            "(?i)(\\bunion\\b\\s+\\bselect\\b|\\bor\\b\\s+['\"]?1['\"]?\\s*=\\s*['\"]?1|;\\s*(drop|delete|truncate|alter)\\b|--\\s*$|/\\*.*\\*/)");
    private static final Pattern XSS_PATTERN = Pattern.compile(
            "(?i)(<\\s*script\\b|javascript\\s*:|on(error|load|click|mouseover)\\s*=)");

    private final ShieldPolicy policy;
    private final ConcurrentHashMap<String, long[]> rateBuckets = new ConcurrentHashMap<>();

    public ShieldEngine(ShieldPolicy policy) {
        this.policy = policy;
    }

    public ShieldPolicy policy() {
        return policy;
    }

    /** Builds a real JDK ObjectInputFilter (JEP 290) enforcing depth, reference, array, and package allowlist. */
    public ObjectInputFilter deserializationFilter() {
        return info -> {
            if (policy.mode() == Mode.DISABLED) return ObjectInputFilter.Status.UNDECIDED;
            if (info.depth() > 8 || info.references() > 500 || info.arrayLength() > 10_000) {
                return policy.mode() == Mode.PROTECT ? ObjectInputFilter.Status.REJECTED : ObjectInputFilter.Status.UNDECIDED;
            }
            Class<?> clazz = info.serialClass();
            if (clazz == null) return ObjectInputFilter.Status.UNDECIDED;
            String name = clazz.getName();
            for (String prefix : policy.allowedDeserializationPrefixes()) {
                if (name.startsWith(prefix)) return ObjectInputFilter.Status.ALLOWED;
            }
            return policy.mode() == Mode.PROTECT ? ObjectInputFilter.Status.REJECTED : ObjectInputFilter.Status.UNDECIDED;
        };
    }

    public ShieldEvent checkJndiLookup(String jndiUri) {
        if (jndiUri == null) return evaluate("JNDI", true, "null lookup");
        String lower = jndiUri.trim().toLowerCase(Locale.ROOT);
        int idx = lower.indexOf(':');
        if (idx > 0) {
            String scheme = lower.substring(0, idx);
            if (BLOCKED_JNDI_SCHEMES.contains(scheme)) {
                return evaluate("JNDI", false, "disallowed remote JNDI scheme: " + scheme);
            }
        }
        return evaluate("JNDI", true, "local lookup permitted");
    }

    public ShieldEvent checkProcessExec(String command) {
        if (command == null || command.isBlank()) {
            return evaluate("PROCESS_EXEC", false, "empty command");
        }
        String base = Path.of(command.trim()).getFileName().toString();
        boolean allowed = policy.allowedProcessCommands().contains(base)
                || policy.allowedProcessCommands().contains(command.trim());
        return evaluate("PROCESS_EXEC", allowed, allowed ? "allowlisted command" : "command not in allowlist");
    }

    public ShieldEvent checkOutboundUri(URI uri, InetAddress resolvedAddress) {
        if (uri == null || uri.getHost() == null || uri.getScheme() == null) {
            return evaluate("SSRF", false, "invalid URI");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            return evaluate("SSRF", false, "unsupported scheme: " + scheme);
        }
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (policy.allowedOutboundHosts().contains(host)) {
            return evaluate("SSRF", true, "explicitly allowlisted host");
        }
        if (resolvedAddress != null && isDisallowedIp(resolvedAddress)) {
            return evaluate("SSRF", false, "blocked internal/link-local/metadata IP");
        }
        if (!policy.allowedOutboundHosts().isEmpty()) {
            return evaluate("SSRF", false, "host not in explicit egress allowlist");
        }
        return evaluate("SSRF", true, "public host allowed");
    }

    public ShieldEvent checkPathAccess(Path requested) {
        if (requested == null || policy.allowedFsRoot() == null) {
            return evaluate("PATH_TRAVERSAL", false, "missing path or root policy");
        }
        Path root = policy.allowedFsRoot().toAbsolutePath().normalize();
        Path resolved = requested.toAbsolutePath().normalize();
        boolean inside = resolved.startsWith(root);
        return evaluate("PATH_TRAVERSAL", inside, inside ? "within root" : "escapes allowed filesystem root");
    }

    public ShieldEvent checkNativeLibrarySha256(String sha256) {
        boolean allowed = sha256 != null && policy.allowedNativeLibSha256().contains(sha256.toLowerCase(Locale.ROOT));
        return evaluate("NATIVE_LOAD", allowed, allowed ? "approved native library" : "unapproved native library digest");
    }

    public ShieldEvent checkCryptoAlgorithm(String algorithmOrProtocol) {
        if (algorithmOrProtocol == null || algorithmOrProtocol.isBlank()) {
            return evaluate("CRYPTO", false, "empty algorithm");
        }
        String upper = algorithmOrProtocol.trim().toUpperCase(Locale.ROOT);
        if (upper.equals("SSLV3") || upper.equals("TLSV1") || upper.equals("TLSV1.0") || upper.equals("TLSV1.1")) {
            return evaluate("CRYPTO", false, "deprecated TLS/SSL protocol: " + upper);
        }
        for (String weak : WEAK_CIPHERS) {
            if (upper.contains(weak)) {
                return evaluate("CRYPTO", false, "weak cryptographic primitive: " + weak);
            }
        }
        return evaluate("CRYPTO", true, "approved algorithm/protocol");
    }

    public ShieldEvent checkSqlFragment(String input) {
        if (input == null) return evaluate("SQLI", true, "null input");
        boolean hit = SQLI_PATTERN.matcher(input).find();
        return evaluate("SQLI", !hit, hit ? "suspicious SQL injection structure" : "clean");
    }

    public ShieldEvent checkXssPayload(String input) {
        if (input == null) return evaluate("XSS", true, "null input");
        boolean hit = XSS_PATTERN.matcher(input).find();
        return evaluate("XSS", !hit, hit ? "suspicious script/handler payload" : "clean");
    }

    public ShieldEvent checkDiagnosticAttach() {
        return evaluate("ATTACH", policy.allowDynamicAttach(),
                policy.allowDynamicAttach() ? "attach permitted" : "dynamic attach disabled by policy");
    }

    public ShieldEvent checkHeapDump() {
        return evaluate("HEAP_DUMP", policy.allowHeapDump(),
                policy.allowHeapDump() ? "heap dump permitted" : "heap dump disabled by policy");
    }

    public ShieldEvent checkRateLimit(String key, long epochSecond) {
        if (policy.mode() == Mode.DISABLED) return new ShieldEvent("RATE_LIMIT", Action.ALLOW, "disabled", System.currentTimeMillis());
        String k = key == null ? "global" : key;
        if (rateBuckets.size() > 10_000 && !rateBuckets.containsKey(k)) {
            return evaluate("RATE_LIMIT", false, "rate bucket capacity reached");
        }
        long[] state = rateBuckets.compute(k, (ignored, prev) -> {
            if (prev == null || prev[0] != epochSecond) return new long[]{epochSecond, 1};
            prev[1]++;
            return prev;
        });
        boolean allowed = state[1] <= policy.maxRequestsPerSecondPerKey();
        return evaluate("RATE_LIMIT", allowed, allowed ? "within budget" : "request flood limit exceeded");
    }

    public static boolean isDisallowedIp(InetAddress addr) {
        if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress() || addr.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = addr.getAddress();
        if (addr instanceof Inet4Address && bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            // Carrier-grade NAT 100.64.0.0/10 and cloud metadata 169.254.169.254
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return true;
            if (b0 == 169 && b1 == 254) return true;
        }
        if (addr instanceof Inet6Address && bytes.length == 16) {
            // IPv4-mapped IPv6 ::ffff:a.b.c.d
            boolean mapped = true;
            for (int i = 0; i < 10; i++) if (bytes[i] != 0) mapped = false;
            if (mapped && (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF) {
                try {
                    return isDisallowedIp(InetAddress.getByAddress(
                            new byte[]{bytes[12], bytes[13], bytes[14], bytes[15]}));
                } catch (Exception ignored) {
                    return true;
                }
            }
        }
        return false;
    }

    private ShieldEvent evaluate(String control, boolean ok, String reason) {
        long now = System.currentTimeMillis();
        if (policy.mode() == Mode.DISABLED || ok) {
            return new ShieldEvent(control, Action.ALLOW, reason, now);
        }
        Action action = switch (policy.mode()) {
            case MONITOR -> Action.ALLOW;
            case ALERT -> Action.ALERT;
            case PROTECT -> Action.BLOCK;
            default -> Action.ALLOW;
        };
        return new ShieldEvent(control, action, reason, now);
    }
}
