package org.openveyra.agent;

import java.lang.reflect.Method;

/**
 * Opt-in JEP 290 global filter for updated Java 8 and Java 11. Reflection
 * keeps Java 8 class-file/API compatibility without bundling private JDK APIs.
 * Does not claim to protect custom serializers or override per-stream filters.
 */
final class LegacyDeserializationShield {
    // Deliberately narrow, not a package-wide allowlist. The JDK evaluates the
    // serial limits independently of class matching. Strings and primitives
    // have the standard JEP 290 exceptions to class filtering.
    private static final String FILTER =
            "maxdepth=32;maxrefs=10000;maxbytes=1048576;maxarray=100000;"
            + "java.lang.Object;java.lang.String;java.lang.Boolean;java.lang.Byte;"
            + "java.lang.Short;java.lang.Integer;java.lang.Long;java.lang.Float;"
            + "java.lang.Double;java.lang.Character;java.lang.Number;"
            + "java.math.BigInteger;java.math.BigDecimal;java.util.UUID;"
            + "java.util.ArrayList;java.util.LinkedList;!*";

    private LegacyDeserializationShield() {}

    static void configure(String args) {
        if (args == null || args.trim().isEmpty()) return;
        String mode = null;
        for (String entry : args.split(",", -1)) {
            String value = entry.trim();
            if (value.equals("shield") || value.startsWith("shield=")) {
                if (mode != null || !value.startsWith("shield=")) {
                    throw new IllegalArgumentException("Invalid legacy Shield configuration");
                }
                mode = value.substring("shield=".length());
                if (!"protect".equals(mode) && !"off".equals(mode)) {
                    throw new IllegalArgumentException("Legacy Shield supports protect or off");
                }
            }
        }
        if (!"protect".equals(mode)) return;

        try {
            Class<?> filter;
            try {
                filter = Class.forName("java.io.ObjectInputFilter");
            } catch (ClassNotFoundException e) {
                // JEP 290 backport in updated Java 8 distributions.
                filter = Class.forName("sun.misc.ObjectInputFilter");
            }
            Class<?> config = Class.forName(filter.getName() + "$Config");
            Method get = config.getMethod("getSerialFilter");
            Method create = config.getMethod("createFilter", String.class);
            Method set = config.getMethod("setSerialFilter", filter);

            // On Java 8/11 the process-wide filter can only be set once.
            // Never silently replace, weaken or claim protection if the JVM
            // already has a different application/operator-supplied policy.
            if (get.invoke(null) != null) {
                throw new IllegalStateException("Existing JVM filter; use the operator's configured policy instead");
            }
            Object policy = create.invoke(null, FILTER);
            if (policy == null) throw new IllegalStateException("JEP 290 filter creation failed");
            set.invoke(null, policy);
            if (get.invoke(null) != policy) throw new IllegalStateException("JEP 290 filter not installed");
            System.err.println("[OpenVeyra Shield] legacy JEP 290 protection installed");
        } catch (ReflectiveOperationException | RuntimeException e) {
            // Fixed message, no application names, filter contents, or payloads.
            throw new IllegalStateException("OpenVeyra legacy Shield requested but not installed; application startup denied");
        }
    }
}
