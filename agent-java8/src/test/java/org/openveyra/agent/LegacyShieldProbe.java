package org.openveyra.agent;

import java.io.*;
import java.util.ArrayList;

/** Standalone JVM probe deliberately compiled to Java 8 bytecode. */
public final class LegacyShieldProbe {
    private static boolean invoked;

    private static final class SyntheticInput implements Serializable {
        private static final long serialVersionUID = 1L;
        private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
            invoked = true;
            in.defaultReadObject();
        }
    }

    static Object roundtrip(Object original) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(original);
        }
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            return in.readObject();
        }
    }

    private static void require(boolean condition, String label) {
        if (!condition) throw new AssertionError(label);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("PROBE_MAIN");
        boolean protect = "protect".equals(args[0]);
        ArrayList<String> sample = new ArrayList<String>();
        sample.add("synthetic");
        require(sample.equals(roundtrip(sample)), "safe collection must work");
        if (protect) {
            try {
                roundtrip(new SyntheticInput());
                throw new AssertionError("unexpected deserialization");
            } catch (InvalidClassException expected) {
                require(!invoked, "blocked before readObject");
            }
            try {
                roundtrip(new int[100001]);
                throw new AssertionError("oversized array was allowed");
            } catch (InvalidClassException expected) {
                // JEP 290 limit enforced before array allocation.
            }
            require(((int[]) roundtrip(new int[10])).length == 10, "bounded primitive array");
        } else {
            roundtrip(new SyntheticInput());
            require(invoked, "standard Java execution preserved without opt-in");
        }
        System.out.println("LEGACY_SHIELD_PROBE_OK");
    }
}
