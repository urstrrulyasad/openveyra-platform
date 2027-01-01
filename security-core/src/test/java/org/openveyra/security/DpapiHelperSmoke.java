package org.openveyra.security;

import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

/** Synthetic trusted child probes; native DPAPI remains a separate real Windows test. */
public final class DpapiHelperSmoke {
    public static void main(String[] args) throws Exception {
        if (args.length > 0) {
            switch (args[0]) {
                case "duplex" -> {
                    byte[] result = new byte[12_000];
                    Arrays.fill(result, (byte) 'A');
                    System.out.write(result);
                    System.out.flush();
                    byte[] received = System.in.readAllBytes();
                    if (received.length != 12_000 || received[0] != 'B') System.exit(3);
                }
                case "overflow" -> { System.out.write(new byte[16_385]); System.out.flush(); }
                case "nonzero" -> { System.out.print("synthetic-secret"); System.out.flush(); System.exit(4); }
                case "timeout" -> Thread.sleep(6_000);
                default -> throw new IllegalArgumentException();
            }
            return;
        }
        exercise();
        System.out.println("DPAPI bounded helper transport smoke passed");
    }

    static void exercise() throws Exception {
        byte[] input = new byte[12_000];
        Arrays.fill(input, (byte) 'B');
        byte[] actual = DpapiHelperProcess.exchange(command("duplex"), input, Duration.ofSeconds(15), 16_384);
        require(actual.length == 12_000 && actual[0] == 'A' && actual[11_999] == 'A', "duplex pipe handling");
        refused("overflow", Duration.ofSeconds(10));
        refused("nonzero", Duration.ofSeconds(10));
        long start = System.nanoTime();
        refused("timeout", Duration.ofMillis(350));
        require(System.nanoTime() - start < Duration.ofSeconds(5).toNanos(), "finite deadline");
    }

    private static List<String> command(String mode) throws Exception {
        boolean windows = System.getProperty("os.name").toLowerCase().contains("win");
        Path executable = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java");
        String cp = Path.of(DpapiHelperSmoke.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                + java.io.File.pathSeparator
                + Path.of(DpapiHelperProcess.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        return List.of(executable.toString(), "-cp", cp, DpapiHelperSmoke.class.getName(), mode);
    }

    private static void refused(String mode, Duration duration) throws Exception {
        try {
            DpapiHelperProcess.exchange(command(mode), new byte[] {65}, duration, 16_384);
            throw new AssertionError("Unexpected success: " + mode);
        } catch (GeneralSecurityException expected) {
            require(!expected.getMessage().contains("synthetic-secret"), "no child output in errors");
        }
    }

    private static void require(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
}
