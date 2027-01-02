package org.openveyra.security;

import com.sun.nio.file.ExtendedOpenOption;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarFile;

/** Only the two fixed heap binaries shipped beside the executing management JAR. */
final class WindowsHeapWorker {
    private WindowsHeapWorker() {}

    static int run(long used, long limit) throws IOException, InterruptedException {
        if (!"amd64".equalsIgnoreCase(System.getProperty("os.arch")))
            throw new SecurityException("Unsupported architecture");
        Path source;
        try {
            source = Path.of(WindowsHeapWorker.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (Exception denied) {
            throw new SecurityException("Installed management code required");
        }
        // Anchor in the running image, never PATH, an environment variable or openveyra.home.
        Path javaImage = Path.of(ProcessHandle.current().info().command().orElseThrow()).toRealPath();
        if (javaImage.getNameCount() != 6 || !javaImage.getRoot().toString().matches("[A-Za-z]:\\\\")
                || !Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS))
            throw new SecurityException("Local installed runtime required");
        Path installation = javaImage.getParent().getParent().getParent();
        if (!installation.getFileName().toString().matches("jdk-(8|11|17|21|25)")
                || !installation.getParent().getFileName().toString().equalsIgnoreCase("OpenVeyra")
                || !installation.getParent().getParent().equals(installation.getRoot().resolve("Program Files"))
                || !javaImage.equals(installation.resolve("mgmt-runtime/bin/java.exe"))
                || !source.equals(installation.resolve("bin/openveyra-security-core.jar"))
                || !source.equals(source.toRealPath()))
            throw new SecurityException("Trusted installed package required");
        Path folder = source.getParent().resolve("heap");
        Path launcher = folder.resolve("openveyra-heap.exe");
        Path worker = folder.resolve("boundary-worker.exe");
        // Hold both image handles without write/delete sharing until the confined job has ended.
        try (JarFile image = new JarFile(source.toFile());
             InputStream first = hold(launcher);
             InputStream second = hold(worker)) {
            verify(image, launcher, first);
            verify(image, worker, second);
            return launch(launcher, used, limit);
        }
    }

    private static InputStream hold(Path executable) throws IOException {
        return Files.newInputStream(executable, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS,
                ExtendedOpenOption.NOSHARE_WRITE, ExtendedOpenOption.NOSHARE_DELETE);
    }

    private static int launch(Path launcher, long used, long limit) throws IOException, InterruptedException {
        ProcessBuilder builder = new ProcessBuilder(launcher.toString(), "--heap", Long.toString(used), Long.toString(limit));
        builder.directory(launcher.getParent().toFile());
        builder.environment().keySet().removeIf(k -> !ENV.contains(k.toLowerCase(java.util.Locale.ROOT)));
        builder.redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD);
        return await(builder.start());
    }

    @FunctionalInterface private interface Cleanup extends AutoCloseable {
        @Override void close() throws IOException;
    }

    /** Monitor an already launched, fixed native heap helper. No process is started here. */
    static int await(Process process) throws IOException, InterruptedException {
        // Keep original timeout/interruption failures. try-with-resources records
        // an unconfirmed cleanup as a suppressed exception before identity handles close.
        try (Cleanup cleanup = () -> terminateConfirmed(process)) {
            process.getOutputStream().close();
            if (!process.waitFor(25, TimeUnit.SECONDS) || process.isAlive())
                throw new IOException("Heap worker deadline");
            int code = process.exitValue();
            if (code < 2000 || code > 2100) throw new IOException("Windows heap worker refused");
            return code - 2000;
        }
    }

    private static void terminateConfirmed(Process process) throws IOException {
        if (!process.isAlive()) return;
        long started = System.nanoTime();
        long budget = TimeUnit.SECONDS.toNanos(5);
        boolean interrupted = false;
        try {
            process.destroyForcibly();
            while (process.isAlive()) {
                long remaining = budget - (System.nanoTime() - started);
                if (remaining <= 0) throw new IOException("Heap worker termination not confirmed");
                try {
                    if (!process.waitFor(remaining, TimeUnit.NANOSECONDS) || process.isAlive())
                        throw new IOException("Heap worker termination not confirmed");
                } catch (InterruptedException ignored) {
                    // Repeated cancellation must not skip the bounded cleanup attempt.
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static final Set<String> ENV = Set.of("systemroot","windir","systemdrive","userprofile","localappdata","temp","tmp");

    private static void verify(JarFile image, Path executable, InputStream input) throws IOException {
        var entry = image.getJarEntry("META-INF/openveyra-heap/" + executable.getFileName() + ".sha256");
        if (entry == null || entry.getSize() != 64 || !executable.equals(executable.toRealPath())
                || !Files.isRegularFile(executable, LinkOption.NOFOLLOW_LINKS)
                || Files.size(executable) < 1 || Files.size(executable) > 4_194_304)
            throw new SecurityException("Invalid installed worker");
        try (var metadata = image.getInputStream(entry)) {
            String expected = new String(metadata.readNBytes(65), java.nio.charset.StandardCharsets.US_ASCII);
            byte[] bytes = input.readNBytes(4_194_305);
            if (bytes.length > 4_194_304 || !HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(bytes)).equalsIgnoreCase(expected)) throw new SecurityException("Worker identity refused");
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new SecurityException("Worker identity unavailable");
        }
    }
}
