package org.openveyra.cli;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Discovery fixture describes layouts only; execution test invokes the real current application JDK. */
final class JdkSelectionSmoke {
    static void exercise(Path temp) throws Exception {
        Path root = Files.createDirectory(temp.resolve("install-root"));
        Path pkg = Files.createDirectory(root.resolve("jdk-21"));
        fakeFixture(pkg.resolve("app-jdk"), "21.0.1");
        fakeFixture(pkg.resolve("mgmt-runtime"), "21.0.99");
        JdkManager manager = new JdkManager(temp.resolve("preferences"));
        Path project = Files.createDirectory(temp.resolve("project"));
        var found = manager.discover(List.of(root, pkg, pkg.resolve("app-jdk")));
        require(found.size() == 1 && found.get(0).version().equals("21.0.1"));
        require(manager.discover(List.of(pkg.resolve("mgmt-runtime"))).isEmpty());
        require(manager.resolveInstallation(project, List.of(root)).major() == 21);
        refused(() -> manager.runJava(project, List.of(root), List.of("-version")));
        Path other = root.resolve("jdk-21-second");
        fakeFixture(other.resolve("app-jdk"), "21.0.2");
        refused(() -> manager.resolveInstallation(project, List.of(root)));
        manager.pinProject(project, "21.0.2");
        require(manager.resolveInstallation(project, List.of(root)).version().equals("21.0.2"));
        Files.writeString(project.resolve(JdkManager.PROJECT_PIN_FILE), "../../arbitrary");
        refused(() -> manager.resolveInstallation(project, List.of(root)));
        Files.writeString(project.resolve(JdkManager.PROJECT_PIN_FILE), "11\n");
        refused(() -> manager.resolveInstallation(project, List.of(root)));
        Path real = Path.of(System.getProperty("java.home")).toRealPath();
        manager.pinProject(project, Integer.toString(Runtime.version().feature()));
        require(manager.resolveInstallation(project, List.of(real)).home().equals(real));
        require(manager.runJava(project, List.of(real), List.of("-version")) == 0);
        // Explicit command path propagates child failures, never falls back to the management runtime.
        require(manager.runJava(project, List.of(real), List.of("-XX:DefinitelyNotAnOpenVeyraRealOption")) != 0);
        var out = new ByteArrayOutputStream();
        require(OpenVeyraCli.run(new String[]{"jdk", "home", "--project", project.toString(), "--root", real.toString()},
                new PrintStream(out), new PrintStream(out)) == 0);
        require(out.toString().trim().equals(real.toString()));
        require(OpenVeyraCli.run(new String[]{"jdk", "run", "--project", project.toString(), "--root", real.toString(),
                "--", "-version"}, System.out, System.err) == 0);
    }
    private static void fakeFixture(Path home, String version) throws Exception {
        Files.createDirectories(home.resolve("bin"));
        Files.writeString(home.resolve("release"), "JAVA_VERSION=\"" + version + "\"\n");
        Files.writeString(home.resolve("bin").resolve(System.getProperty("os.name").startsWith("Windows")
                ? "java.exe" : "java"), "metadata-only fixture, never executed");
    }
    private static void require(boolean condition) {
        if (!condition) throw new AssertionError("JDK selection invariant failed");
    }
    private static void refused(Checked action) throws Exception {
        try { action.run(); }
        catch (IllegalArgumentException | IllegalStateException | java.io.IOException expected) { return; }
        throw new AssertionError("Invalid or ambiguous selection accepted");
    }
    @FunctionalInterface private interface Checked { void run() throws Exception; }
    public static void main(String[] args) throws Exception {
        exercise(Files.createTempDirectory("openveyra-jdk-selection-"));
        System.out.println("JDK selection: side-by-side layout, deduplication, private runtime exclusion, pin validation, real JVM execution and exit code propagation passed");
    }
}
