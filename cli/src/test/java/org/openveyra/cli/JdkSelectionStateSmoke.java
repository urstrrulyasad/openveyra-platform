package org.openveyra.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Dependency-free exercise shared by the JUnit suite and direct Java smoke. */
public final class JdkSelectionStateSmoke {
    public static void main(String[] args) throws Exception {
        if (args.length == 3 && args[0].equals("--set")) {
            new JdkManager(Path.of(args[1])).setActiveDefault(args[2]);
            return;
        }
        if (args.length == 2 && args[0].equals("--rollback")) {
            System.out.println(new JdkManager(Path.of(args[1])).rollbackDefault());
            return;
        }
        exercise(Path.of(args[0]));
        System.out.println("JDK selection state smoke passed");
    }
    static void exercise(Path temp) throws Exception {
        Path state = temp.resolve("default");
        JdkManager manager = new JdkManager(state);
        require(manager.readActiveDefault() == null, "initial default");
        manager.setActiveDefault("21");
        require("21".equals(manager.readActiveDefault()), "explicit default persisted");
        manager.setActiveDefault("17");
        manager.setActiveDefault("17");
        require("21".equals(manager.rollbackDefault()), "first selection must retain implicit default");
        try { manager.rollbackDefault(); throw new AssertionError("rollback must be consumed"); }
        catch (IllegalStateException expected) {}
        manager.setActiveDefault("8");
        manager.setActiveDefault("11");
        manager.setActiveDefault("11");
        require("8".equals(manager.rollbackDefault()), "idempotent selection must preserve rollback");

        Path legacy = Files.createDirectories(temp.resolve("legacy"));
        Files.writeString(legacy.resolve("active-jdk"), "17\n");
        Files.writeString(legacy.resolve("previous-jdk"), "8\n");
        JdkManager old = new JdkManager(legacy);
        require("17".equals(old.readActiveDefault()), "legacy active preference");
        require("8".equals(old.rollbackDefault()), "legacy rollback migration");
        require("8".equals(new JdkManager(legacy).readActiveDefault()), "persisted migrated state");
        require("17\n".equals(Files.readString(legacy.resolve("active-jdk"))), "legacy source not overwritten");
        Files.writeString(legacy.resolve("jdk-selection-v2"), "broken\n");
        try { new JdkManager(legacy).readActiveDefault(); throw new AssertionError("corrupt v2 fell back to legacy"); }
        catch (IOException expected) {}

        Path shared = temp.resolve("concurrent");
        JdkManager one = new JdkManager(shared);
        one.setActiveDefault("17");
        var executor = Executors.newFixedThreadPool(6);
        try {
            List<Future<?>> jobs = new ArrayList<>();
            for (int i=0;i<30;i++) {
                String version = List.of("8","11","17","21","25").get(i%5);
                jobs.add(executor.submit(() -> {
                    try { new JdkManager(shared).setActiveDefault(version); return null; }
                    catch (IOException e) { throw new RuntimeException(e); }
                }));
            }
            for (Future<?> job : jobs) job.get();
        } finally { executor.shutdownNow(); }
        String active = one.readActiveDefault();
        String previous = one.rollbackDefault();
        require(!active.equals(previous), "concurrent state must record distinct previous selection");
        require(previous.equals(new JdkManager(shared).readActiveDefault()), "rollback atomic snapshot");
    }
    private static void require(boolean value,String message) {
        if (!value) throw new AssertionError(message);
    }
}
