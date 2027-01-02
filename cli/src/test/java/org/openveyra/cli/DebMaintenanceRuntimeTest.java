package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Disposable runtime path fixtures only; no dpkg, Java launcher or host changes. */
class DebMaintenanceRuntimeTest {
    @TempDir Path temp;

    @Test void permitsSiblingAndExternalMaintenanceButRefusesEverySelectedTargetPath() throws Exception {
        Path root = temp.toRealPath();
        Path target = Files.createDirectories(root.resolve("opt/openveyra/jdk-21"));
        Path sibling = Files.createDirectories(root.resolve("opt/openveyra/jdk-17"));
        Path external = Files.createDirectory(root.resolve("maintenance"));
        Path siblingJava = Files.writeString(sibling.resolve("java"),"fixture, never executed");
        Path siblingCli = Files.writeString(sibling.resolve("cli.jar"),"fixture, never loaded");
        Path siblingCore = Files.writeString(sibling.resolve("security.jar"),"fixture, never loaded");
        Path key = Files.writeString(external.resolve("key"),"fixture");
        Path state = Files.writeString(external.resolve("state"),"fixture");
        Path candidate = Files.createDirectory(external.resolve("candidate"));
        Path previous = Files.createDirectory(external.resolve("previous"));
        List<Path> runtime = List.of(siblingJava,sibling,siblingCli,siblingCore,external);
        List<Path> inputs = List.of(candidate,previous,key,state);
        String cp = siblingCli + File.pathSeparator + external.resolve("optional-jar");
        DebMaintenanceRuntime.requireOutside(target,runtime,cp,inputs);

        Path inside = Files.writeString(target.resolve("fixture.jar"),"not executable");
        for (int i=0;i<runtime.size();i++) {
            var changed = new java.util.ArrayList<>(runtime);
            changed.set(i,inside);
            assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,changed,cp,inputs));
        }
        for (int i=0;i<inputs.size();i++) {
            var changed = new java.util.ArrayList<>(inputs);
            changed.set(i,inside);
            assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,runtime,cp,changed));
        }
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,runtime,
                cp+File.pathSeparator+inside,inputs));
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,runtime,
                target.resolve("future-package.jar").toString(),inputs));
        assertEquals("fixture",Files.readString(state));

        // Recovery may encounter a removed target; external/sibling resources
        // remain usable, but its future classpath membership is still refused.
        Files.delete(inside);
        Files.delete(target);
        DebMaintenanceRuntime.requireOutside(target,runtime,cp,inputs);
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,runtime,
                target.resolve("future-package.jar").toString(),inputs));
    }

    @Test void resolvesLauncherAndRetainedInputAliasesButNeverFollowsASelectedTargetAlias() throws Exception {
        Path root = temp.toRealPath();
        Path target = Files.createDirectories(root.resolve("opt/openveyra/jdk-21"));
        Path sibling = Files.createDirectories(root.resolve("opt/openveyra/jdk-17"));
        Path external = Files.createDirectory(root.resolve("maintenance"));
        Path targetBin = Files.createDirectory(target.resolve("bin"));
        Path targetJava = Files.writeString(targetBin.resolve("java"),"never executed");
        Path siblingJava = Files.writeString(sibling.resolve("java"),"never executed");
        Path state = Files.writeString(external.resolve("state"),"fixture");
        Path alias = root.resolve("launcher-alias");
        Path dirAlias = root.resolve("directory-alias");
        try {
            Files.createSymbolicLink(alias,siblingJava);
            Files.createSymbolicLink(dirAlias,targetBin);
        } catch (IOException | UnsupportedOperationException | SecurityException unavailable) {
            org.junit.jupiter.api.Assumptions.abort("Symbolic links unavailable");
        }
        DebMaintenanceRuntime.requireOutside(target,List.of(alias,external),siblingJava.toString(),List.of(state));
        Files.delete(alias);
        Files.createSymbolicLink(alias,targetJava);
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,
                List.of(alias,external),siblingJava.toString(),List.of(state)));
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,
                List.of(siblingJava,external),siblingJava.toString(),List.of(alias)));
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,
                List.of(siblingJava,external),dirAlias.resolve("missing.jar").toString(),List.of(state)));
        Path insideOther = Files.writeString(target.resolve("other.jar"),"fixture");
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,
                List.of(siblingJava,external),dirAlias.resolve("..").resolve("other.jar").toString(),List.of(state)));
        assertEquals("fixture",Files.readString(insideOther));
        Path redirectedTarget = root.resolve("opt/openveyra/jdk-25");
        Files.createSymbolicLink(redirectedTarget,sibling);
        assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(redirectedTarget,
                List.of(siblingJava,external),siblingJava.toString(),List.of(state)));
    }

    @Test void parentSegmentsAreRefusedEvenWithoutLinkCreationPrivileges() throws Exception {
        Path root = temp.toRealPath();
        Path target = Files.createDirectory(root.resolve("jdk-21"));
        Path external = Files.createDirectory(root.resolve("maintenance"));
        Path retained = Files.writeString(root.resolve("package.bin"),"fixture");
        Path ambiguous = external.resolve("..").resolve("package.bin");
        DebMaintenanceRuntime.requireOutside(target,List.of(external),external.toString(),List.of(retained));
        assertThrows(IOException.class, () -> DebMaintenanceRuntime.requireOutside(target,
                List.of(external),ambiguous.toString(),List.of(retained)));
        assertThrows(IOException.class, () -> DebMaintenanceRuntime.requireOutside(target,
                List.of(ambiguous),external.toString(),List.of(retained)));
        assertThrows(IOException.class, () -> DebMaintenanceRuntime.requireOutside(target,
                List.of(external),external.toString(),List.of(ambiguous)));
        assertEquals("fixture",Files.readString(retained));
    }

    @Test void excessivelyDeepMissingClasspathIsRefusedWithoutAnUnboundedWalk() throws Exception {
        Path root = temp.toRealPath();
        Path target = Files.createDirectories(root.resolve("opt/openveyra/jdk-21"));
        Path external = Files.createDirectory(root.resolve("maintenance"));
        Path deep = external;
        for (int i=0;i<129;i++) deep=deep.resolve("x");
        String classPath=deep.toString();
        DebMaintenanceRuntime.requireOutside(target,List.of(external),deep.getParent().toString(),List.of(external));
        IOException refused=assertThrows(IOException.class,() -> DebMaintenanceRuntime.requireOutside(target,
                List.of(external),classPath,List.of(external)));
        assertEquals("Maintenance classpath ancestor limit exceeded",refused.getMessage());
        assertFalse(Files.exists(deep));
    }

    @Test @EnabledOnOs(OS.LINUX)
    void actualMutatingCliRefusesUnsafeClasspathBeforeRootOrNativeQueries() throws Exception {
        Path candidate = Files.createDirectory(temp.resolve("candidate"));
        Path previous = Files.createDirectory(temp.resolve("previous"));
        Path key = Files.writeString(temp.resolve("key"),"fixture never read");
        Path state = Files.writeString(temp.resolve("state"),"fixture never read");
        String old = System.getProperty("java.class.path");
        // Verify the actual development JVM, code sources and CWD are admitted
        // by the production guard without running any package transaction.
        DebMaintenanceRuntime.requireExternal("21",List.of(candidate,previous,key,state));
        // Neither create nor open the target path. A selected classpath must
        // fail even if the installation is absent; the runtime is not changed.
        Path deep = temp;
        for (int i=0;i<129;i++) deep=deep.resolve("x");
        try {
            for (String classPath : List.of("/opt/openveyra/jdk-21/bin/openveyra-cli.jar",deep.toString())) {
                System.setProperty("java.class.path",classPath);
                for (String action : List.of("activate-deb","recover-deb")) {
                    var out = new ByteArrayOutputStream();
                    var err = new ByteArrayOutputStream();
                    assertEquals(2,OpenVeyraCli.run(new String[]{"update",action,"21",candidate.toString(),
                            previous.toString(),key.toString(),"fixture",state.toString(),"--confirm-offline"},
                            new PrintStream(out),new PrintStream(err)));
                    assertEquals(0,out.size());
                    assertTrue(err.toString().contains("outside the selected JDK installation"));
                    assertEquals("fixture never read",Files.readString(state));
                    assertFalse(Files.exists(temp.resolve(".state.pending")));
                }
            }
        } finally {
            if (old == null) System.clearProperty("java.class.path");
            else System.setProperty("java.class.path",old);
        }
    }
}
