package org.openveyra.cli;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

@EnabledOnOs(OS.LINUX)
class LinuxServiceTokensTest {
    private static final String OFF = "MainPID=0\nActiveState=inactive\nSubState=dead\nLoadState=loaded";
    private static final String FIRST = "OPENVEYRA_INGEST_TOKEN=" + "1".repeat(64) + "\n";
    private static final String SECOND = "OPENVEYRA_READ_TOKEN=" + "2".repeat(64) + "\n";
    @TempDir Path dir;
    private Path file;
    private int owner;

    @BeforeEach void setup() throws Exception {
        owner = (int)Files.getAttribute(dir, "unix:uid");
        file = Files.writeString(dir.resolve("jdk-17.env"), FIRST + SECOND);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
    }

    @Test void onlyRequestedRoleChanges() throws Exception {
        Path neighbour = Files.writeString(dir.resolve("jdk-21.env"), "untouched");
        LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> OFF);
        String now = Files.readString(file);
        assertTrue(now.matches(FIRST + "OPENVEYRA_READ_TOKEN=[0-9a-f]{64}\n"));
        assertFalse(now.contains(SECOND));
        LinuxServiceTokens.rotate(dir, owner, "17", "ingest", () -> OFF);
        String next = Files.readString(file);
        assertTrue(next.matches("OPENVEYRA_INGEST_TOKEN=[0-9a-f]{64}\n" + now.substring(FIRST.length())));
        assertFalse(next.contains(FIRST));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        assertEquals("untouched", Files.readString(neighbour));
    }

    @Test void refusesUnsafeOrUncertainServiceStateEvenAtCommit() throws Exception {
        for (String state : List.of("", OFF.replace("inactive","active"), OFF.replace("loaded","not-found"),
                OFF.replace("dead","start"), OFF.replace("0","9"), OFF + "\nMainPID=0")) {
            var calls = new AtomicInteger();
            assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read",
                    () -> calls.incrementAndGet() == 1 ? OFF : state));
            assertEquals(2, calls.get());
            assertEquals(FIRST + SECOND, Files.readString(file));
            try (var files = Files.list(dir)) { assertEquals(1, files.count()); }
        }
        assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read",
                () -> { throw new IOException(); }));
    }

    @Test void protectsNonstandardConfigurationAndFailsClosed() throws Exception {
        for (String original : List.of(FIRST, FIRST + SECOND + SECOND, FIRST + SECOND.replace('2','1'),
                FIRST + SECOND + "OTHER=x\n", FIRST + SECOND + "\u0000", "a".repeat(300))) {
            Files.writeString(file, original);
            assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> OFF));
            assertEquals(original, Files.readString(file));
        }
    }

    @Test void rejectsSharedPathsAndConcurrentUpdates() throws Exception {
        assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner + 1, "17", "read", () -> OFF));
        try (var channel = FileChannel.open(file, StandardOpenOption.WRITE); var lock = channel.lock()) {
            assertThrows(OverlappingFileLockException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> OFF));
        }
        var count = new AtomicInteger();
        assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> {
            if (count.incrementAndGet() == 2) Files.writeString(file, SECOND + FIRST);
            return OFF;
        }));
        assertEquals(SECOND + FIRST, Files.readString(file));
        Files.writeString(file, FIRST + SECOND);
        Path extra = Files.createLink(dir.resolve("shared"), file);
        assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> OFF));
        Files.delete(file);
        Files.createSymbolicLink(file, extra);
        assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> OFF));
        assertEquals(FIRST + SECOND, Files.readString(extra));
    }

    @Test void refusesLoosePermissionsAndNeverEchoesInput() throws Exception {
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r-----"));
        assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> OFF));
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxrwx---"));
        assertThrows(IOException.class, () -> LinuxServiceTokens.rotate(dir, owner, "17", "read", () -> OFF));
        var buf = new ByteArrayOutputStream();
        var out = new PrintStream(buf);
        assertEquals(2, OpenVeyraCli.run(new String[]{"service","rotate-token","sensitive-value"}, out, out));
        assertFalse(buf.toString().contains("sensitive-value"));
    }
}
