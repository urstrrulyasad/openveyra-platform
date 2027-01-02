package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.FileVaultStore;
import org.openveyra.security.PersistentAntiRollbackStore;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class UpdateRecoveryStatusTest {
    @TempDir Path temp;

    private void check(Path state, String expected, int code) throws Exception {
        byte[] before = Files.readAllBytes(state);
        var bytes = new ByteArrayOutputStream();
        var writer = new PrintStream(bytes);
        assertEquals(code, OpenVeyraCli.run(new String[]{"update","state","recovery","--state",
                state.toString(),"--json"}, writer, writer));
        assertEquals("{\"installedSequence\":2,\"phase\":\""+expected+"\",\"activationPerformed\":false}",
                bytes.toString().trim());
        assertArrayEquals(before, Files.readAllBytes(state));
    }

    @Test void identifyBothSidesOfTheCommitPointAndNeverEchoCorruptJournal() throws Exception {
        Path state = temp.resolve("floor");
        var store = PersistentAntiRollbackStore.initialize(state, 2);
        check(state, "CLEAR", 0);
        Path pending = temp.resolve(".floor.pending");
        String hash = "0".repeat(64);
        Files.writeString(pending, "2:"+hash+"\n3:"+hash+"\nkey\nNATIVE_V2:"+hash+"\n");
        FileVaultStore.restrictOwnerOnly(pending);
        check(state, "RESTORE_PREVIOUS", 2);
        Files.writeString(pending, "1:"+hash+"\n2:"+hash+"\nkey\nNATIVE_V2:"+hash+"\n");
        check(state, "CHECK_COMMITTED", 2);
        store.revokeKey("key");
        check(state, "MANUAL_REVIEW", 2);
        Files.writeString(pending, "do-not-display");
        check(state, "MANUAL_REVIEW", 2);
        assertEquals("do-not-display", Files.readString(pending));
    }

    @Test void legacyJournalIsNotReportedAsEligibleNativeRecovery() throws Exception {
        Path state = temp.resolve("floor");
        var store = PersistentAntiRollbackStore.initialize(state, 2);
        Path pending = temp.resolve(".floor.pending");
        String hash = "0".repeat(64);
        for (String old : java.util.List.of("2:"+hash+"\n3:"+hash+"\nkey\n",
                                            "1:"+hash+"\n2:"+hash+"\nkey\n")) {
            FileVaultStore.restrictOwnerOnly(Files.writeString(pending,old));
            check(state, "LEGACY_NATIVE", 2);
            var output = new ByteArrayOutputStream();
            var out = new PrintStream(output);
            assertEquals(2,OpenVeyraCli.run(new String[]{"update","state","recovery","--state",
                    state.toString()},out,out));
            assertTrue(output.toString().contains("trusted maintenance CLI version that created it"));
            assertFalse(output.toString().contains(hash));
            assertEquals(old,Files.readString(pending));
        }
        store.revokeKey("key");
        check(state, "MANUAL_REVIEW", 2);
    }

    @Test void pendingMarkerAlonePreventsAccidentalReinitialization() throws Exception {
        Files.writeString(temp.resolve(".floor.pending"),"interrupted");
        assertThrows(SecurityException.class, () -> PersistentAntiRollbackStore.initialize(temp.resolve("floor"), 1));
        assertFalse(Files.exists(temp.resolve("floor")));
    }
}
