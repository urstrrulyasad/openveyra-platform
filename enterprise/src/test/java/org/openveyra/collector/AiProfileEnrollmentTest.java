package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AiProfileEnrollmentTest {
    @TempDir Path home;
    private static final String SECRET = "synthetic-enrollment-passphrase";
    private final ByteArrayOutputStream out = new ByteArrayOutputStream(), err = new ByteArrayOutputStream();
    private Path profiles(){return home.resolve("ai");}

    private void run(int expected, LocalAiCommand.SecretPrompt prompt, Map<String,String> env, String... args) {
        out.reset();err.reset();
        assertEquals(expected,LocalAiCommand.run(args,profiles(),prompt,env,
                new PrintStream(out),new PrintStream(err),()->fail("No provider transport")));
        assertFalse((out.toString()+err).contains(SECRET));
        assertFalse((out.toString()+err).contains(home.toString()));
        assertFalse((out.toString()+err).contains("synthetic-model"));
        if(expected!=0)assertEquals("",out.toString());
    }

    private LocalAiCommand.SecretPrompt prompts(){
        var inputs = new ArrayDeque<>(List.of(SECRET.toCharArray(),SECRET.toCharArray()));
        return label->inputs.remove();
    }

    @Test void createsOnlyWhollyMissingProfileAndRetainsExistingEncryptedBytes() throws Exception{
        var store = new AiProfileStore(profiles());
        assertEquals(AiProfileStore.DirectoryState.MISSING,store.directoryStatus("ollama").directoryState());
        char[] first=SECRET.toCharArray(), confirmation=SECRET.toCharArray();
        var inputs=new ArrayDeque<>(List.of(first,confirmation));
        run(0,label->inputs.remove(),Map.of(),"configure-new","ollama","synthetic-model");
        for(char c:first)assertEquals('\0',c);
        for(char c:confirmation)assertEquals('\0',c);
        assertTrue(out.toString().contains("No provider call made"));
        assertEquals("synthetic-model",store.unlock("ollama",SECRET.toCharArray(),new AuditLedger()).config().model());
        Path directory=profiles().resolve("ollama"),key=directory.resolve("master.key"),vault=directory.resolve("profile.vault");
        byte[] priorKey=Files.readAllBytes(key),priorVault=Files.readAllBytes(vault);
        run(2,label->fail("Existing profile must not prompt"),Map.of(),"configure-new","ollama","different");
        assertArrayEquals(priorKey,Files.readAllBytes(key));assertArrayEquals(priorVault,Files.readAllBytes(vault));
        assertFalse(Files.exists(profiles().resolve("usage.state")));
        // Only the actual published encrypted pair and stable writer lock survive.
        try(var entries=Files.list(directory)){assertEquals(2,entries.count());}
        try(var entries=Files.list(profiles())){assertEquals(2,entries.count());}
        // Explicit legacy update behavior is unchanged, and not offered by the new guide.
        run(0,prompts(),Map.of(),"configure","ollama","different");
        assertEquals("different",store.unlock("ollama",SECRET.toCharArray(),new AuditLedger()).config().model());
    }

    @Test void refusesExternalUnknownPlaceholderPolicyAndInvalidInputWithoutCreatingState(){
        var noPrompt=(LocalAiCommand.SecretPrompt)label->fail("Must not prompt");
        for(String[] denied:List.of(
                new String[]{"configure-new","openai","synthetic-model"},
                new String[]{"configure-new","azure-openai","synthetic-model","--host","example.com"},
                new String[]{"configure-new","ollama","LOCAL_MODEL_NAME"},
                new String[]{"configure-new","ollama","bad\nmodel"},
                new String[]{"configure-new","unknown","synthetic-model"},
                new String[]{"configure-new","ollama","synthetic-model","--json"},
                new String[]{"configure-new","ollama","synthetic-model","--allow-external"})){
            run(2,noPrompt,Map.of("OPENVEYRA_BANKING_MODE","false"),denied);
        }
        run(2,noPrompt,Map.of("OPENVEYRA_AI_KILL_SWITCH","true"),"configure-new","ollama","synthetic-model");
        run(2,null,Map.of(),"configure-new","ollama","synthetic-model");
        char[] original=SECRET.toCharArray(),different="different-synthetic-passphrase".toCharArray();
        var mismatch=new ArrayDeque<>(List.of(original,different));
        run(2,label->mismatch.remove(),Map.of(),"configure-new","ollama","synthetic-model");
        for(char c:original)assertEquals('\0',c);
        for(char c:different)assertEquals('\0',c);
        assertFalse(Files.exists(profiles()));
    }

    @Test void existingDirectoryOrPublicationMarkerCannotBeOverwrittenOrPrompted() throws Exception{
        Path directory=Files.createDirectories(profiles().resolve("ollama"));
        var noPrompt=(LocalAiCommand.SecretPrompt)label->fail("Existing evidence must not prompt");
        run(2,noPrompt,Map.of(),"configure-new","ollama","synthetic-model");
        try(var entries=Files.list(directory)){assertEquals(0,entries.count());}
        Path evidence=Files.writeString(directory.resolve("unrecognized"),"synthetic-evidence");
        run(2,noPrompt,Map.of(),"configure-new","ollama","synthetic-model");
        assertEquals("synthetic-evidence",Files.readString(evidence));
        Files.delete(evidence);Files.delete(directory);
        Path marker=Files.writeString(profiles().resolve(".ollama.openveyra-publishing"),"synthetic-marker");
        run(2,noPrompt,Map.of(),"configure-new","ollama","synthetic-model");
        assertEquals("synthetic-marker",Files.readString(marker));
        assertFalse(Files.exists(directory));
    }

    @Test void rechecksAfterPromptAndHonorsSharedWriterLock() throws Exception{
        var input=prompts();
        run(2,label->{
            if(label.startsWith("Confirm")){
                try{
                    Path directory=Files.createDirectories(profiles().resolve("ollama"));
                    Files.writeString(directory.resolve("evidence"),"synthetic-evidence");
                }catch(Exception e){throw new AssertionError(e);}
            }
            return input.read(label);
        },Map.of(),"configure-new","ollama","synthetic-model");
        Path directory=profiles().resolve("ollama");
        assertEquals("synthetic-evidence",Files.readString(directory.resolve("evidence")));
        assertFalse(Files.exists(directory.resolve("master.key")));
        Files.delete(directory.resolve("evidence"));Files.delete(directory);
        AiProfileStore.writerLock(profiles(),"ollama").exclusive(session->{
            run(2,prompts(),Map.of(),"configure-new","ollama","synthetic-model");
            return null;
        });
        assertFalse(Files.exists(directory));
    }
}
