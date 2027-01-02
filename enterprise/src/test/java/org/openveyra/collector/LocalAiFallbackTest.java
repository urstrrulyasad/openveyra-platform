package org.openveyra.collector;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.ai.AiGateway;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.security.AuditLedger;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

/** Real local command/profile/usage path, with synthetic in-process responses only. */
class LocalAiFallbackTest {
    @TempDir Path temp;
    private static final String PASSWORD = "synthetic-password-only";
    private static final String MODEL = "synthetic-local-model";
    private static final String SIGNALS = "high_gc,heap_pressure,deadlock,heap_pressure";
    private static final Map<String,String> EXTERNAL = Map.of("OPENVEYRA_BANKING_MODE","false");
    private final ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();

    private LocalAiUsage state() { return new LocalAiUsage(temp, Clock.systemUTC()); }

    private int run(Map<String,String> policy, LocalAiCommand.SecretPrompt prompt,
                    Supplier<AiGateway.ProviderTransport> transport, String... args) {
        stdout.reset(); stderr.reset();
        int result = LocalAiCommand.run(args,temp,prompt,policy,new PrintStream(stdout),new PrintStream(stderr),transport);
        for (String secret : List.of(PASSWORD, MODEL, "synthetic-provider-key", "private-provider-reply", temp.toString())) {
            assertFalse(stdout.toString().contains(secret));
            assertFalse(stderr.toString().contains(secret));
        }
        return result;
    }

    @Test void malformedOrFailedProviderReturnsOneBoundedChecklistAndAccountsOneAttempt() throws Exception {
        var profile = new AiProfileStore(temp);
        profile.configure("ollama",MODEL,PASSWORD.toCharArray(),null,new AuditLedger());
        Path vault = temp.resolve("ollama/profile.vault"), key = temp.resolve("ollama/master.key");
        byte[] originalVault = Files.readAllBytes(vault), originalKey = Files.readAllBytes(key);
        AtomicInteger factories = new AtomicInteger(), calls = new AtomicInteger();
        List<AiGateway.ProviderTransport> responses = List.of(
                (cfg,credential,observations) -> "{\"orderedObservationIds\":[1,2,3,4],\"claim\":\"private-provider-reply\"}".getBytes(StandardCharsets.UTF_8),
                (cfg,credential,observations) -> { throw new IOException("private-provider-reply"); },
                (cfg,credential,observations) -> new byte[AiGateway.MAX_RESPONSE_BYTES+1],
                (cfg,credential,observations) -> new byte[]{(byte)0xC3,(byte)0x28});
        for (AiGateway.ProviderTransport response : responses) {
            char[] entered = PASSWORD.toCharArray();
            assertEquals(2,run(Map.of(),label -> entered,() -> {
                factories.incrementAndGet();
                return (cfg,credential,observations) -> {
                    calls.incrementAndGet();
                    assertNull(credential);
                    assertEquals(List.of("high_gc","heap_pressure","deadlock","heap_pressure"),
                            observations.stream().map(AiGateway.Observation::signal).toList());
                    assertTrue(observations.stream().allMatch(o -> o.metrics().isEmpty()));
                    return response.call(cfg,credential,observations);
                };
            },"triage","ollama",SIGNALS));
            assertArrayEquals(new char[entered.length],entered);
            String text = stdout.toString();
            assertTrue(text.contains("Mode: deterministic-fallback"));
            assertTrue(text.contains("Order: [high_gc, heap_pressure, deadlock, heap_pressure]"));
            assertTrue(text.contains("Offline review checklist"));
            assertTrue(text.contains("No additional provider contacted"));
            assertTrue(text.indexOf("deadlock: ") < text.indexOf("heap_pressure: "));
            assertTrue(text.indexOf("heap_pressure: ") < text.indexOf("high_gc: "));
            assertEquals(text.indexOf("heap_pressure: "),text.lastIndexOf("heap_pressure: "));
            assertFalse(text.contains("allocation_pressure: "));
        }
        assertEquals(responses.size(),factories.get());
        assertEquals(responses.size(),calls.get());
        var counts = state().status();
        assertEquals(responses.size(),counts.localCalls());
        assertEquals(0,counts.externalCalls());
        assertEquals(responses.size(),counts.recent().stream().filter(e -> e.outcome()==LocalAiUsage.Outcome.FALLBACK).count());
        assertArrayEquals(originalVault,Files.readAllBytes(vault));
        assertArrayEquals(originalKey,Files.readAllBytes(key));
    }

    @Test void validModelOrderingRemainsUnchangedAndDoesNotPrintFallbackGuidance() throws Exception {
        new AiProfileStore(temp).configure("ollama",MODEL,PASSWORD.toCharArray(),null,new AuditLedger());
        assertEquals(0,run(Map.of(),label -> PASSWORD.toCharArray(),() -> (cfg,key,obs) ->
                "{\"orderedObservationIds\":[3,1,2,4]}".getBytes(StandardCharsets.UTF_8),"triage","ollama",SIGNALS));
        assertTrue(stdout.toString().contains("Mode: ai-ordered"));
        assertTrue(stdout.toString().contains("Order: [deadlock, high_gc, heap_pressure, heap_pressure]"));
        assertFalse(stdout.toString().contains("Offline review checklist"));
        assertEquals(LocalAiUsage.Outcome.COMPLETED,state().status().recent().get(0).outcome());
    }

    @Test void triageJsonIsRedactedBoundedAndRetainsRepeatedSignalsWithoutAnotherCall() throws Exception {
        new AiProfileStore(temp).configure("ollama",MODEL,PASSWORD.toCharArray(),null,new AuditLedger());
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var calls = new AtomicInteger();
        var expectedInput = List.of("high_gc","heap_pressure","deadlock","heap_pressure");
        assertEquals(0,run(Map.of(),label -> PASSWORD.toCharArray(),() -> (cfg,key,obs) -> {
            calls.incrementAndGet();
            assertNull(key);
            return "{\"orderedObservationIds\":[3,1,2,4]}".getBytes(StandardCharsets.UTF_8);
        },"triage","ollama",SIGNALS,"--json"));
        assertEquals(mapper.valueToTree(Map.of("schemaVersion",1,"kind","openveyra-ai-triage","mode","MODEL_ORDERED",
                "orderedSignals",List.of("deadlock","high_gc","heap_pressure","heap_pressure"))),mapper.readTree(stdout.toString()));
        assertEquals(2,run(Map.of(),label -> PASSWORD.toCharArray(),() -> (cfg,key,obs) -> {
            calls.incrementAndGet();
            throw new IOException("private-provider-reply");
        },"triage","ollama",SIGNALS,"--json"));
        assertEquals(mapper.valueToTree(Map.of("schemaVersion",1,"kind","openveyra-ai-triage","mode","PROVIDER_FALLBACK",
                "orderedSignals",expectedInput)),mapper.readTree(stdout.toString()));
        String repeated = String.join(",",java.util.Collections.nCopies(AiGateway.MAX_OBSERVATIONS,"vulnerability_review"));
        assertEquals(2,run(Map.of(),label -> PASSWORD.toCharArray(),() -> (cfg,key,obs) -> {
            calls.incrementAndGet();
            return new byte[0];
        },"triage","ollama",repeated,"--json"));
        assertEquals(AiGateway.MAX_OBSERVATIONS,mapper.readTree(stdout.toString()).path("orderedSignals").size());
        assertTrue(stdout.size() <= 4096);
        assertEquals(3,calls.get());
        assertEquals(2,run(Map.of(),label -> fail("Unexpected prompt"),() -> fail("Unexpected transport"),
                "triage","ollama",repeated+",high_gc","--json"));
        assertEquals("",stdout.toString());
        assertEquals(2,run(Map.of(),label -> fail("Unexpected prompt"),() -> fail("Unexpected transport"),
                "triage","ollama",SIGNALS,"--json","--json"));
        assertEquals("",stdout.toString());
        assertEquals(3,state().status().localCalls());
    }

    @Test void budgetJsonIsSeparateFromPolicyAndAuthenticationRefusal() throws Exception {
        new AiProfileStore(temp).configure("openai",MODEL,PASSWORD.toCharArray(),"synthetic-provider-key".toCharArray(),new AuditLedger());
        state().setLimit(0);
        Supplier<AiGateway.ProviderTransport> none = () -> fail("Unexpected transport");
        assertEquals(2,run(EXTERNAL,label -> PASSWORD.toCharArray(),none,"triage","openai",SIGNALS,"--allow-external","--json"));
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        assertEquals(mapper.valueToTree(Map.of("schemaVersion",1,"kind","openveyra-ai-triage","mode","BUDGET_DENIED",
                "orderedSignals",List.of("high_gc","heap_pressure","deadlock","heap_pressure"))),mapper.readTree(stdout.toString()));
        assertTrue(stderr.toString().contains("No call made"));
        assertEquals(0,state().status().externalCalls());
        assertEquals(2,run(Map.of(),label -> fail("No prompt"),none,"triage","openai",SIGNALS,"--allow-external","--json"));
        assertEquals("",stdout.toString());
        assertEquals(2,run(EXTERNAL,label -> "incorrect-synthetic-passphrase".toCharArray(),none,"triage","openai",SIGNALS,"--allow-external","--json"));
        assertEquals("",stdout.toString());
        assertEquals(2,state().status().recent().size());
    }

    @Test void interruptedProviderDoesNotReturnAReportOrRetry() throws Exception {
        new AiProfileStore(temp).configure("ollama",MODEL,PASSWORD.toCharArray(),null,new AuditLedger());
        var calls = new AtomicInteger();
        char[] entered = PASSWORD.toCharArray();
        try {
            assertEquals(2,run(Map.of(),label -> entered,() -> (cfg,key,obs) -> {
                calls.incrementAndGet();
                throw new InterruptedException("private-provider-reply");
            },"triage","ollama",SIGNALS,"--json"));
            assertEquals("",stdout.toString());
            assertTrue(Thread.currentThread().isInterrupted());
            assertEquals(1,calls.get());
            assertArrayEquals(new char[entered.length],entered);
        } finally { Thread.interrupted(); }
        assertEquals(1,state().status().localCalls());
        assertTrue(state().status().recent().stream().noneMatch(e -> e.outcome()==LocalAiUsage.Outcome.COMPLETED));
    }

    @Test void exhaustedExternalBudgetReportsOfflineReviewWithoutTransportAndPolicyDenialsStayDenied() throws Exception {
        new AiProfileStore(temp).configure("openai",MODEL,PASSWORD.toCharArray(),"synthetic-provider-key".toCharArray(),new AuditLedger());
        state().setLimit(0);
        Supplier<AiGateway.ProviderTransport> noTransport = () -> fail("Transport created despite refusal");
        LocalAiCommand.SecretPrompt noPrompt = label -> fail("Policy denial requested credential");
        assertEquals(2,run(EXTERNAL,label -> PASSWORD.toCharArray(),noTransport,
                "triage","openai",SIGNALS,"--allow-external"));
        assertTrue(stderr.toString().contains("daily attempt limit reached"));
        assertTrue(stdout.toString().contains("Offline review checklist"));
        assertEquals(0,state().status().externalCalls());
        assertEquals(LocalAiUsage.Outcome.DENIED,state().status().recent().get(1).outcome());
        for (var policy : List.of(Map.<String,String>of(),Map.of("OPENVEYRA_BANKING_MODE","false","OPENVEYRA_AI_KILL_SWITCH","true"))) {
            assertEquals(2,run(policy,noPrompt,noTransport,"triage","openai",SIGNALS,"--allow-external"));
            assertEquals("",stdout.toString());
        }
        assertEquals(2,run(EXTERNAL,noPrompt,noTransport,"triage","openai",SIGNALS));
        assertEquals("",stdout.toString());
        assertEquals(2,run(EXTERNAL,label -> "incorrect-synthetic-passphrase".toCharArray(),noTransport,
                "triage","openai",SIGNALS,"--allow-external"));
        assertEquals("",stdout.toString());
        assertEquals(2,state().status().recent().size());
    }
}
