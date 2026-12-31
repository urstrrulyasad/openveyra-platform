import java.nio.file.*;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.openveyra.security.*;
import org.openveyra.security.SentinelEngine.Capability;
import org.openveyra.security.SentinelEngine.ScopedToken;
import org.openveyra.flow.FlowEngine;

public class FlowSecurityIntegration {
    static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    static void check(boolean b,String message){if(!b)throw new AssertionError(message);}
    static ScopedToken token(String id,int budget,Capability... caps) {
        return new ScopedToken(id,"orchestrator",Set.of(caps),NOW.plusSeconds(120),"nonce-"+id,budget);
    }
    static void persistent(Path dir) throws Exception {
        Path file=dir.resolve("sentinel.state");
        AuditLedger audit=new AuditLedger();
        SentinelEngine s=new SentinelEngine(audit,true,file);
        Set<Capability> mutable=new HashSet<>(Set.of(Capability.READ_TELEMETRY));
        var scoped=new ScopedToken("budget","orchestrator",mutable,NOW.plusSeconds(120),"budget-nonce",2);
        mutable.add(Capability.INVOKE_EXTERNAL_AI);
        check(scoped.capabilities().size()==1,"mutable scope");
        check(s.authorizeStep(scoped,Capability.READ_TELEMETRY,"runtime","op1",NOW).allowed(),"first step");
        var restarted=new SentinelEngine(audit,true,file);
        check(!restarted.authorizeStep(scoped,Capability.READ_TELEMETRY,"runtime","op1",NOW).allowed(),"restart replay");
        var widened=new ScopedToken("budget","orchestrator",Set.of(Capability.READ_TELEMETRY,Capability.READ_SBOM),
            NOW.plusSeconds(120),"budget-nonce",3);
        check(!restarted.authorizeStep(widened,Capability.READ_SBOM,"runtime","widened",NOW).allowed(),"scope widening");
        check(restarted.authorizeStep(scoped,Capability.READ_TELEMETRY,"runtime","op2",NOW.plusSeconds(1)).allowed(),"second step");
        check(!new SentinelEngine(audit,true,file).authorizeStep(scoped,Capability.READ_TELEMETRY,"runtime","op3",NOW.plusSeconds(1)).allowed(),"restart budget");
        check(!restarted.authorize(token("clock",1,Capability.READ_TELEMETRY),Capability.READ_TELEMETRY,"runtime",NOW).allowed(),"clock rollback");
        restarted.revokeToken("revoked","admin","test");
        check(!new SentinelEngine(audit,true,file).authorizeStep(token("revoked",2,Capability.READ_TELEMETRY),Capability.READ_TELEMETRY,"runtime","op",NOW.plusSeconds(1)).allowed(),"persistent revocation");
        var pool=Executors.newFixedThreadPool(8);
        try {
            var results=new ArrayList<Future<Boolean>>();
            var race=token("race",5,Capability.READ_TELEMETRY);
            for(int i=0;i<16;i++) results.add(pool.submit(()->new SentinelEngine(audit,true,file)
                .authorizeStep(race,Capability.READ_TELEMETRY,"runtime","same",NOW.plusSeconds(2)).allowed()));
            int allowed=0; for(var f:results)if(f.get())allowed++;
            check(allowed==1,"cross-instance replay race: "+allowed);
        }finally{pool.shutdownNow();}
        restarted.quarantineAgent("orchestrator","admin","test");
        check(!new SentinelEngine(audit,true,file).authorize(token("quarantine",1,Capability.READ_TELEMETRY),
            Capability.READ_TELEMETRY,"runtime",NOW.plusSeconds(3)).allowed(),"persistent quarantine");
        restarted.activateKillSwitch("admin","test");
        check(new SentinelEngine(audit,true,file).isKillSwitchActive(),"persistent kill switch");
        String complete=Files.readString(file);
        Files.writeString(file,complete.substring(0,complete.lastIndexOf("D|")));
        try {new SentinelEngine(audit,true,file);throw new AssertionError("truncated state accepted");}
        catch(IllegalStateException expected){}
        check(audit.verifyIntegrity(),"audit chain");
    }

    static String sign(PrivateKey key,byte[] bytes)throws Exception{
        Signature s=Signature.getInstance("Ed25519");s.initSign(key);s.update(bytes);
        return Base64.getEncoder().encodeToString(s.sign());
    }
    static FlowEngine.FlowStep step(String id,int retries,java.util.function.Supplier<String> action,Runnable compensation){
        return new FlowEngine.FlowStep(id,Capability.READ_TELEMETRY,"runtime","",false,retries,action,compensation);
    }
    static void flow(Path dir)throws Exception{
        AuditLedger audit=new AuditLedger();
        SentinelEngine sentinel=new SentinelEngine(audit,true);
        FlowEngine engine=new FlowEngine(sentinel,audit,10);
        AtomicInteger calls=new AtomicInteger();
        var flaky=step("flaky",3,()->{calls.incrementAndGet();throw new RuntimeException("private-key-value");},null);
        var exhausted=engine.executeSequential("exhausted",token("exhausted",1,Capability.READ_TELEMETRY),
            List.of(flaky),Map.of(),NOW);
        check(!exhausted.succeeded()&&calls.get()==1,"retry budget bypass");
        check(exhausted.outcomes().stream().noneMatch(o->o.result().contains("private-key-value")),"exception data leaked");
        var revoked=token("revoked-flow",5,Capability.READ_TELEMETRY);
        sentinel.revokeToken(revoked.tokenId(),"admin","test");
        var result=engine.executeSequential("revoked-flow",revoked,List.of(step("s",0,()->{
            throw new AssertionError("revoked parent action executed");},null)),Map.of(),NOW.plusSeconds(1));
        check(!result.succeeded(),"revoked parent");

        CountDownLatch entered=new CountDownLatch(1), release=new CountDownLatch(1);
        AtomicInteger raceCalls=new AtomicInteger();
        var raceStep=step("race",0,()->{
            raceCalls.incrementAndGet();entered.countDown();
            try{if(!release.await(5,TimeUnit.SECONDS))throw new IllegalStateException();}
            catch(InterruptedException e){Thread.currentThread().interrupt();throw new IllegalStateException();}
            return "sensitive-result";
        },null);
        var racer=token("flow-race",5,Capability.READ_TELEMETRY);
        var pool=Executors.newSingleThreadExecutor();
        try{
            var first=pool.submit(()->engine.executeSequential("same",racer,List.of(raceStep),Map.of(),NOW.plusSeconds(2)));
            check(entered.await(5,TimeUnit.SECONDS),"race did not start");
            var duplicate=engine.executeSequential("same",racer,List.of(raceStep),Map.of(),NOW.plusSeconds(2));
            check(duplicate.deduplicated()&&!duplicate.succeeded()&&raceCalls.get()==1,"in-flight idempotency bypass");
            release.countDown();
            check(first.get().succeeded(),"first flow");
            check(engine.executeSequential("same",racer,List.of(raceStep),Map.of(),NOW.plusSeconds(3)).deduplicated(),"completed dedup");
            check(!engine.executeSequential("same",racer,List.of(step("changed",0,()->"bad",null)),Map.of(),NOW.plusSeconds(3)).succeeded(),"changed plan dedup");
        }finally{release.countDown();pool.shutdownNow();}

        AtomicInteger compensation=new AtomicInteger();
        var before=step("before",0,()->"read",compensation::incrementAndGet);
        var failing=step("fail",0,()->{throw new IllegalStateException();},null);
        var limited=engine.executeSequential("comp-limited",token("comp-limited",2,Capability.READ_TELEMETRY),
            List.of(before,failing),Map.of(),NOW.plusSeconds(3));
        check(!limited.succeeded()&&compensation.get()==0,"compensation bypassed parent budget");
        var allowedComp=engine.executeSequential("comp-allowed",token("comp-allowed",3,Capability.READ_TELEMETRY),
            List.of(before,failing),Map.of(),NOW.plusSeconds(4));
        check(!allowedComp.succeeded()&&compensation.get()==1&&allowedComp.compensatedSteps().equals(List.of("before")),
            "authorized compensation failed");

        var keygen=KeyPairGenerator.getInstance("Ed25519");
        KeyPair maker=keygen.generateKeyPair(),checker=keygen.generateKeyPair(),issuer=keygen.generateKeyPair();
        var unsigned=new OfflineLicenseVerifier.License(OfflineLicenseVerifier.PRODUCT,"license-1","customer",
            Set.of(GovernanceApproval.ENTITLEMENT),NOW.minusSeconds(1),NOW.plusSeconds(120),"key-1",null);
        var license=new OfflineLicenseVerifier.License(unsigned.product(),unsigned.licenseId(),unsigned.customerId(),unsigned.entitlements(),
            unsigned.issuedAt(),unsigned.expiresAt(),unsigned.keyId(),sign(issuer.getPrivate(),unsigned.canonicalBytes()));
        Path replay=Files.createDirectory(dir.resolve("approvals"));
        var gate=new GovernanceApproval(Map.of(
            "tenant-a/maker",new GovernanceApproval.Principal("tenant-a","maker",GovernanceApproval.Role.MAKER,maker.getPublic()),
            "tenant-a/checker",new GovernanceApproval.Principal("tenant-a","checker",GovernanceApproval.Role.CHECKER,checker.getPublic())),
            Set.of(),replay,audit,new OfflineLicenseVerifier(issuer.getPublic(),Set.of()),Clock.fixed(NOW.plusSeconds(8),ZoneOffset.UTC));
        AtomicInteger privileged=new AtomicInteger();
        var protectedStep=new FlowEngine.FlowStep("tune",Capability.PROPOSE_TUNING,"runtime","heap=2g",true,0,
            ()->{privileged.incrementAndGet();return "proposal";},null);
        var legacy=new FlowEngine.Approval("fake","tune",FlowEngine.digestParams("tune","runtime","heap=2g"),NOW.plusSeconds(60),"ops");
        check(!engine.executeSequential("unsigned",token("unsigned",5,Capability.PROPOSE_TUNING),
            List.of(protectedStep),Map.of("tune",legacy),NOW.plusSeconds(5)).succeeded()&&privileged.get()==0,"unsigned approval bypass");
        var request=new GovernanceApproval.Request(UUID.randomUUID(),"tenant-a","maker","checker",
            GovernanceApproval.Action.APPROVE_TUNING_PROPOSAL,"runtime",
            GovernanceApproval.parameterDigest(FlowEngine.approvalParameters("signed",protectedStep)),
            NOW.toEpochMilli(),NOW.plusSeconds(60).toEpochMilli());
        var approval=new GovernanceApproval.Approval(request,sign(maker.getPrivate(),request.signingBytes(GovernanceApproval.Role.MAKER)),
            sign(checker.getPrivate(),request.signingBytes(GovernanceApproval.Role.CHECKER)));
        var context=new FlowEngine.ApprovalContext(gate,"tenant-a",license,NOW,Map.of("tune",approval));
        check(!engine.executeApprovedSequential("tampered-flow",token("tampered",5,Capability.PROPOSE_TUNING),
            List.of(protectedStep),context,NOW.plusSeconds(6)).succeeded(),"flow binding tamper");
        check(engine.executeApprovedSequential("signed",token("signed",5,Capability.PROPOSE_TUNING),
            List.of(protectedStep),context,NOW.plusSeconds(7)).succeeded()&&privileged.get()==1,"signed protected step");
        var restartedFlow=new FlowEngine(sentinel,audit,10);
        check(!restartedFlow.executeApprovedSequential("signed",token("signed-again",5,Capability.PROPOSE_TUNING),
            List.of(protectedStep),context,NOW.plusSeconds(8)).succeeded()&&privileged.get()==1,"signed approval reused");
    }
    public static void main(String[]args)throws Exception{
        Path dir=Files.createTempDirectory("ov-flow-security-");
        try{persistent(dir);flow(dir);System.out.println("Sentinel persistent scope/budget/replay/revocation/clock and Flow signed approval/retry/idempotency checks passed");}
        finally{try(var paths=Files.walk(dir)){for(var p:paths.sorted(Comparator.reverseOrder()).toList())Files.deleteIfExists(p);}}
    }
}
