import java.nio.file.*;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import org.openveyra.security.*;
import org.openveyra.security.GovernanceApproval.*;

public class GovernanceIntegration {
    static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    static final byte[] PARAMS = "duration=10".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    static final Action ACTION = Action.REQUEST_DIAGNOSTICS;
    static final String TARGET = "runtime-01";
    static void check(boolean value, String reason) { if (!value) throw new AssertionError(reason); }
    static String sign(PrivateKey key, byte[] data) throws Exception {
        Signature s = Signature.getInstance("Ed25519"); s.initSign(key); s.update(data);
        return Base64.getEncoder().encodeToString(s.sign());
    }
    static Approval signApproval(Request r, KeyPair maker, KeyPair checker) throws Exception {
        return new Approval(r, sign(maker.getPrivate(), r.signingBytes(Role.MAKER)),
            sign(checker.getPrivate(), r.signingBytes(Role.CHECKER)));
    }
    static Request request(String tenant, long expires) {
        return new Request(UUID.randomUUID(), tenant, "maker", "checker", ACTION, TARGET,
            GovernanceApproval.parameterDigest(PARAMS), NOW.minusSeconds(1).toEpochMilli(), expires);
    }
    public static void main(String[] args) throws Exception {
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var maker = generator.generateKeyPair(); var checker = generator.generateKeyPair();
        var issuer = generator.generateKeyPair();
        var unsigned = new OfflineLicenseVerifier.License(OfflineLicenseVerifier.PRODUCT,"license-1","customer",
            Set.of(GovernanceApproval.ENTITLEMENT), NOW.minusSeconds(10), NOW.plusSeconds(1000),"key-1",null);
        var license = new OfflineLicenseVerifier.License(unsigned.product(),unsigned.licenseId(),unsigned.customerId(),
            unsigned.entitlements(),unsigned.issuedAt(),unsigned.expiresAt(),unsigned.keyId(),
            sign(issuer.getPrivate(),unsigned.canonicalBytes()));
        var verifier = new OfflineLicenseVerifier(issuer.getPublic(),Set.of());
        var directory = Files.createTempDirectory("ov-governance-");
        try {
            var keys = Map.of("tenant-a/maker",new Principal("tenant-a","maker",Role.MAKER,maker.getPublic()),
                "tenant-a/checker",new Principal("tenant-a","checker",Role.CHECKER,checker.getPublic()));
            var audit = new AuditLedger();
            var clock = Clock.fixed(NOW,ZoneOffset.UTC);
            var gov = new GovernanceApproval(keys,Set.of(),directory,audit,verifier,clock);
            var approval = signApproval(request("tenant-a", NOW.plusSeconds(30).toEpochMilli()),maker,checker);
            check(!gov.consume("tenant-b",ACTION,TARGET,PARAMS,approval,license,NOW).allowed(),"cross-tenant");
            check(!gov.consume("tenant-a",ACTION,"runtime-02",PARAMS,approval,license,NOW).allowed(),"target tamper");
            check(!gov.consume("tenant-a",Action.EXPORT_AUDIT,TARGET,PARAMS,approval,license,NOW).allowed(),"action tamper");
            check(!gov.consume("tenant-a",ACTION,TARGET,new byte[]{1},approval,license,NOW).allowed(),"parameters tampered");
            check(!gov.consume("tenant-a",ACTION,TARGET,PARAMS,approval,null,NOW).allowed(),"Community bypass");
            check(!gov.consume("tenant-a",ACTION,TARGET,PARAMS,approval,license,NOW.plusSeconds(1)).allowed(),"rollback accepted");
            var swapped = new Approval(approval.request(),approval.checkerSignature(),approval.makerSignature());
            check(!gov.consume("tenant-a",ACTION,TARGET,PARAMS,swapped,license,NOW).allowed(),"signature swap");
            var expired = signApproval(request("tenant-a", NOW.toEpochMilli()),maker,checker);
            check(!gov.consume("tenant-a",ACTION,TARGET,PARAMS,expired,license,NOW).allowed(),"expired approval");
            var revoked = new GovernanceApproval(keys,Set.of("tenant-a/checker"),directory,audit,verifier,clock);
            check(!revoked.consume("tenant-a",ACTION,TARGET,PARAMS,approval,license,NOW).allowed(),"revoked checker");
            var shared = Map.of("tenant-a/maker",new Principal("tenant-a","maker",Role.MAKER,maker.getPublic()),
                "tenant-a/checker",new Principal("tenant-a","checker",Role.CHECKER,maker.getPublic()));
            var sharedGov = new GovernanceApproval(shared,Set.of(),directory,audit,verifier,clock);
            check(!sharedGov.consume("tenant-a",ACTION,TARGET,PARAMS,
                signApproval(approval.request(),maker,maker),license,NOW).allowed(),"same signing key");
            var workers = Executors.newFixedThreadPool(8);
            var futures = new ArrayList<Future<Boolean>>();
            try {
                for (int i=0;i<16;i++) futures.add(workers.submit(() ->
                    new GovernanceApproval(keys,Set.of(),directory,audit,verifier,clock)
                        .consume("tenant-a",ACTION,TARGET,PARAMS,approval,license,NOW).allowed()));
                int allowed=0; for(var future:futures)if(future.get())allowed++;
                check(allowed==1,"concurrent replay winners: "+allowed);
            } finally { workers.shutdownNow(); }
            var restart = new GovernanceApproval(keys,Set.of(),directory,audit,verifier,clock);
            check(!restart.consume("tenant-a",ACTION,TARGET,PARAMS,approval,license,NOW).allowed(),"restart replay");
            var missing = new GovernanceApproval(keys,Set.of(),directory.resolve("missing"),audit,verifier,clock);
            check(!missing.consume("tenant-a",ACTION,TARGET,PARAMS,
                signApproval(request("tenant-a",NOW.plusSeconds(60).toEpochMilli()),maker,checker),license,NOW).allowed(),
                "missing replay store allowed");
            check(audit.verifyIntegrity(),"audit invalid");
            check(audit.snapshot().stream().noneMatch(e->e.detail().contains("duration=10")),"parameters logged");
            System.out.println("Governance signatures, tenant/target/action/parameter binding, entitlement, expiry, replay race, restart and audit passed");
        } finally {
            try (var paths = Files.walk(directory)) {
                for (var p : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
    }
}
