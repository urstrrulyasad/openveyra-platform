package org.openveyra.security;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Single-node Enterprise maker-checker authorization primitive.
 * Callers must be trusted management adapters with authenticated tenant context,
 * an administrator-controlled key directory and a private persistent replay directory.
 * Does not execute an action, grant AI capabilities, or start a network service.
 */
public final class GovernanceApproval {
    public static final String ENTITLEMENT = "governance";
    private static final long MAX_TTL_MS = 15 * 60_000L;
    private static final int MAX_PARAMETER_BYTES = 65_536;
    private static final int MAX_RECORDS = 10_000;
    public enum Role { MAKER, CHECKER }
    // No arbitrary shell, application/banking writes, permission changes, or security disablement.
    public enum Action { REQUEST_DIAGNOSTICS, EXPORT_AUDIT, APPROVE_TUNING_PROPOSAL }

    public record Principal(String tenant, String id, Role role, PublicKey key) {
        public Principal {
            if (!identifier(tenant) || !identifier(id) || role == null || key == null
                    || !("Ed25519".equalsIgnoreCase(key.getAlgorithm()) || "EdDSA".equalsIgnoreCase(key.getAlgorithm())))
                throw new IllegalArgumentException("Invalid trusted principal");
        }
    }

    public record Request(UUID id, String tenant, String maker, String checker,
                          Action action, String target, String parameterSha256,
                          long issuedEpochMs, long expiresEpochMs) {
        public Request {
            if (id == null || !identifier(tenant) || !identifier(maker) || !identifier(checker)
                    || maker.equals(checker) || action == null || !identifier(target)
                    || parameterSha256 == null || !parameterSha256.matches("[0-9a-f]{64}")
                    || issuedEpochMs <= 0 || expiresEpochMs <= issuedEpochMs
                    || expiresEpochMs - issuedEpochMs > MAX_TTL_MS)
                throw new IllegalArgumentException("Invalid approval request");
        }

        /** Distinct role domain plus length-prefixed binary encoding; sign precisely these bytes. */
        public byte[] signingBytes(Role role) {
            Objects.requireNonNull(role);
            try {
                var buffer = new ByteArrayOutputStream();
                try (var out = new DataOutputStream(buffer)) {
                    for (String field : new String[]{"OpenVeyra/Governance/v1", role.name(), id.toString(),
                            tenant, maker, checker, action.name(), target, parameterSha256}) {
                        byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
                        out.writeInt(bytes.length);
                        out.write(bytes);
                    }
                    out.writeLong(issuedEpochMs);
                    out.writeLong(expiresEpochMs);
                }
                return buffer.toByteArray();
            } catch (IOException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    public record Approval(Request request, String makerSignature, String checkerSignature) {}
    public record Decision(boolean allowed, String reason) {}

    private final Map<String, Principal> principals;
    private final Set<String> revoked;
    private final Path replayDirectory;
    private final AuditLedger audit;
    private final OfflineLicenseVerifier licenseVerifier;
    private final Clock clock;

    /** Map keys must be tenant/id; revoked entries use the same identity format. */
    public GovernanceApproval(Map<String, Principal> principals, Set<String> revoked, Path replayDirectory,
                              AuditLedger audit, OfflineLicenseVerifier licenseVerifier, Clock clock) {
        this.principals = Map.copyOf(principals);
        this.revoked = Set.copyOf(revoked);
        this.replayDirectory = Objects.requireNonNull(replayDirectory).toAbsolutePath().normalize();
        this.audit = Objects.requireNonNull(audit);
        this.licenseVerifier = Objects.requireNonNull(licenseVerifier);
        this.clock = Objects.requireNonNull(clock);
        for (var entry : this.principals.entrySet()) {
            Principal p = entry.getValue();
            if (!entry.getKey().equals(p.tenant()+"/"+p.id()))
                throw new IllegalArgumentException("Principal directory identity mismatch");
        }
    }

    /** No raw parameter data is stored or logged. Hash the exact bytes the trusted adapter will use. */
    public static String parameterDigest(byte[] parameters) {
        if (parameters == null || parameters.length > MAX_PARAMETER_BYTES)
            throw new IllegalArgumentException("Invalid parameter size");
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(parameters));
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /**
     * Atomically consumes an approval before the trusted adapter performs the exact operation.
     * Same ID cannot be retried, even on operation failure. Storage failures deny access.
     * A distinct signed request is needed for retries. Caller supplies its trusted last-seen clock.
     */
    public synchronized Decision consume(String authenticatedTenant, Action action, String target,
                                         byte[] exactParameters, Approval approval,
                                         OfflineLicenseVerifier.License license, Instant lastObservedClock) {
        Instant now = clock.instant();
        if (!licenseVerifier.allowsEntitlement(license, ENTITLEMENT, now, lastObservedClock))
            return deny(now, "enterprise entitlement unavailable");
        if (lastObservedClock != null && now.isBefore(lastObservedClock))
            return deny(now, "clock rollback");
        if (approval == null || approval.request() == null || !identifier(authenticatedTenant)
                || action == null || !identifier(target) || exactParameters == null
                || exactParameters.length > MAX_PARAMETER_BYTES)
            return deny(now, "invalid operation");
        Request r = approval.request();
        if (!authenticatedTenant.equals(r.tenant()) || r.action() != action || !target.equals(r.target())
                || !parameterDigest(exactParameters).equals(r.parameterSha256()))
            return deny(now, "operation binding mismatch");
        long millis = now.toEpochMilli();
        if (millis < r.issuedEpochMs() || millis >= r.expiresEpochMs())
            return deny(now, "approval expired or not yet valid");
        String makerKey = r.tenant()+"/"+r.maker(), checkerKey = r.tenant()+"/"+r.checker();
        Principal maker = principals.get(makerKey), checker = principals.get(checkerKey);
        if (maker == null || checker == null || revoked.contains(makerKey) || revoked.contains(checkerKey)
                || maker.role() != Role.MAKER || checker.role() != Role.CHECKER
                || MessageDigest.isEqual(maker.key().getEncoded(), checker.key().getEncoded()))
            return deny(now, "segregation of duties or key status invalid");
        if (!verify(maker.key(), r.signingBytes(Role.MAKER), approval.makerSignature())
                || !verify(checker.key(), r.signingBytes(Role.CHECKER), approval.checkerSignature()))
            return deny(now, "approval signature invalid");
        if (!consumeId(r)) return deny(now, "replay or persistent store unavailable");
        audit.append(millis, "governance", "APPROVAL", "ALLOW", "operation="+action.name());
        return new Decision(true, "single-use authorization consumed");
    }

    private boolean consumeId(Request request) {
        try {
            // The directory must be provisioned by a trusted administrator and be private.
            if (!Files.isDirectory(replayDirectory, LinkOption.NOFOLLOW_LINKS)) return false;
            try (var records = Files.list(replayDirectory)) {
                if (records.limit(MAX_RECORDS).count() >= MAX_RECORDS) return false;
            }
            Path entry = replayDirectory.resolve(request.id().toString()+".used");
            // CREATE_NEW is atomic across processes on local filesystems. Never replace or unlink.
            byte[] record = parameterDigest(request.signingBytes(Role.CHECKER)).getBytes(StandardCharsets.US_ASCII);
            try (var file = FileChannel.open(entry, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                var bytes = ByteBuffer.wrap(record);
                while (bytes.hasRemaining()) file.write(bytes);
                file.force(true);
            }
            return true;
        } catch (IOException | RuntimeException e) { return false; }
    }

    private static boolean verify(PublicKey key, byte[] message, String encoded) {
        if (encoded == null || encoded.length() != 88) return false;
        try {
            byte[] bytes = Base64.getDecoder().decode(encoded);
            if (bytes.length != 64) return false;
            Signature signature = Signature.getInstance("Ed25519");
            signature.initVerify(key);
            signature.update(message);
            return signature.verify(bytes);
        } catch (Exception e) { return false; }
    }

    private Decision deny(Instant now, String reason) {
        audit.append(now.toEpochMilli(), "governance", "APPROVAL", "DENY", reason);
        return new Decision(false, reason);
    }

    private static boolean identifier(String value) {
        return value != null && value.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    }
}
