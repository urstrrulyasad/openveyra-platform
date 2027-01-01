package org.openveyra.cli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Operator-pinned, detached Ed25519 signature over one bounded offline feed. */
final class SignedAdvisoryFeed {
    private static final Set<String> FIELDS = Set.of("format", "issuedAt", "expiresAt", "vulns");
    private SignedAdvisoryFeed() {}

    static List<?> verify(Path feed, Path signature, Path trustedKey, Instant now) throws IOException {
        try {
            byte[] bytes = read(feed, BoundedJson.MAX_BYTES);
            byte[] signed = read(signature, 64);
            if (signed.length != 64) throw new IOException();
            var key = KeyFactory.getInstance("Ed25519").generatePublic(
                    new X509EncodedKeySpec(read(trustedKey, 128)));
            var verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(bytes);
            if (!verifier.verify(signed)) throw new IOException();
            // Parse the exact authenticated bytes; never reopen the feed for evaluation.
            if (!(BoundedJson.readFeedBytes(bytes) instanceof Map<?, ?> envelope)
                    || !envelope.keySet().equals(FIELDS)
                    || !"openveyra.osv.v1".equals(envelope.get("format"))
                    || !(envelope.get("issuedAt") instanceof String start) || start.length() > 40
                    || !(envelope.get("expiresAt") instanceof String end) || end.length() > 40
                    || !(envelope.get("vulns") instanceof List<?> items) || items.isEmpty())
                throw new IOException();
            Instant issued = Instant.parse(start), expires = Instant.parse(end);
            if (issued.isAfter(now) || !now.isBefore(expires)
                    || Duration.between(issued, expires).compareTo(Duration.ofDays(30)) > 0)
                throw new IOException();
            return items;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new IOException("Signed advisory feed refused. Check files, signature, trusted key and validity interval.");
        }
    }

    private static byte[] read(Path path, int max) throws IOException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > max)
            throw new IOException();
        try (var in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = in.readNBytes(max + 1);
            if (bytes.length == 0 || bytes.length > max) throw new IOException();
            return bytes;
        }
    }
}
