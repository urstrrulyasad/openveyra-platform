package org.openveyra.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class SignedAdvisoryFeedTest {
    @TempDir Path dir;
    private static String envelope(Instant from, Instant until) {
        return "{\"format\":\"openveyra.osv.v1\",\"issuedAt\":\"" + from + "\",\"expiresAt\":\"" + until
                + "\",\"vulns\":[{\"id\":\"TEST-1\",\"affected\":[{\"package\":{\"ecosystem\":\"Maven\","
                + "\"name\":\"org.example:lib\"},\"versions\":[\"1.0\"]}]}]}";
    }
    private void write(String json, KeyPair key) throws Exception {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        Files.write(dir.resolve("feed"), bytes);
        Files.write(dir.resolve("key"), key.getPublic().getEncoded());
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(key.getPrivate());
        signer.update(bytes);
        Files.write(dir.resolve("sig"), signer.sign());
    }
    private int verify(Instant now) throws IOException {
        return SignedAdvisoryFeed.verify(dir.resolve("feed"), dir.resolve("sig"), dir.resolve("key"), now).size();
    }

    @Test void exactBytesPinnedKeyAndBoundedExpiry() throws Exception {
        var keys = KeyPairGenerator.getInstance("Ed25519");
        var key = keys.generateKeyPair();
        Instant now = Instant.parse("2027-01-02T01:00:00Z");
        String doc = envelope(now, now.plusSeconds(20));
        write(doc, key);
        assertEquals(1, verify(now));
        assertThrows(IOException.class, () -> verify(now.minusSeconds(1)));
        assertThrows(IOException.class, () -> verify(now.plusSeconds(20)));
        Files.writeString(dir.resolve("feed"), doc + "\n");
        assertThrows(IOException.class, () -> verify(now));
        write(doc, key);
        Files.write(dir.resolve("key"), keys.generateKeyPair().getPublic().getEncoded());
        assertThrows(IOException.class, () -> verify(now));
        for (String bad : new String[]{envelope(now, now.plusSeconds(30L*86400 + 1)),
                doc.replace("openveyra.osv.v1","other"), doc.replace("\"issuedAt\":","\"issuedAt\":\"x\",\"issuedAt\":"),
                doc.replace("\"vulns\":","\"unexpected\":false,\"vulns\":"), doc + "{}"}) {
            write(bad, key);
            assertThrows(IOException.class, () -> verify(now));
        }
    }

    @Test void cliDoesNotFallBackOrClaimReviewAuthenticity() throws Exception {
        var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var now = Instant.now();
        write(envelope(now.minusSeconds(60), now.plusSeconds(3600)), key);
        Path jar = dir.resolve("demo.jar");
        try (var zip = new ZipOutputStream(Files.newOutputStream(jar))) {
            zip.putNextEntry(new java.util.zip.ZipEntry("META-INF/maven/org.example/lib/pom.properties"));
            zip.write("groupId=org.example\nartifactId=lib\nversion=1.0\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        String[] args = {"scan","--file",jar.toString(),"--json","--osv-db",dir.resolve("feed").toString(),
                "--osv-signature",dir.resolve("sig").toString(),"--osv-key",dir.resolve("key").toString()};
        var bytes = new ByteArrayOutputStream();
        var out = new PrintStream(bytes);
        assertEquals(3, OpenVeyraCli.run(args, out, out));
        assertTrue(bytes.toString().contains("\"advisoryAuthenticityVerified\":true"));
        assertTrue(bytes.toString().contains("\"reviewAuthenticityVerified\":false"));
        for (int n : new int[]{6,7,8,9}) {
            bytes.reset();
            assertEquals(2, OpenVeyraCli.run(java.util.Arrays.copyOf(args,n), out, out));
            assertFalse(bytes.toString().contains("\"advisoryAuthenticityVerified\":true"));
        }
        Files.write(dir.resolve("sig"), new byte[64]);
        assertEquals(2, OpenVeyraCli.run(args, out, out));
    }
}
