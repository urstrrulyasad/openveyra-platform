package org.openveyra.ai;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openveyra.security.AuditLedger;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AiProfileAndPinnedTransportTest {
    @TempDir Path temp;
    private static char[] pass() { return "test-only-long-passphrase".toCharArray(); }

    @Test void encryptedProfilesSurviveReopenAndRejectWrongPassphraseAndTampering() throws Exception {
        var store = new AiProfileStore(temp);
        var audit = new AuditLedger();
        var secret = "test-only-provider-key".toCharArray();
        store.configure("openai", "model-test", pass(), secret, audit);
        var profile = store.unlock("openai", pass(), audit);
        assertEquals("model-test", profile.config().model());
        assertEquals(String.valueOf(secret), profile.vault().getScopedInternal("openai", "api-key"));
        Path vault = temp.resolve("openai/profile.vault");
        var file = Files.readString(vault);
        assertFalse(file.contains(String.valueOf(secret)));
        assertFalse(file.contains("model-test"));
        assertThrows(Exception.class, () -> store.unlock("openai", "wrong-long-passphrase".toCharArray(), audit));
        assertThrows(Exception.class, () -> store.configure("openai", "other-model", "wrong-long-passphrase".toCharArray(), secret, audit));
        assertEquals(file, Files.readString(vault));
        store.configure("ollama", "local-model", pass(), null, audit);
        assertTrue(store.unlock("ollama", pass(), audit).config().localOnly());
        assertThrows(Exception.class, () -> store.unlock("gemini", pass(), audit));
        assertThrows(IllegalArgumentException.class, () -> store.configure("ollama", "local-model", pass(), secret, audit));
        assertThrows(IllegalArgumentException.class, () -> store.configure("azure-openai", "model-test", pass(), secret, audit));
        assertThrows(IllegalArgumentException.class, () -> store.configure("openai", "bad\r\nmodel", pass(), secret, audit));
        Files.writeString(vault, file.replace("v1:", "v2:"));
        assertThrows(Exception.class, () -> store.unlock("openai", pass(), audit));
        assertThrows(Exception.class, () -> store.configure("openai", "model-test", pass(), secret, audit));
        Files.delete(temp.resolve("openai/master.key"));
        assertThrows(Exception.class, () -> store.configure("openai", "model-test", pass(), secret, audit));
        assertTrue(audit.verifyIntegrity());
    }

    @Test void pinsOnlyPublicAddressesAndRejectsMixedDnsAnswers() throws Exception {
        InetAddress pub = InetAddress.getByName("8.8.8.8");
        assertEquals(pub, PinnedHttpsTransport.selectAddress(new InetAddress[]{pub}));
        for (String denied : List.of("127.0.0.1", "169.254.169.254", "10.1.1.1", "100.64.1.1",
                "192.0.2.1", "198.18.0.1", "240.0.0.1", "::1", "fc00::1", "2001:db8::1", "2002:7f00:1::1")) {
            var ip = InetAddress.getByName(denied);
            assertThrows(IOException.class, () -> PinnedHttpsTransport.selectAddress(new InetAddress[]{pub, ip}), denied);
        }
        assertThrows(IOException.class, () -> PinnedHttpsTransport.selectAddress(new InetAddress[]{}));
    }

    private static String decode(String response) throws IOException {
        return new String(PinnedHttpsTransport.readResponse(new ByteArrayInputStream(response.getBytes(StandardCharsets.US_ASCII))),
                StandardCharsets.US_ASCII);
    }

    @Test void boundedHttpFramingAcceptsOnlyCompleteUnambiguousReplies() throws Exception {
        assertEquals("abc", decode("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"));
        assertEquals("abc", decode("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n"));
        assertEquals("abc", decode("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc"));
        for (String invalid : List.of(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc",
                "HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nabc",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
                "HTTP/1.1 200 OK\r\nX-Large: " + "x".repeat(9000) + "\r\n\r\n",
                "HTTP/1.1 200 OK\r\n\r\n" + "x".repeat(65537)))
            assertThrows(IOException.class, () -> decode(invalid));
    }
}
