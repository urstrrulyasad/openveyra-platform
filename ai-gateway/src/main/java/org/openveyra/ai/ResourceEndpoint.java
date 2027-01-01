package org.openveyra.ai;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Set;

/** An operator supplies a DNS host, never a URL, path, credential or port.
 * The transport still requires pinned public DNS and verified TLS. */
public final class ResourceEndpoint {
    private static final Set<String> TYPES = Set.of("azure-openai", "aws-bedrock", "custom-openai-compatible");

    private ResourceEndpoint() {}

    public static boolean required(String id) {
        return TYPES.contains(id);
    }

    public static URI resolve(String provider, String host) {
        if (host == null || host.length() > 253 || !host.matches("[a-z0-9.-]+")
                || !host.matches(".*[.][a-z]{2,63}") || host.endsWith(".invalid")
                || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal"))
            throw new IllegalArgumentException("A public DNS hostname is required");
        for (String label : host.split("[.]", -1)) {
            if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))
                throw new IllegalArgumentException("Invalid DNS label");
        }
        String path = switch (provider) {
            case "azure-openai" -> {
                if (!host.matches("[a-z0-9-]+[.]openai[.]azure[.]com") || host.startsWith("your-resource."))
                    throw new IllegalArgumentException("Expected an Azure OpenAI resource");
                yield "/openai/v1/chat/completions";
            }
            case "aws-bedrock" -> {
                if (!host.matches("bedrock-mantle[.][a-z]{2}(-[a-z]+){1,3}-[0-9][.]api[.]aws"))
                    throw new IllegalArgumentException("Expected a regional Bedrock Mantle host");
                yield "/v1/chat/completions";
            }
            case "custom-openai-compatible" -> "/v1/chat/completions";
            default -> throw new IllegalArgumentException("Provider requires its fixed catalog endpoint");
        };
        return URI.create("https://" + host + path);
    }

    // LocalVault authenticates the scoped secret name. Substitution of a host
    // or model therefore cannot redirect an existing credential to a new target.
    static String credential(URI endpoint, String model) {
        try {
            byte[] scope = (endpoint.toASCIIString() + "\n" + model).getBytes(StandardCharsets.UTF_8);
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(scope));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
