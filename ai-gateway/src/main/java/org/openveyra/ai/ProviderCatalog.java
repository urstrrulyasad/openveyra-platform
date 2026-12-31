package org.openveyra.ai;

import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * BYOAI provider catalog (all treated as untrusted by AiGateway).
 * External providers are automatically blocked when Banking Mode is enabled.
 */
public final class ProviderCatalog {
    public enum AuthScheme { NONE, BEARER, X_API_KEY, API_KEY_HEADER, SIGV4_EXTERNAL }

    public record ProviderSpec(String id, URI defaultEndpoint, boolean localOnly, AuthScheme authScheme, String format) {}

    private static final Map<String, ProviderSpec> PROVIDERS;
    static {
        Map<String, ProviderSpec> m = new LinkedHashMap<>();
        add(m, "openai", "https://api.openai.com/v1/chat/completions", false, AuthScheme.BEARER, "openai");
        add(m, "anthropic", "https://api.anthropic.com/v1/messages", false, AuthScheme.X_API_KEY, "anthropic");
        add(m, "gemini", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", false, AuthScheme.BEARER, "openai");
        add(m, "deepseek", "https://api.deepseek.com/chat/completions", false, AuthScheme.BEARER, "openai");
        add(m, "xai", "https://api.x.ai/v1/chat/completions", false, AuthScheme.BEARER, "openai");
        add(m, "mistral", "https://api.mistral.ai/v1/chat/completions", false, AuthScheme.BEARER, "openai");
        add(m, "groq", "https://api.groq.com/openai/v1/chat/completions", false, AuthScheme.BEARER, "openai");
        add(m, "openrouter", "https://openrouter.ai/api/v1/chat/completions", false, AuthScheme.BEARER, "openai");
        add(m, "azure-openai", "https://your-resource.openai.azure.com/openai/deployments/model/chat/completions", false, AuthScheme.API_KEY_HEADER, "openai");
        add(m, "aws-bedrock", "https://bedrock-runtime.us-east-1.amazonaws.com", false, AuthScheme.SIGV4_EXTERNAL, "bedrock");
        add(m, "ollama", "http://127.0.0.1:11434/api/chat", true, AuthScheme.NONE, "ollama");
        add(m, "lm-studio", "http://127.0.0.1:1234/v1/chat/completions", true, AuthScheme.NONE, "openai");
        add(m, "llama-cpp", "http://127.0.0.1:8081/v1/chat/completions", true, AuthScheme.NONE, "openai");
        add(m, "custom-openai-compatible", "https://custom.internal.invalid/v1/chat/completions", false, AuthScheme.BEARER, "openai");
        PROVIDERS = Collections.unmodifiableMap(m);
    }

    private static void add(Map<String, ProviderSpec> m, String id, String uri, boolean localOnly, AuthScheme auth, String fmt) {
        m.put(id, new ProviderSpec(id, URI.create(uri), localOnly, auth, fmt));
    }

    private ProviderCatalog() {}

    public static Map<String, ProviderSpec> all() {
        return PROVIDERS;
    }

    /** Fixed endpoint codecs only. This is not a live-provider qualification or user configuration. */
    public static boolean supportsFixedEndpoint(String id) {
        return PROVIDERS.containsKey(id)
                && !java.util.Set.of("azure-openai", "aws-bedrock", "custom-openai-compatible").contains(id);
    }

    public static ProviderSpec get(String id) {
        ProviderSpec spec = PROVIDERS.get(id);
        if (spec == null) throw new IllegalArgumentException("Unsupported AI provider: " + id);
        return spec;
    }
}
