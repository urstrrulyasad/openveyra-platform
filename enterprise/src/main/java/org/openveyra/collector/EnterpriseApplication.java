package org.openveyra.collector;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.flywaydb.core.Flyway;
import org.openveyra.shield.ShieldEngine;
import org.openveyra.agents.CommunityDiagnostics;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.sql.DataSource;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.UUID;

@SpringBootApplication
public class EnterpriseApplication {
    public static void main(String[] args) {
        if (args.length > 0 && "--openveyra-local-ai".equals(args[0])) {
            System.exit(LocalAiCommand.main(java.util.Arrays.copyOfRange(args, 1, args.length)));
            return;
        }
        if (args.length > 0 && "--openveyra-local-recovery".equals(args[0])) {
            System.exit(LocalH2RecoveryCommand.main(java.util.Arrays.copyOfRange(args, 1, args.length)));
            return;
        }
        if (args.length > 0 && "--openveyra-local-flow".equals(args[0])) {
            System.exit(LocalFlowCommand.main(java.util.Arrays.copyOfRange(args, 1, args.length)));
            return;
        }
        SpringApplication.run(EnterpriseApplication.class, args);
    }

    @Bean
    ShieldEngine shieldEngine(Environment env) {
        String modeRaw = env.getProperty("OPENVEYRA_SHIELD_MODE", "PROTECT");
        ShieldEngine.Mode mode = ShieldEngine.Mode.valueOf(modeRaw.trim().toUpperCase(java.util.Locale.ROOT));
        int maxRps = parseInt(env, "OPENVEYRA_SHIELD_MAX_RPS", 100, 1, 100_000);
        ShieldEngine.ShieldPolicy policy = new ShieldEngine.ShieldPolicy(
                mode,
                Set.of("java.lang.", "java.util.", "java.time.", "java.math."),
                Set.of(),
                Set.of(),
                Set.of(),
                java.nio.file.Path.of("."),
                false,
                false,
                maxRps
        );
        return new ShieldEngine(policy);
    }

    @Bean
    ShieldHttpFilter shieldHttpFilter(ShieldEngine shieldEngine) {
        return new ShieldHttpFilter(shieldEngine);
    }

    @Bean
    FilterRegistrationBean<ShieldHttpFilter> shieldFilterRegistration(ShieldHttpFilter filter) {
        FilterRegistrationBean<ShieldHttpFilter> reg = new FilterRegistrationBean<>(filter);
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        return reg;
    }

    @Bean
    AccessFilter accessFilter(Environment env) {
        return new AccessFilter(env);
    }

    @Bean
    FleetStore fleetStore(DataSource dataSource, JdbcTemplate db, PlatformTransactionManager txManager, Environment env) {
        String url = env.getProperty("spring.datasource.url", "jdbc:h2:file:./data/openveyra");
        boolean isPostgres = url.startsWith("jdbc:postgresql:");
        if (isPostgres) {
            String pwd = env.getProperty("spring.datasource.password", "");
            if (pwd.isBlank()) {
                throw new IllegalArgumentException("OPENVEYRA_DB_PASSWORD is required when using PostgreSQL");
            }
        }
        String locations = isPostgres ? "classpath:db/migration" : "classpath:db/migration-h2";
        Flyway flyway = Flyway.configure()
                .dataSource(dataSource)
                .locations(locations)
                .target(env.getProperty("spring.flyway.target", "latest"))
                .load();
        flyway.migrate();

        long retentionMs = parseInt(env, "OPENVEYRA_RETENTION_MINUTES", 15, 1, 1440) * 60_000L;
        int maxInstances = parseInt(env, "OPENVEYRA_MAX_INSTANCES", 64, 1, 10_000);
        int maxHistory = parseInt(env, "OPENVEYRA_MAX_HISTORY", 60, 1, 1_000);
        int auditMaxRows = parseInt(env, "OPENVEYRA_AUDIT_MAX_ROWS", 10_000, 100, 1_000_000);
        return new JdbcFleetStore(db, new TransactionTemplate(txManager), isPostgres, retentionMs, maxInstances, maxHistory, auditMaxRows);
    }

    static int parseInt(Environment env, String key, int defaultValue, int min, int max) {
        String raw = env.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        int parsed = Integer.parseInt(raw.trim());
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException(key + " out of allowed range [" + min + ", " + max + "]");
        }
        return parsed;
    }

    static final class AccessFilter extends OncePerRequestFilter {
        private final String ingest, read, publicOrigin, publicHost;
        private final JwtDecoder decoder;
        private final Set<String> tenants;

        AccessFilter(Environment env) {
            String address = env.getProperty("server.address", "127.0.0.1");
            boolean loopback = address.equals("127.0.0.1");
            String issuer = env.getProperty("OPENVEYRA_OIDC_ISSUER");
            publicOrigin = env.getProperty("OPENVEYRA_PUBLIC_ORIGIN");
            if (publicOrigin != null) {
                URI url = URI.create(publicOrigin);
                if (!"https".equals(url.getScheme()) || url.getHost() == null
                        || !url.getRawAuthority().equals(url.getHost() + (url.getPort() < 0 ? "" : ":" + url.getPort()))
                        || !url.getRawPath().isEmpty() || url.getRawQuery() != null || url.getRawFragment() != null
                        || !env.getProperty("server.ssl.enabled", Boolean.class, false)) {
                    throw new IllegalArgumentException("Public origin must be an exact HTTPS origin with direct TLS");
                }
                publicHost = url.getRawAuthority();
            } else {
                publicHost = null;
            }
            if (!loopback && (publicHost == null || issuer == null)) {
                throw new IllegalArgumentException("Non-loopback access requires TLS and OIDC");
            }
            if (issuer == null) {
                ingest = env.getProperty("OPENVEYRA_INGEST_TOKEN");
                read = env.getProperty("OPENVEYRA_READ_TOKEN");
                if (!Collector.validToken(ingest) || !Collector.validToken(read) || ingest.equals(read)) {
                    throw new IllegalArgumentException("Distinct, strong ingest and read tokens required");
                }
                tenants = Set.of("local");
                decoder = null;
            } else {
                ingest = read = null;
                String jwks = env.getRequiredProperty("OPENVEYRA_OIDC_JWKS_URI");
                String audience = env.getRequiredProperty("OPENVEYRA_OIDC_AUDIENCE");
                boolean dev = loopback && env.getProperty("OPENVEYRA_OIDC_ALLOW_LOOPBACK_HTTP", Boolean.class, false);
                if (!safeUrl(issuer, dev) || !safeUrl(jwks, dev) || audience.isBlank()) {
                    throw new IllegalArgumentException("OIDC requires HTTPS issuer/JWKS and audience");
                }
                tenants = Set.copyOf(Arrays.asList(env.getRequiredProperty("OPENVEYRA_OIDC_TENANTS").split(",", -1)));
                if (tenants.isEmpty() || tenants.size() > 32 || tenants.stream().anyMatch(t -> !t.matches("[a-z0-9_-]{1,64}"))) {
                    throw new IllegalArgumentException("Configure 1-32 explicit tenant IDs");
                }
                SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
                requestFactory.setConnectTimeout(2000);
                requestFactory.setReadTimeout(2000);
                NimbusJwtDecoder jwtDecoder = NimbusJwtDecoder.withJwkSetUri(jwks)
                        .restOperations(new RestTemplate(requestFactory)).build();
                OAuth2TokenValidator<Jwt> validator = jwt ->
                        jwt.getExpiresAt() != null && jwt.getAudience() != null && jwt.getAudience().contains(audience)
                                ? OAuth2TokenValidatorResult.success()
                                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
                jwtDecoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                        JwtValidators.createDefaultWithIssuer(issuer), validator));
                decoder = jwtDecoder;
            }
        }

        private static boolean safeUrl(String value, boolean dev) {
            URI u = URI.create(value);
            if (u.getHost() == null || u.getRawUserInfo() != null || u.getRawFragment() != null || u.getRawQuery() != null) {
                return false;
            }
            return "https".equals(u.getScheme()) || (dev && "http".equals(u.getScheme()) && "127.0.0.1".equals(u.getHost()));
        }

        private String authorizedTenant(String supplied, boolean write) {
            if (supplied == null || !supplied.startsWith("Bearer ") || supplied.length() > 8192) {
                return null;
            }
            if (decoder == null) {
                String expected = write ? ingest : read;
                return MessageDigest.isEqual(
                        ("Bearer " + expected).getBytes(StandardCharsets.UTF_8),
                        supplied.getBytes(StandardCharsets.UTF_8)) ? "local" : null;
            }
            try {
                Jwt jwt = decoder.decode(supplied.substring(7));
                Object tenant = jwt.getClaims().get("tenant");
                Object scope = jwt.getClaims().get("scope");
                String expected = write ? "openveyra.ingest" : "openveyra.read";
                if (!(tenant instanceof String id) || !tenants.contains(id)
                        || !(scope instanceof String scopes) || !Arrays.asList(scopes.split(" +")).contains(expected)) {
                    return null;
                }
                return id;
            } catch (JwtException | IllegalArgumentException e) {
                return null;
            }
        }

        @Override
        protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
                throws IOException, ServletException {
            res.setHeader("Cache-Control", "no-store");
            res.setHeader("X-Content-Type-Options", "nosniff");
            res.setHeader("X-Frame-Options", "DENY");
            res.setHeader("Referrer-Policy", "no-referrer");
            res.setHeader("Content-Security-Policy",
                    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
            String suffix = ":" + req.getLocalPort();
            String host = req.getHeader("Host");
            String origin = req.getHeader("Origin");
            if (publicHost != null) {
                if (!req.isSecure() || !publicHost.equals(host) || (origin != null && !publicOrigin.equals(origin))) {
                    res.sendError(403);
                    return;
                }
                res.setHeader("Strict-Transport-Security", "max-age=31536000");
            } else {
                if (!("localhost" + suffix).equals(host) && !("127.0.0.1" + suffix).equals(host)) {
                    res.sendError(403);
                    return;
                }
                if (origin != null && !origin.equals("http://localhost" + suffix) && !origin.equals("http://127.0.0.1" + suffix)) {
                    res.sendError(403);
                    return;
                }
            }
            if (req.getQueryString() != null) {
                res.sendError(400);
                return;
            }
            String path = req.getRequestURI();
            if (path.startsWith("/api/")) {
                String tenant = authorizedTenant(req.getHeader("Authorization"), path.equals("/api/v1/metrics"));
                if (tenant == null) {
                    res.setHeader("WWW-Authenticate", "Bearer");
                    res.sendError(401);
                    return;
                }
                req.setAttribute("openveyra.tenant", tenant);
            }
            chain.doFilter(req, res);
        }
    }
}

interface FleetStore {
    boolean save(String tenant, Collector.Sample sample);
    String snapshot(String tenant);
    List<CommunityDiagnostics.Sample> diagnosticSamples(String tenant, UUID instanceId);
    String prometheus(String tenant);
    String recentAudit(String tenant);
    String engineName();
}

final class JdbcFleetStore implements FleetStore {
    private final JdbcTemplate db;
    private final TransactionTemplate tx;
    private final boolean postgres;
    private final long retentionMs;
    private final int maxInstances;
    private final int maxHistory;
    private final int auditMaxRows;
    private final Object localLock = new Object();
    private static final ObjectMapper METRICS_JSON = new ObjectMapper();

    JdbcFleetStore(JdbcTemplate db, boolean postgres, long retentionMs, int maxInstances, int maxHistory, int auditMaxRows) {
        this(db, null, postgres, retentionMs, maxInstances, maxHistory, auditMaxRows);
    }

    JdbcFleetStore(JdbcTemplate db, TransactionTemplate tx, boolean postgres, long retentionMs, int maxInstances, int maxHistory, int auditMaxRows) {
        this.db = db;
        this.tx = tx;
        this.postgres = postgres;
        this.retentionMs = retentionMs;
        this.maxInstances = maxInstances;
        this.maxHistory = maxHistory;
        this.auditMaxRows = auditMaxRows;
    }

    @Override
    public String engineName() {
        return postgres ? "postgresql" : "h2-embedded";
    }

    private <T> T inTx(java.util.function.Supplier<T> work) {
        synchronized (localLock) {
            if (tx != null) {
                return tx.execute(status -> work.get());
            }
            return work.get();
        }
    }

    @Override
    public boolean save(String tenant, Collector.Sample s) {
        return Boolean.TRUE.equals(inTx(() -> {
            if (postgres) {
                db.execute("SELECT pg_advisory_xact_lock(73196021)");
            }
            db.update("DELETE FROM telemetry_sample WHERE received_ms < ?", s.receivedAt() - retentionMs);
            UUID id = UUID.fromString(s.id());
            Integer existing = db.queryForObject(
                    "SELECT count(*) FROM telemetry_sample WHERE tenant_id=? AND instance_id=?", Integer.class, tenant, id);
            Long fleet = db.queryForObject(
                    "SELECT count(DISTINCT instance_id) FROM telemetry_sample WHERE tenant_id=?", Long.class, tenant);
            if (existing != null && existing == 0 && fleet != null && fleet >= maxInstances) {
                return false;
            }
            db.update("INSERT INTO telemetry_sample(tenant_id,instance_id,received_ms,payload) VALUES (?,?,?,?)",
                    tenant, id, s.receivedAt(), s.json());
            pruneSamples(tenant, id);
            audit(tenant, "INGEST", "sample", id);
            return true;
        }));
    }

    @Override
    public String snapshot(String tenant) {
        return inTx(() -> {
            if (postgres) {
                db.execute("SELECT pg_advisory_xact_lock(73196021)");
            }
            db.update("DELETE FROM telemetry_sample WHERE received_ms < ?", System.currentTimeMillis() - retentionMs);
            Map<UUID, List<String>> grouped = new LinkedHashMap<>();
            db.query("SELECT instance_id,payload FROM telemetry_sample WHERE tenant_id=? ORDER BY seq",
                    rs -> {
                        grouped.computeIfAbsent(rs.getObject(1, UUID.class), k -> new ArrayList<>()).add(rs.getString(2));
                    }, tenant);
            StringJoiner result = new StringJoiner(",", "{\"instances\":[", "]}");
            for (List<String> history : grouped.values()) {
                result.add("{\"latest\":" + history.get(history.size() - 1) + ",\"history\":[" + String.join(",", history) + "]}");
            }
            audit(tenant, "READ", "inventory", null);
            return result.toString();
        });
    }

    @Override
    public List<CommunityDiagnostics.Sample> diagnosticSamples(String tenant, UUID instanceId) {
        if (tenant == null || instanceId == null) throw new IllegalArgumentException("Tenant and instance required");
        return inTx(() -> {
            if (postgres) db.execute("SELECT pg_advisory_xact_lock(73196021)");
            long cutoff = System.currentTimeMillis() - retentionMs;
            // Bounded by one tenant, one instance, retention and two rows. Do not
            // materialize the fleet history or trust a tenant supplied by the caller.
            String sql = "SELECT received_ms,payload FROM telemetry_sample WHERE tenant_id=? "
                    + "AND instance_id=? AND received_ms>=? ORDER BY seq DESC "
                    + (postgres ? "LIMIT 2" : "FETCH FIRST 2 ROWS ONLY");
            List<CommunityDiagnostics.Sample> samples = db.query(sql, (rs, index) -> {
                try {
                    JsonNode node = METRICS_JSON.readTree(rs.getString(2));
                    Map<String, Long> values = new HashMap<>();
                    node.fields().forEachRemaining(field -> {
                        if (field.getValue().isIntegralNumber() && field.getValue().canConvertToLong())
                            values.put(field.getKey(), field.getValue().longValue());
                    });
                    return new CommunityDiagnostics.Sample(rs.getLong(1), values);
                } catch (IOException | RuntimeException e) {
                    throw new IllegalStateException("Stored diagnostic telemetry is invalid");
                }
            }, tenant, instanceId, cutoff);
            if (!samples.isEmpty()) audit(tenant, "READ", "agent-analysis", instanceId);
            return List.copyOf(samples);
        });
    }

    @Override
    public String prometheus(String tenant) {
        if (tenant == null) throw new IllegalArgumentException("Tenant required");
        return inTx(() -> {
            if (postgres) db.execute("SELECT pg_advisory_xact_lock(73196021)");
            long cutoff = System.currentTimeMillis() - retentionMs;
            FleetPrometheus aggregate = new FleetPrometheus();
            // Only the latest retained sample per instance for the authenticated tenant.
            // Do not materialize the entire history, or expose identity labels.
            db.query("SELECT payload FROM telemetry_sample WHERE tenant_id=? AND received_ms>=? "
                    + "AND seq IN (SELECT MAX(seq) FROM telemetry_sample WHERE tenant_id=? "
                    + "AND received_ms>=? GROUP BY instance_id)",
                    rs -> {
                        try {
                            JsonNode payload = METRICS_JSON.readTree(rs.getString(1));
                            aggregate.add(metric(payload, "heapUsedBytes"), metric(payload, "heapCommittedBytes"),
                                    metric(payload, "heapMaxBytes"), metric(payload, "liveThreads"),
                                    metric(payload, "gcCollections"), metric(payload, "gcCollectionTimeMs"),
                                    metric(payload, "processCpuTimeNs"));
                            long schemaVersion = metric(payload, "schemaVersion");
                            long base = Collector.baseSchema(schemaVersion);
                            if (schemaVersion > 4) {
                                Map<String, Long> gauges = new HashMap<>();
                                for (String field : Collector.HIKARI_FIELDS) gauges.put(field, metric(payload, field));
                                aggregate.addHikari(gauges);
                            }
                            if (base == 3 || base == 4) {
                                Map<String, Long> memory = new HashMap<>();
                                for (String field : Collector.MEMORY_FIELDS) memory.put(field, metric(payload, field));
                                aggregate.addMemory(memory);
                            }
                        } catch (IOException | IllegalArgumentException e) {
                            // Never emit a partial or malformed scrape if stored data is invalid.
                            throw new IllegalStateException("Stored telemetry is invalid");
                        }
                    }, tenant, cutoff, tenant, cutoff);
            audit(tenant, "READ", "prometheus", null);
            return aggregate.render();
        });
    }

    private static long metric(JsonNode payload, String key) {
        if (payload == null || !payload.isObject()) throw new IllegalArgumentException("Invalid metrics");
        JsonNode value = payload.path(key);
        if (!value.isIntegralNumber() || !value.canConvertToLong())
            throw new IllegalArgumentException("Invalid metrics");
        return value.longValue();
    }

    @Override
    public String recentAudit(String tenant) {
        StringJoiner result = new StringJoiner(",", "{\"events\":[", "]}");
        String sql = postgres
                ? "SELECT occurred_ms,role_name,action,instance_id FROM telemetry_audit WHERE tenant_id=? ORDER BY seq DESC LIMIT 100"
                : "SELECT occurred_ms,role_name,action,instance_id FROM telemetry_audit WHERE tenant_id=? ORDER BY seq DESC FETCH FIRST 100 ROWS ONLY";
        db.query(sql, rs -> {
            UUID instanceId = rs.getObject(4, UUID.class);
            String idJson = instanceId == null ? "null" : "\"" + instanceId + "\"";
            result.add("{\"occurredMs\":" + rs.getLong(1)
                    + ",\"role\":\"" + jsonToken(rs.getString(2))
                    + "\",\"action\":\"" + jsonToken(rs.getString(3))
                    + "\",\"instanceId\":" + idJson + "}");
        }, tenant);
        return result.toString();
    }

    private void pruneSamples(String tenant, UUID id) {
        String sql = postgres
                ? "DELETE FROM telemetry_sample WHERE tenant_id=? AND instance_id=? AND seq IN (SELECT seq FROM telemetry_sample WHERE tenant_id=? AND instance_id=? ORDER BY seq DESC OFFSET ?)"
                : "DELETE FROM telemetry_sample WHERE tenant_id=? AND instance_id=? AND seq NOT IN (SELECT seq FROM telemetry_sample WHERE tenant_id=? AND instance_id=? ORDER BY seq DESC FETCH FIRST ? ROWS ONLY)";
        db.update(sql, tenant, id, tenant, id, maxHistory);
    }

    private void audit(String tenant, String role, String action, UUID id) {
        db.update("INSERT INTO telemetry_audit(tenant_id,occurred_ms,role_name,action,instance_id) VALUES (?,?,?,?,?)",
                tenant, System.currentTimeMillis(), role, action, id);
        String prune = postgres
                ? "DELETE FROM telemetry_audit WHERE tenant_id=? AND seq IN (SELECT seq FROM telemetry_audit WHERE tenant_id=? ORDER BY seq DESC OFFSET ?)"
                : "DELETE FROM telemetry_audit WHERE tenant_id=? AND seq NOT IN (SELECT seq FROM telemetry_audit WHERE tenant_id=? ORDER BY seq DESC FETCH FIRST ? ROWS ONLY)";
        db.update(prune, tenant, tenant, auditMaxRows);
    }

    private static String jsonToken(String value) {
        return value == null ? "" : value.replaceAll("[^A-Za-z0-9_-]", "");
    }
}

final class TenantRateLimiter {
    private final int perTenantLimit;
    private final int globalLimit;
    private final int maxBuckets;
    private long window;
    private int globalCount;
    private final Map<String, Integer> tenantCounts = new HashMap<>();

    TenantRateLimiter(int perTenantLimit, int globalLimit, int maxBuckets) {
        this.perTenantLimit = perTenantLimit;
        this.globalLimit = globalLimit;
        this.maxBuckets = maxBuckets;
    }

    synchronized boolean permit(String tenant) {
        return permitAt(tenant, System.nanoTime() / 1_000_000_000L);
    }

    synchronized boolean permitAt(String tenant, long second) {
        if (second != window) {
            window = second;
            globalCount = 0;
            tenantCounts.clear();
        }
        if (globalCount >= globalLimit) return false;
        String key = tenant == null ? "local" : tenant;
        Integer current = tenantCounts.get(key);
        if (current == null && tenantCounts.size() >= maxBuckets) return false;
        int next = (current == null ? 0 : current) + 1;
        if (next > perTenantLimit) return false;
        tenantCounts.put(key, next);
        globalCount++;
        return true;
    }
}

@RestController
class EnterpriseMetrics {
    private final FleetStore fleet;
    private final TenantRateLimiter limiter;
    // Independent bounded allowance for a potentially more expensive read query.
    private final TenantRateLimiter scrapeLimiter = new TenantRateLimiter(2, 20, 64);

    EnterpriseMetrics(FleetStore fleet, Environment env) {
        this.fleet = fleet;
        int perTenant = EnterpriseApplication.parseInt(env, "OPENVEYRA_TENANT_RATE_LIMIT_PER_SEC", 200, 1, 1000);
        int global = EnterpriseApplication.parseInt(env, "OPENVEYRA_GLOBAL_RATE_LIMIT_PER_SEC", Math.max(perTenant, 400), perTenant, 5000);
        this.limiter = new TenantRateLimiter(perTenant, global, 64);
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP", "storage", fleet.engineName());
    }

    @PostMapping(path = "/api/v1/metrics", consumes = "application/json")
    public ResponseEntity<Void> ingest(HttpServletRequest request) throws IOException {
        String tenant = (String) request.getAttribute("openveyra.tenant");
        if (!limiter.permit(tenant)) return ResponseEntity.status(429).build();
        byte[] body = request.getInputStream().readNBytes(4097);
        if (body.length > 4096) return ResponseEntity.status(413).build();
        try {
            Collector.Sample sample = Collector.parse(new String(body, StandardCharsets.UTF_8), System.currentTimeMillis());
            return fleet.save(tenant, sample) ? ResponseEntity.noContent().build() : ResponseEntity.status(429).build();
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().build();
        }
    }

    @GetMapping(path = "/api/v1/instances", produces = "application/json")
    public ResponseEntity<String> list(HttpServletRequest request) {
        return ResponseEntity.ok(fleet.snapshot((String) request.getAttribute("openveyra.tenant")));
    }

    @GetMapping(path = "/api/v1/metrics/prometheus", produces = FleetPrometheus.MEDIA_TYPE)
    public ResponseEntity<String> prometheus(HttpServletRequest request) {
        String tenant = (String) request.getAttribute("openveyra.tenant");
        if (tenant == null) return ResponseEntity.status(401).build();
        if (!scrapeLimiter.permit(tenant)) return ResponseEntity.status(429).build();
        return ResponseEntity.ok().contentType(MediaType.parseMediaType(FleetPrometheus.MEDIA_TYPE))
                .body(fleet.prometheus(tenant));
    }

    @GetMapping(path = "/api/v1/audit", produces = "application/json")
    public ResponseEntity<String> audit(HttpServletRequest request) {
        return ResponseEntity.ok(fleet.recentAudit((String) request.getAttribute("openveyra.tenant")));
    }
}
