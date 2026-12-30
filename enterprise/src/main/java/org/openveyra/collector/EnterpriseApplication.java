package org.openveyra.collector;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestTemplate;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

@SpringBootApplication
public class EnterpriseApplication {
    public static void main(String[] args) { SpringApplication.run(EnterpriseApplication.class,args); }

    @Bean
    AccessFilter accessFilter(Environment env) {
        return new AccessFilter(env);
    }

    static final class AccessFilter extends OncePerRequestFilter {
        private final String ingest, read, publicOrigin, publicHost;
        private final JwtDecoder decoder;
        private final Set<String> tenants;
        AccessFilter(Environment env) {
            String address=env.getProperty("server.address","127.0.0.1");
            boolean loopback=address.equals("127.0.0.1");
            String issuer=env.getProperty("OPENVEYRA_OIDC_ISSUER");
            publicOrigin=env.getProperty("OPENVEYRA_PUBLIC_ORIGIN");
            if(publicOrigin!=null) {
                URI url=URI.create(publicOrigin);
                if(!"https".equals(url.getScheme()) || url.getHost()==null || !url.getRawAuthority().equals(url.getHost()+(url.getPort()<0?"":":"+url.getPort())) || !url.getRawPath().isEmpty() || url.getRawQuery()!=null || url.getRawFragment()!=null || !env.getProperty("server.ssl.enabled",Boolean.class,false))
                    throw new IllegalArgumentException("Public origin must be an exact HTTPS origin with direct TLS");
                publicHost=url.getRawAuthority();
            } else publicHost=null;
            if(!loopback && (publicHost==null || issuer==null))
                throw new IllegalArgumentException("Non-loopback access requires TLS and OIDC");
            if(issuer==null) {
                ingest=env.getProperty("OPENVEYRA_INGEST_TOKEN");read=env.getProperty("OPENVEYRA_READ_TOKEN");
                if (!Collector.validToken(ingest) || !Collector.validToken(read) || ingest.equals(read))
                    throw new IllegalArgumentException("Distinct, strong ingest and read tokens required");
                tenants=Set.of("local");decoder=null;
            } else {
                ingest=read=null;
                String jwks=env.getRequiredProperty("OPENVEYRA_OIDC_JWKS_URI"),audience=env.getRequiredProperty("OPENVEYRA_OIDC_AUDIENCE");
                boolean dev=loopback&&env.getProperty("OPENVEYRA_OIDC_ALLOW_LOOPBACK_HTTP",Boolean.class,false);
                if(!safeUrl(issuer,dev)||!safeUrl(jwks,dev)||audience.isBlank())
                    throw new IllegalArgumentException("OIDC requires HTTPS issuer/JWKS and audience");
                tenants=Set.copyOf(Arrays.asList(env.getRequiredProperty("OPENVEYRA_OIDC_TENANTS").split(",",-1)));
                if(tenants.isEmpty()||tenants.size()>32||tenants.stream().anyMatch(t->!t.matches("[a-z0-9_-]{1,64}")))
                    throw new IllegalArgumentException("Configure 1–32 explicit tenant IDs");
                SimpleClientHttpRequestFactory requestFactory=new SimpleClientHttpRequestFactory();
                requestFactory.setConnectTimeout(2000);requestFactory.setReadTimeout(2000);
                NimbusJwtDecoder jwtDecoder=NimbusJwtDecoder.withJwkSetUri(jwks).restOperations(new RestTemplate(requestFactory)).build();
                OAuth2TokenValidator<Jwt> validator=jwt->jwt.getExpiresAt()!=null&&jwt.getAudience()!=null&&jwt.getAudience().contains(audience)
                    ?OAuth2TokenValidatorResult.success():OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
                jwtDecoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(issuer),validator));
                decoder=jwtDecoder;
            }
        }
        private static boolean safeUrl(String value,boolean dev){
            URI u=URI.create(value);
            if(u.getHost()==null||u.getRawUserInfo()!=null||u.getRawFragment()!=null||u.getRawQuery()!=null)return false;
            return "https".equals(u.getScheme())||(dev&&"http".equals(u.getScheme())&&"127.0.0.1".equals(u.getHost()));
        }
        private String authorizedTenant(String supplied,boolean write) {
            if(supplied==null||!supplied.startsWith("Bearer ")||supplied.length()>8192)return null;
            if(decoder==null){
                String expected=write?ingest:read;
                return MessageDigest.isEqual(("Bearer "+expected).getBytes(StandardCharsets.UTF_8),supplied.getBytes(StandardCharsets.UTF_8))?"local":null;
            }
            try {
                Jwt jwt=decoder.decode(supplied.substring(7));
                Object tenant=jwt.getClaims().get("tenant"),scope=jwt.getClaims().get("scope");
                String expected=write?"openveyra.ingest":"openveyra.read";
                if(!(tenant instanceof String id)||!tenants.contains(id)||!(scope instanceof String scopes)||!Arrays.asList(scopes.split(" +")).contains(expected))return null;
                return id;
            }catch(JwtException|IllegalArgumentException e){return null;}
        }
        @Override protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws IOException, ServletException {
            res.setHeader("Cache-Control","no-store");
            res.setHeader("X-Content-Type-Options","nosniff");
            res.setHeader("X-Frame-Options","DENY");
            res.setHeader("Referrer-Policy","no-referrer");
            res.setHeader("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
            String suffix=":"+req.getLocalPort(), host=req.getHeader("Host"), origin=req.getHeader("Origin");
            if(publicHost!=null){
                if(!req.isSecure()||!publicHost.equals(host)||(origin!=null&&!publicOrigin.equals(origin))){res.sendError(403);return;}
                res.setHeader("Strict-Transport-Security","max-age=31536000");
            } else {
                if (!("localhost"+suffix).equals(host) && !("127.0.0.1"+suffix).equals(host)) { res.sendError(403); return; }
                if (origin!=null && !origin.equals("http://localhost"+suffix) && !origin.equals("http://127.0.0.1"+suffix)) { res.sendError(403); return; }
            }
            if (req.getQueryString()!=null) { res.sendError(400); return; }
            String path=req.getRequestURI();
            if (path.startsWith("/api/")) {
                String tenant=authorizedTenant(req.getHeader("Authorization"),path.equals("/api/v1/metrics"));
                if(tenant==null){res.setHeader("WWW-Authenticate","Bearer");res.sendError(401);return;}
                req.setAttribute("openveyra.tenant",tenant);
            }
            chain.doFilter(req,res);
        }
    }
}

@Service
class PersistentFleet {
    private final JdbcTemplate db;
    PersistentFleet(JdbcTemplate db){this.db=db;}
    private static final long RETENTION=15*60_000L;
    @Transactional
    public boolean save(String tenant,Collector.Sample s) {
        // A transactional advisory lock makes capacity checks atomic across collector processes.
        db.execute("SELECT pg_advisory_xact_lock(73196021)");
        db.update("DELETE FROM telemetry_sample WHERE received_ms < ?",s.receivedAt()-RETENTION);
        UUID id=UUID.fromString(s.id());
        Integer existing=db.queryForObject("SELECT count(*) FROM telemetry_sample WHERE tenant_id=? AND instance_id=?",Integer.class,tenant,id);
        Long fleet=db.queryForObject("SELECT count(DISTINCT instance_id) FROM telemetry_sample WHERE tenant_id=?",Long.class,tenant);
        if(existing!=null && existing==0 && fleet!=null && fleet>=64)return false;
        db.update("INSERT INTO telemetry_sample(tenant_id,instance_id,received_ms,payload) VALUES (?,?,?,?)",tenant,id,s.receivedAt(),s.json());
        db.update("DELETE FROM telemetry_sample WHERE tenant_id=? AND instance_id=? AND seq IN (SELECT seq FROM telemetry_sample WHERE tenant_id=? AND instance_id=? ORDER BY seq DESC OFFSET 60)",tenant,id,tenant,id);
        audit(tenant,"INGEST","sample",id);
        return true;
    }
    @Transactional
    public String snapshot(String tenant) {
        db.execute("SELECT pg_advisory_xact_lock(73196021)");
        db.update("DELETE FROM telemetry_sample WHERE received_ms < ?",System.currentTimeMillis()-RETENTION);
        Map<UUID,List<String>> grouped=new LinkedHashMap<>();
        db.query("SELECT instance_id,payload FROM telemetry_sample WHERE tenant_id=? ORDER BY seq",(org.springframework.jdbc.core.RowCallbackHandler) rs->{
            grouped.computeIfAbsent(rs.getObject(1,UUID.class),k->new ArrayList<>()).add(rs.getString(2));
        },tenant);
        StringJoiner result=new StringJoiner(",","{\"instances\":[","]}");
        for(List<String> history:grouped.values())result.add("{\"latest\":"+history.get(history.size()-1)+",\"history\":["+String.join(",",history)+"]}");
        audit(tenant,"READ","inventory",null);
        return result.toString();
    }
    private void audit(String tenant,String role,String action,UUID id){
        db.update("INSERT INTO telemetry_audit(tenant_id,occurred_ms,role_name,action,instance_id) VALUES (?,?,?,?,?)",tenant,System.currentTimeMillis(),role,action,id);
        db.update("DELETE FROM telemetry_audit WHERE tenant_id=? AND seq IN (SELECT seq FROM telemetry_audit WHERE tenant_id=? ORDER BY seq DESC OFFSET 10000)",tenant,tenant);
    }
}

@RestController
class EnterpriseMetrics {
    private final PersistentFleet fleet;
    private long window;
    private int count;
    EnterpriseMetrics(PersistentFleet fleet){this.fleet=fleet;}
    private synchronized boolean permit(){long now=System.nanoTime()/1_000_000_000L;if(now!=window){window=now;count=0;}return ++count<=200;}
    @GetMapping("/health")
    public Map<String,String> health(){return Map.of("status","UP");}
    @PostMapping(path="/api/v1/metrics",consumes="application/json")
    public ResponseEntity<Void> ingest(HttpServletRequest request) throws IOException {
        if(!permit())return ResponseEntity.status(429).build();
        byte[] body=request.getInputStream().readNBytes(4097);
        if(body.length>4096)return ResponseEntity.status(413).build();
        try {
            Collector.Sample sample=Collector.parse(new String(body,StandardCharsets.UTF_8),System.currentTimeMillis());
            return fleet.save((String)request.getAttribute("openveyra.tenant"),sample)?ResponseEntity.noContent().build():ResponseEntity.status(429).build();
        } catch(IllegalArgumentException e){return ResponseEntity.badRequest().build();}
    }
    @GetMapping(path="/api/v1/instances",produces="application/json")
    public ResponseEntity<String> list(HttpServletRequest request){return ResponseEntity.ok(fleet.snapshot((String)request.getAttribute("openveyra.tenant")));}
}
