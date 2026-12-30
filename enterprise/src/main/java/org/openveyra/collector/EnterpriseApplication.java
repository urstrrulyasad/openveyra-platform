package org.openveyra.collector;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

@SpringBootApplication
public class EnterpriseApplication {
    public static void main(String[] args) { SpringApplication.run(EnterpriseApplication.class,args); }

    @Bean
    AccessFilter accessFilter() {
        return new AccessFilter(System.getenv("OPENVEYRA_INGEST_TOKEN"), System.getenv("OPENVEYRA_READ_TOKEN"));
    }

    static final class AccessFilter extends OncePerRequestFilter {
        private final String ingest, read;
        AccessFilter(String ingest, String read) {
            if (!Collector.validToken(ingest) || !Collector.validToken(read) || ingest.equals(read))
                throw new IllegalArgumentException("Distinct, strong ingest and read tokens required");
            this.ingest=ingest; this.read=read;
        }
        @Override protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws IOException, ServletException {
            res.setHeader("Cache-Control","no-store");
            res.setHeader("X-Content-Type-Options","nosniff");
            res.setHeader("X-Frame-Options","DENY");
            res.setHeader("Referrer-Policy","no-referrer");
            res.setHeader("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
            String suffix=":"+req.getLocalPort(), host=req.getHeader("Host"), origin=req.getHeader("Origin");
            if (!("localhost"+suffix).equals(host) && !("127.0.0.1"+suffix).equals(host)) { res.sendError(403); return; }
            if (origin!=null && !origin.equals("http://localhost"+suffix) && !origin.equals("http://127.0.0.1"+suffix)) { res.sendError(403); return; }
            if (req.getQueryString()!=null) { res.sendError(400); return; }
            String path=req.getRequestURI();
            if (path.startsWith("/api/")) {
                String expected=path.equals("/api/v1/metrics")?ingest:read;
                String supplied=req.getHeader("Authorization");
                if(supplied==null || !MessageDigest.isEqual(("Bearer "+expected).getBytes(StandardCharsets.UTF_8),supplied.getBytes(StandardCharsets.UTF_8))) {
                    res.setHeader("WWW-Authenticate","Bearer");res.sendError(401);return;
                }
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
    public boolean save(Collector.Sample s) {
        // A transactional advisory lock makes capacity checks atomic across collector processes.
        db.execute("SELECT pg_advisory_xact_lock(73196021)");
        db.update("DELETE FROM telemetry_sample WHERE received_ms < ?",s.receivedAt()-RETENTION);
        UUID id=UUID.fromString(s.id());
        Integer existing=db.queryForObject("SELECT count(*) FROM telemetry_sample WHERE instance_id=?",Integer.class,id);
        Long fleet=db.queryForObject("SELECT count(DISTINCT instance_id) FROM telemetry_sample",Long.class);
        if(existing!=null && existing==0 && fleet!=null && fleet>=64)return false;
        db.update("INSERT INTO telemetry_sample(instance_id,received_ms,payload) VALUES (?,?,?)",id,s.receivedAt(),s.json());
        db.update("DELETE FROM telemetry_sample WHERE instance_id=? AND seq IN (SELECT seq FROM telemetry_sample WHERE instance_id=? ORDER BY seq DESC OFFSET 60)",id,id);
        audit("INGEST","sample",id);
        return true;
    }
    @Transactional
    public String snapshot() {
        db.execute("SELECT pg_advisory_xact_lock(73196021)");
        db.update("DELETE FROM telemetry_sample WHERE received_ms < ?",System.currentTimeMillis()-RETENTION);
        Map<UUID,List<String>> grouped=new LinkedHashMap<>();
        db.query("SELECT instance_id,payload FROM telemetry_sample ORDER BY seq",(org.springframework.jdbc.core.RowCallbackHandler) rs->{
            grouped.computeIfAbsent(rs.getObject(1,UUID.class),k->new ArrayList<>()).add(rs.getString(2));
        });
        StringJoiner result=new StringJoiner(",","{\"instances\":[","]}");
        for(List<String> history:grouped.values())result.add("{\"latest\":"+history.get(history.size()-1)+",\"history\":["+String.join(",",history)+"]}");
        audit("READ","inventory",null);
        return result.toString();
    }
    private void audit(String role,String action,UUID id){
        db.update("INSERT INTO telemetry_audit(occurred_ms,role_name,action,instance_id) VALUES (?,?,?,?)",System.currentTimeMillis(),role,action,id);
        db.update("DELETE FROM telemetry_audit WHERE seq IN (SELECT seq FROM telemetry_audit ORDER BY seq DESC OFFSET 10000)");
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
            return fleet.save(sample)?ResponseEntity.noContent().build():ResponseEntity.status(429).build();
        } catch(IllegalArgumentException e){return ResponseEntity.badRequest().build();}
    }
    @GetMapping(path="/api/v1/instances",produces="application/json")
    public ResponseEntity<String> list(){return ResponseEntity.ok(fleet.snapshot());}
}
