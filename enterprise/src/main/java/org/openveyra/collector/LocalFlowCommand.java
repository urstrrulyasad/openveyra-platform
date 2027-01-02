package org.openveyra.collector;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.openveyra.agents.CommunityDiagnostics;
import org.openveyra.flow.DiagnosticSchedule;
import org.openveyra.security.PrivateStateFile;

import java.io.IOException;
import java.io.PrintStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Local operator commands, never an API allowing telemetry readers to configure state. */
final class LocalFlowCommand {
    private static final int MAX_RESPONSE = 131_072;
    @FunctionalInterface interface SecretPrompt { char[] read(String label); }
    private LocalFlowCommand() {}

    static int main(String[] args) {
        var console = System.console();
        return run(args, Path.of(System.getProperty("user.home"), ".openveyra", "workflows", "schedules.state"),
                Clock.systemUTC(), console == null ? null : label -> console.readPassword("%s", label), System.out, System.err);
    }

    static int run(String[] args, Path path, Clock clock, SecretPrompt prompt, PrintStream out, PrintStream err) {
        char[] secret = null;
        try {
            if (args.length == 0 || args.length == 1 && args[0].equals("--help")) {
                out.println("openveyra manage flow list | create <name> <instance-uuid> <interval-min> <sequential|parallel> <agents> [<ATTENTION|INSUFFICIENT_DATA|ANY_FINDING|ALWAYS> <follow-up-agents>]");
                out.println("openveyra manage flow import|replace <name> <instance-uuid> <schedule.json>  (initially paused)");
                out.println("openveyra manage flow validate-agent <plan.json>");
                out.println("openveyra manage flow run-agent <plan.json> <instance-uuid> <loopback-port>");
                out.println("openveyra manage flow import-agent <name> <instance-uuid> <interval-min> <plan.json>  (initially paused)");
                out.println("openveyra manage flow export <name> <new-schedule.json>");
                out.println("openveyra manage flow pause|resume|remove <name>");
                out.println("openveyra manage flow rebind <paused-name> <expected-old-uuid> <new-uuid>  (stays paused)");
                out.println("openveyra manage flow tick|watch <loopback-port> (prompts for local collector read token)");
                return 0;
            }
            DiagnosticSchedule schedule = new DiagnosticSchedule(path, clock);
            switch (args[0]) {
                case "list" -> {
                    if (args.length != 1) throw new IllegalArgumentException();
                    for (var plan : schedule.list()) describe(out, plan);
                }
                case "validate-agent", "run-agent", "import-agent" -> {
                    boolean run = args[0].equals("run-agent");
                    boolean validate = args[0].equals("validate-agent");
                    if (args.length != (validate ? 2 : run ? 4 : 5)) throw new IllegalArgumentException();
                    var plan = CustomAgentPlan.read(Path.of(args[run || validate ? 1 : 4]));
                    out.printf("Plan: %s | %s | telemetry.read | %d/%d steps | up to 2 samples%n",
                            plan.name(), plan.mode(), plan.steps().size(), plan.maxSteps());
                    out.println("Diagnostics: " + String.join(",", plan.steps()));
                    if (validate) return 0;
                    UUID id = instance(args[2]);
                    if (!run) {
                        schedule.importPaused(args[1], id, plan.steps(), plan.mode(),
                                DiagnosticSchedule.Trigger.NEVER, List.of(), Integer.parseInt(args[3]));
                        out.println("Imported paused. Review with manage flow list before explicit resume.");
                        return 0;
                    }
                    int port = Integer.parseInt(args[3]);
                    if (port < 1 || port > 65535 || !Integer.toString(port).equals(args[3]))
                        throw new IllegalArgumentException();
                    if (prompt == null) {
                        err.println("An interactive terminal is required for the local read token.");
                        return 2;
                    }
                    out.printf("Target: %s on 127.0.0.1:%d%n", id, port);
                    secret = prompt.read("Local collector read token: ");
                    var batch = diagnose(port, secret, id, plan.steps(), plan.mode());
                    for (int i = 0; i < plan.steps().size(); i++)
                        out.printf("%s: %s%n", plan.steps().get(i), batch.statuses().get(i));
                }
                case "export" -> {
                    if (args.length != 3) throw new IllegalArgumentException();
                    var plan = schedule.list().stream().filter(p -> p.name().equals(args[1]))
                            .findFirst().orElseThrow(IllegalArgumentException::new);
                    ScheduleTemplate.export(plan, Path.of(args[2]));
                    out.println("Exported schedule template without identity or run state.");
                }
                case "import", "replace" -> {
                    if (args.length != 4) throw new IllegalArgumentException();
                    UUID id = instance(args[2]);
                    ScheduleTemplate template = ScheduleTemplate.read(Path.of(args[3]));
                    if (args[0].equals("replace")) {
                        schedule.replacePaused(args[1], id, template.steps(), template.mode(),
                                template.condition(), template.followUp(), template.minutes());
                        out.println("Replaced paused schedule. Review with manage flow list before explicit resume.");
                    } else {
                        template.savePaused(schedule, args[1], id);
                        out.println("Imported paused. Review with manage flow list before explicit resume.");
                    }
                }
                case "create" -> {
                    if (args.length != 6 && args.length != 8) throw new IllegalArgumentException();
                    UUID id = instance(args[2]);
                    var trigger = args.length == 6 ? DiagnosticSchedule.Trigger.NEVER : DiagnosticSchedule.Trigger.valueOf(args[6]);
                    if (args.length == 8 && trigger == DiagnosticSchedule.Trigger.NEVER) throw new IllegalArgumentException();
                    schedule.create(args[1], id, CommunityDiagnostics.parsePlan(args[5]), CommunityDiagnostics.parseMode(args[4]),
                            trigger, args.length == 6 ? List.of() : CommunityDiagnostics.parsePlan(args[7]), Integer.parseInt(args[3]));
                    out.println("Local read-only schedule created; no credentials saved and nothing executed.");
                }
                case "rebind" -> {
                    if (args.length != 4) throw new IllegalArgumentException();
                    UUID previous = instance(args[2]), next = instance(args[3]);
                    schedule.rebindPaused(args[1], previous, next);
                    out.printf("Changed %s from %s to %s. Still paused; verify the new JVM before explicit resume.%n",
                            args[1], previous, next);
                }
                case "pause", "resume", "remove" -> {
                    if (args.length != 2) throw new IllegalArgumentException();
                    if (args[0].equals("remove")) schedule.remove(args[1]);
                    else schedule.setPaused(args[1], args[0].equals("pause"));
                    out.println("Local schedule updated.");
                }
                case "tick", "watch" -> {
                    if (args.length != 2) throw new IllegalArgumentException();
                    int port = Integer.parseInt(args[1]);
                    if (port < 1 || port > 65535) throw new IllegalArgumentException();
                    if (prompt == null) {
                        err.println("An interactive terminal is required for the local read token.");
                        return 2;
                    }
                    secret = prompt.read("Local collector read token: ");
                    if (secret == null || !Collector.validToken(new String(secret))) throw new IllegalArgumentException();
                    final char[] token = secret;
                    DiagnosticSchedule.Runner runner = (id, agents, mode) -> diagnose(port, token, id, agents, mode);
                    boolean watch = args[0].equals("watch");
                    do {
                        try {
                            var result = schedule.tick(runner);
                            if (result.isPresent()) {
                                describe(out, result.get());
                                if (result.get().outcome() == DiagnosticSchedule.Outcome.FAILED) return 2;
                            } else if (!watch) out.println("No local schedule due.");
                        } catch (PrivateStateFile.Busy busy) {
                            if (!watch) throw busy;
                        }
                        // Bounded single worker. No retry storm, credential persistence or automatic startup.
                        if (watch) Thread.sleep(2000);
                    } while (watch);
                }
                default -> throw new IllegalArgumentException();
            }
            return 0;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return 2;
        } catch (Exception refused) {
            err.println("Local flow command refused. Check schedule, permissions, collector or concurrent execution.");
            return 2;
        } finally {
            if (secret != null) Arrays.fill(secret, '\0');
        }
    }

    private static UUID instance(String value) {
        UUID id = UUID.fromString(value);
        if (!id.toString().equals(value)) throw new IllegalArgumentException();
        return id;
    }

    private static void describe(PrintStream out, DiagnosticSchedule.Plan p) {
        out.printf("%s\t%s\t%s\t%s\t%dmin\t%s\t%s\t%s\t%s%n", p.name(), p.instanceId(),
                p.mode(), p.paused() ? "PAUSED" : "ACTIVE", p.intervalMinutes(), p.trigger(),
                Instant.ofEpochMilli(p.nextDueMs()), p.lastRunMs() == 0 ? "-" : Instant.ofEpochMilli(p.lastRunMs()),
                p.outcome());
        out.printf("  primary=%s follow-up=%s%n", String.join(",", p.primary()), String.join(",", p.followUp()));
    }

    static DiagnosticSchedule.Batch diagnose(int port, char[] token, UUID id, List<String> agents,
                                              CommunityDiagnostics.Mode mode) throws IOException {
        if (port < 1 || port > 65535 || token == null || !Collector.validToken(new String(token))
                || id == null || mode == null || !CommunityDiagnostics.parsePlan(String.join(",", agents)).equals(agents))
            throw new IllegalArgumentException("Invalid diagnostic request");
        // Fixed literal loopback, allowlisted agent IDs, numeric port and UUID only.
        // No redirects, DNS, system proxy, remote URL or query parameters.
        var url = URI.create("http://127.0.0.1:" + port + "/api/v1/platform/diagnostics/" + id + "/"
                + String.join(",", agents) + "/" + mode.name().toLowerCase(Locale.ROOT)).toURL();
        HttpURLConnection connection = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
        try {
            connection.setConnectTimeout(2000);
            connection.setReadTimeout(2000);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setRequestMethod("GET");
            connection.setRequestProperty("Authorization", "Bearer " + new String(token));
            connection.setRequestProperty("Accept", "application/json");
            if (connection.getResponseCode() != 200) throw new IOException("Diagnostic response refused");
            if (connection.getContentLengthLong() > MAX_RESPONSE) throw new IOException("Response too large");
            java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            try (var in = connection.getInputStream()) {
                byte[] buffer = new byte[4096];
                for (int n; (n = in.read(buffer)) != -1;) {
                    if (System.nanoTime() > deadline || bytes.size() + n > MAX_RESPONSE) throw new IOException("Response bound exceeded");
                    bytes.write(buffer, 0, n);
                }
            }
            JsonNode response = new ObjectMapper()
                    .enable(com.fasterxml.jackson.core.JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
                    .enable(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readTree(bytes.toByteArray());
            if (response == null || !id.toString().equals(response.path("instanceId").asText())
                    || !"tenant-telemetry".equals(response.path("source").asText())
                    || !response.path("advisoryOnly").isBoolean() || !response.path("advisoryOnly").booleanValue()
                    || !response.path("succeeded").isBoolean() || !response.path("succeeded").booleanValue()
                    || !response.path("auditIntegrityOk").isBoolean() || !response.path("auditIntegrityOk").booleanValue()
                    || !mode.name().toLowerCase(Locale.ROOT).equals(response.path("mode").asText()))
                throw new IOException("Diagnostic response incomplete");
            JsonNode reports = response.path("reports");
            if (!reports.isArray() || reports.size() != agents.size()) throw new IOException("Diagnostic report mismatch");
            List<CommunityDiagnostics.Status> statuses = new ArrayList<>();
            for (int i = 0; i < agents.size(); i++) {
                if (!agents.get(i).equals(reports.get(i).path("agentId").asText())) throw new IOException("Unexpected diagnostic agent");
                statuses.add(CommunityDiagnostics.Status.valueOf(reports.get(i).path("status").asText()));
            }
            return new DiagnosticSchedule.Batch(statuses);
        } finally { connection.disconnect(); }
    }
}
