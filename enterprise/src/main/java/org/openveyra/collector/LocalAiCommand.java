package org.openveyra.collector;

import org.openveyra.ai.AiGateway;
import org.openveyra.ai.AiProfileStore;
import org.openveyra.ai.HttpAiTransport;
import org.openveyra.ai.ProviderCatalog;
import org.openveyra.ai.ResourceEndpoint;
import org.openveyra.security.AuditLedger;
import org.openveyra.security.SentinelEngine;
import org.openveyra.shield.ShieldEngine;

import java.io.PrintStream;
import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.time.Instant;
import java.util.*;

/** Optional interactive, OS-user-local CLI. It never starts the HTTP service or accepts arbitrary prompts. */
final class LocalAiCommand {
    // One fixed local playbook. No prompt, model, profile, or provider transport is needed.
    private record Step(String signal, String guidance) {}
    private static final List<Step> PLAYBOOK = List.of(
            new Step("deadlock", "Inspect blocked thread cycles and lock acquisition order first."),
            new Step("vulnerability_review", "Match exact dependency versions against a trusted offline advisory feed."),
            new Step("latency_regression", "Compare p99 and error rates with a matched known-good run."),
            new Step("pool_pressure", "Compare active connections, queue time and acquisition timeouts."),
            new Step("cpu_saturation", "Compare process CPU against its quota and the busiest thread groups."),
            new Step("thread_pressure", "Check thread counts, executor queues and blocked versus runnable states."),
            new Step("heap_pressure", "Compare post-collection live set with the heap limit and native memory budget."),
            new Step("high_gc", "Compare collection time deltas and pause logs, not just lifetime totals."),
            new Step("allocation_pressure", "Compare allocation rates by workload and object lifetime."));
    private static final Set<String> SIGNALS = PLAYBOOK.stream().map(Step::signal)
            .collect(java.util.stream.Collectors.toUnmodifiableSet());

    private static void offline(String input, boolean json, PrintStream out) throws java.io.IOException {
        if (input.length() > 256) throw new IllegalArgumentException("Invalid signals");
        var selected = Set.of(input.split(",", -1)); // duplicates are ambiguous
        if (selected.isEmpty() || !SIGNALS.containsAll(selected)) throw new IllegalArgumentException("Invalid signals");
        if (json) {
            out.println(triageReport(TriageMode.OFFLINE_RULES,
                    PLAYBOOK.stream().map(Step::signal).filter(selected::contains).toList()));
        } else {
            out.println("Mode: offline rules. Fixed review order, not a diagnosis. No provider contacted.");
            checklist(selected, out);
            out.println("Advisory only; no changes applied.");
        }
    }

    private enum TriageMode { OFFLINE_RULES, MODEL_ORDERED, PROVIDER_FALLBACK, BUDGET_DENIED }

    /** Redacted local handoff: no provider, model, raw reason, profile, metrics or credentials. */
    private static String triageReport(TriageMode mode, List<String> order) throws java.io.IOException {
        if (order.isEmpty() || order.size() > AiGateway.MAX_OBSERVATIONS || !SIGNALS.containsAll(order))
            throw new java.io.IOException("Invalid triage report");
        return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(Map.of(
                "schemaVersion", 1, "kind", "openveyra-ai-triage", "mode", mode.name(), "orderedSignals", order));
    }

    private static void checklist(Set<String> selected, PrintStream out) {
        for (Step step : PLAYBOOK) {
            if (selected.contains(step.signal())) out.println(step.signal() + ": " + step.guidance());
        }
    }

    /** Additional deterministic review, without another provider request or raw reply data. */
    private static void fallbackChecklist(List<AiGateway.Observation> observations, PrintStream out) {
        out.println("Offline review checklist: fixed local priority, not a model diagnosis. No additional provider contacted.");
        checklist(observations.stream().map(AiGateway.Observation::signal)
                .collect(java.util.stream.Collectors.toUnmodifiableSet()), out);
    }

    @FunctionalInterface interface SecretPrompt { char[] read(String label); }

    static int main(String[] args) {
        var terminal = System.console();
        return run(args, Path.of(System.getProperty("user.home"), ".openveyra", "ai"),
                terminal == null ? null : label -> terminal.readPassword("%s", label),
                System.getenv(), System.out, System.err);
    }

    static int run(String[] args, Path profiles, SecretPrompt prompt, Map<String, String> env,
                   PrintStream out, PrintStream err) {
        return run(args, profiles, prompt, env, out, err, HttpAiTransport::new);
    }

    // Package-local synthetic fixture seam; the installed CLI always uses the
    // fixed HttpAiTransport factory, never a caller-selected executable or URL.
    static int run(String[] args, Path profiles, SecretPrompt prompt, Map<String, String> env,
                   PrintStream out, PrintStream err,
                   java.util.function.Supplier<AiGateway.ProviderTransport> transport) {
        char[] passphrase = null, confirmation = null, apiKey = null;
        try {
            if (args.length == 0 || (args.length == 1 && "--help".equals(args[0]))) {
                out.println("openveyra manage ai usage [--json] | limit <external-attempts-per-UTC-day>");
                out.println("openveyra manage ai configure-new <loopback-provider> <model>   Create only a wholly missing profile");
                out.println("openveyra manage ai providers | configure <provider> <model> [--host <dns>] | triage <provider> <signal[,signal...]> [--allow-external] [--host <dns>] [--json]");
                out.println("openveyra manage ai offline <signal[,signal...]> [--json] | check <provider> [--backup-root <absolute-directory>] [--host <dns>] [--json]");
                out.println("Protected triage --json requires an interactive terminal. Copy only the redacted JSON result line to Studio; never copy credentials or terminal logs.");
                out.println("openveyra manage ai evaluation-template --json | compare-evaluations <absolute-left> <absolute-right> [--same-model] --json");
                out.println("Offline signals: " + PLAYBOOK.stream().map(Step::signal).toList());
                out.println("openveyra manage ai restore <provider> --backup-root <absolute-directory> --confirm-offline [--host <dns>] [--json]");
                out.println("openveyra manage ai backup <provider> --to <absolute-new-root> [--host <dns>] [--json]");
                out.println("openveyra manage ai change-passphrase <provider> | status <provider> [--json | --directory-state --json]");
                return 0;
            }
            boolean directoryState = args.length == 4 && "status".equals(args[0])
                    && "--directory-state".equals(args[2]) && "--json".equals(args[3]);
            boolean status = directoryState || "status".equals(args[0])
                    && (args.length == 2 || args.length == 3 && "--json".equals(args[2]));
            if (status || args.length == 2 && "change-passphrase".equals(args[0])) {
                var id = ProviderCatalog.get(args[1]).id();
                if (!"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_AI_KILL_SWITCH", "false"))
                        || !ProviderCatalog.get(id).localOnly()
                        && !"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_BANKING_MODE", "true"))) {
                    err.println("Profile operation blocked by local policy.");
                    return 2;
                }
                if (status) {
                    var store = new AiProfileStore(profiles);
                    var directoryReport = directoryState ? store.directoryStatus(id) : null;
                    var state = directoryReport == null ? store.status(id) : directoryReport.state();
                    String guidance = switch (state) {
                        case ABSENT -> directoryReport == null ? "No profile files found. Use manage ai configure for a new profile."
                                : directoryReport.directoryState() == AiProfileStore.DirectoryState.PRESENT
                                ? "The provider directory exists. Preserve it and investigate locally. Restore is refused."
                                : "The provider directory was reported missing. Recheck locally before considering recovery.";
                        case BUSY_OR_INTERRUPTED -> "Preserve the directory and marker. Check for a running writer before local recovery.";
                        case INCOMPLETE -> "Preserve the directory. Review a matching key and vault backup.";
                        case PRESENT_UNVERIFIED -> "Metadata only. Use manage ai check for local verification.";
                    };
                    if (directoryReport != null) {
                        out.println(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(Map.of(
                                "schemaVersion", 1, "kind", "openveyra-ai-directory-status", "provider", id,
                                "state", state.name(), "directoryState", directoryReport.directoryState().name(),
                                "guidance", guidance)));
                    } else if (args.length == 3) {
                        out.println(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(Map.of(
                                "schemaVersion", 1, "kind", "openveyra-ai-status", "provider", id,
                                "state", state.name(), "guidance", guidance)));
                    } else {
                        out.printf("%s: %s. %s%n", id, state, guidance);
                    }
                    return out.checkError() ? 2 : 0;
                }
                // The same stable per-provider lock serializes all cooperating
                // configuration, restore and AI passphrase writers. Refuse
                // incomplete/interrupted profiles before prompting or creating a lock.
                Path keyFile = profiles.resolve(id).resolve("master.key");
                if (prompt == null) return ChangePassphrase.run(keyFile,null,out,err);
                var store = new AiProfileStore(profiles);
                if (store.directoryStatus(id).state() != AiProfileStore.State.PRESENT_UNVERIFIED)
                    throw new SecurityException("Complete idle profile required");
                return AiProfileStore.writerLock(profiles,id).exclusive(session -> {
                    if (store.directoryStatus(id).state() != AiProfileStore.State.PRESENT_UNVERIFIED)
                        throw new SecurityException("Complete idle profile required");
                    return ChangePassphrase.run(keyFile,prompt::read,out,err);
                });
            }
            if (args.length == 1 && "providers".equals(args[0])) {
                for (var spec : ProviderCatalog.all().values())
                    out.printf("%s\t%s\t%s%n", spec.id(), spec.localOnly() ? "loopback" : "external",
                            ProviderCatalog.supportsFixedEndpoint(spec.id()) ? "adapter available (not live qualified)" : "requires --host (not live qualified)");
                return 0;
            }
            boolean disabled = !"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_AI_KILL_SWITCH", "false"));
            if ((args.length == 2 || args.length == 3 && "--json".equals(args[2])) && "offline".equals(args[0])) {
                if (disabled) {
                    err.println("Offline review blocked by local policy.");
                    return 2;
                }
                offline(args[1], args.length == 3, out);
                return out.checkError() ? 2 : 0;
            }
            if ("evaluation-template".equals(args[0]) || "compare-evaluations".equals(args[0])) {
                if (disabled) {
                    err.println("Offline review blocked by local policy.");
                    return 2;
                }
                try {
                    out.println(LocalAiEvaluation.review(args));
                    return out.checkError() ? 2 : 0;
                } catch (Exception refused) {
                    err.println("Evaluation refused. Use complete v1 templates with distinct declared model digests, or --same-model for equal declared model digests in separate files.");
                    return 2;
                }
            }
            var usage = new LocalAiUsage(profiles, java.time.Clock.systemUTC());
            if (args.length == 2 && "usage".equals(args[0]) && "--json".equals(args[1])) {
                // Read one consistent snapshot. Do not open a profile, contact a provider
                // or include individual events, endpoints, timestamps or credentials.
                out.println(usageJson(usage.status()));
                return out.checkError() ? 2 : 0;
            }
            if (args.length == 1 && "usage".equals(args[0]) || args.length == 2 && "limit".equals(args[0])) {
                if (args.length == 2 && !args[1].matches("0|[1-9][0-9]{0,6}")) throw new IllegalArgumentException();
                var counts = args.length == 1 ? usage.status() : usage.setLimit(Integer.parseInt(args[1]));
                out.printf("UTC date: %s; external attempts: %d/%d; local attempts: %d%n",
                        counts.day(), counts.externalCalls(), counts.limit(), counts.localCalls());
                out.println("Recent activity (UTC, provider, outcome, output ceiling or new limit; not billed usage):");
                for (var row : counts.recent()) out.printf("%s %s %s %d%n",
                        Instant.ofEpochMilli(row.at()), row.provider(), row.outcome(), row.amount());
                return 0;
            }
            boolean reportJson = ("check".equals(args[0]) || "backup".equals(args[0]) || "restore".equals(args[0]) || "triage".equals(args[0])) && args.length >= 3 && "--json".equals(args[args.length-1]);
            if (reportJson) args = Arrays.copyOf(args, args.length-1);
            String host = null;
            if (args.length >= 4 && "--host".equals(args[args.length-2])) {
                host = args[args.length-1];
                args = Arrays.copyOf(args, args.length-2);
            }
            boolean configure = args.length == 3 && "configure".equals(args[0]);
            boolean configureNew = args.length == 3 && "configure-new".equals(args[0]) && host == null;
            boolean triage = (args.length == 3 || args.length == 4 && "--allow-external".equals(args[3]))
                    && "triage".equals(args[0]);
            boolean backupCheck = args.length == 4 && "check".equals(args[0]) && "--backup-root".equals(args[2]);
            boolean check = args.length == 2 && "check".equals(args[0]) || backupCheck;
            boolean backup = args.length == 4 && "backup".equals(args[0]) && "--to".equals(args[2]);
            boolean restore = args.length == 5 && "restore".equals(args[0]) && "--backup-root".equals(args[2])
                    && "--confirm-offline".equals(args[4]);
            if (!configure && !configureNew && !triage && !check && !backup && !restore) throw new IllegalArgumentException("Invalid command");
            String provider = args[1];
            var spec = ProviderCatalog.get(provider);
            AiProfileStore.config(provider, "validate", host);
            boolean banking = !"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_BANKING_MODE", "true"));
            if (disabled || !spec.localOnly() && (banking || triage && args.length != 4)) {
                err.println("AI blocked by local policy. External invocation requires explicit opt-in and Banking Mode off.");
                return 2;
            }
            List<AiGateway.Observation> observations = new ArrayList<>();
            if (configureNew) {
                AiProfileEnrollment.validate(profiles,provider,args[2]);
            } else if (configure) {
                AiProfileStore.config(provider, args[2], host);
            } else if (triage) {
                if (args[2].length() > 4096) throw new IllegalArgumentException("Invalid signals");
                String[] signals = args[2].split(",", -1);
                if (signals.length > AiGateway.MAX_OBSERVATIONS) throw new IllegalArgumentException("Too many signals");
                for (String signal : signals) {
                    if (!SIGNALS.contains(signal)) throw new IllegalArgumentException("Unapproved signal");
                    observations.add(new AiGateway.Observation(observations.size() + 1, signal, Map.of()));
                }
            }
            Path backupDestination = backup ? Path.of(args[3]) : null;
            if (backup) AiProfileBackup.validate(profiles,provider,backupDestination);
            Path restoreSource = restore ? Path.of(args[3]) : null;
            if (restore) AiProfileRestore.validate(profiles,provider,restoreSource);
            var store = backupCheck
                    ? backupStore(profiles, Path.of(args[3]), provider)
                    : new AiProfileStore(profiles);
            if (prompt == null) {
                err.println("An interactive terminal is required for hidden credential input.");
                return 2;
            }
            passphrase = prompt.read("Profile passphrase (12+ characters): ");
            if (passphrase == null || passphrase.length < 12 || passphrase.length > 4096) return 2;
            var audit = new AuditLedger();
            if (configure || configureNew) {
                confirmation = prompt.read("Confirm profile passphrase: ");
                if (!Arrays.equals(passphrase, confirmation)) return 2;
                if (!spec.localOnly()) apiKey = prompt.read("Provider API key: ");
                if (configureNew) {
                    AiProfileEnrollment.create(profiles,provider,args[2],passphrase,audit);
                    out.println("New encrypted local AI profile created. No provider call made.");
                    return out.checkError() ? 2 : 0;
                }
                store.configure(provider, args[2], host, passphrase, apiKey, audit);
                out.println("Encrypted local AI profile saved. No provider call made.");
                return 0;
            }
            if (backup) {
                AiProfileBackup.create(profiles,provider,host,backupDestination,passphrase,audit);
                if (reportJson) out.println(checkReport(spec.id(),true));
                else out.println("New encrypted profile backup verified and saved. Active profile unchanged; no provider contacted.");
                return out.checkError() ? 2 : 0;
            }
            if (restore) {
                AiProfileRestore.restore(profiles,provider,host,restoreSource,passphrase,audit);
                if (reportJson) out.println(checkReport(spec.id(),false));
                else out.println("Missing encrypted profile restored. No provider contacted or model invoked.");
                return out.checkError() ? 2 : 0;
            }
            var profile = store.unlock(provider, host, passphrase, audit);
            if (check) {
                if (backupCheck) {
                    AiProfileBackup.validateSource(profiles, Path.of(args[3]), provider);
                }
                if (reportJson) {
                    // Report only a successful local authentication; no private profile, path,
                    // host, model, timestamps or credentials. Denials produce no report.
                    out.println(checkReport(spec.id(),backupCheck));
                    return out.checkError() ? 2 : 0;
                }
                if (backupCheck) out.println("Selected encrypted backup verified. Nothing restored or activated.");
                out.println("Encrypted profile and provider binding verified locally. No provider contacted.");
                out.println("Connectivity, credential validity and model availability were not tested.");
                return 0;
            }
            var now = Instant.now();
            var capability = spec.localOnly() ? SentinelEngine.Capability.INVOKE_LOCAL_AI : SentinelEngine.Capability.INVOKE_EXTERNAL_AI;
            var token = new SentinelEngine.ScopedToken(UUID.randomUUID().toString(), "local-ai-cli",
                    Set.of(capability), now.plusSeconds(30), UUID.randomUUID().toString(), 1);
            var policy = new ShieldEngine.ShieldPolicy(ShieldEngine.Mode.PROTECT, Set.of(), Set.of(),
                    Set.of(profile.config().endpoint().getHost()), Set.of(), profiles, false, false, 1);
            var gateway = new AiGateway(new SentinelEngine(audit, banking), profile.vault(),
                    new ShieldEngine(policy), audit, banking);
            AiGateway.TriageResult result;
            try {
                if (Thread.currentThread().isInterrupted()) throw new java.util.concurrent.CancellationException();
                result = usage.invoke(provider, profile.config().maxTokensPerCall(), () -> {
                    // A cancelled caller must not construct a new transport or issue another request.
                    if (Thread.currentThread().isInterrupted()) throw new java.util.concurrent.CancellationException();
                    return gateway.triage(token, profile.config(), observations, transport.get(), now);
                });
            } catch (LocalAiUsage.Exhausted exhausted) {
                if (Thread.currentThread().isInterrupted()) throw new java.util.concurrent.CancellationException();
                err.println("External AI daily attempt limit reached. No call made. See manage ai usage.");
                if (reportJson) out.println(triageReport(TriageMode.BUDGET_DENIED,
                        observations.stream().map(AiGateway.Observation::signal).toList()));
                else {
                    fallbackChecklist(observations, out);
                    out.println("Advisory only; no changes applied.");
                }
                return 2;
            }
            if (Thread.currentThread().isInterrupted()) throw new java.util.concurrent.CancellationException();
            var order = result.orderedIds().stream().map(id -> observations.get(id - 1).signal()).toList();
            if (reportJson) {
                if (!result.usedFallback() && !"ai-ordered".equals(result.mode()))
                    throw new IllegalStateException("Unexpected triage report mode");
                out.println(triageReport(result.usedFallback() ? TriageMode.PROVIDER_FALLBACK : TriageMode.MODEL_ORDERED, order));
            } else {
                out.println("Mode: " + result.mode());
                out.println("Order: " + order);
                out.println("Reason: " + result.reason());
                if (result.usedFallback()) fallbackChecklist(observations, out);
                out.println("Advisory only; no changes applied.");
            }
            return result.usedFallback() || out.checkError() ? 2 : 0;
        } catch (java.util.concurrent.CancellationException cancelled) {
            err.println("AI triage interrupted. No advisory returned.");
            return 2;
        } catch (org.openveyra.security.PrivateStateFile.Busy e) {
            err.println("Local AI state is busy. No concurrent call made.");
            return 2;
        } catch (Exception e) {
            // Provider errors and invalid configuration may contain credentials; never echo them.
            err.println("AI profile or command refused. Check provider, model, passphrase, permissions and local policy.");
            return 2;
        } finally {
            for (char[] secret : new char[][]{passphrase, confirmation, apiKey})
                if (secret != null) Arrays.fill(secret, '\0');
        }
    }

    private static AiProfileStore backupStore(Path profiles, Path root, String provider) throws Exception {
        AiProfileBackup.validateSource(profiles, root, provider);
        return new AiProfileStore(root);
    }

    private static String checkReport(String provider, boolean backup) throws java.io.IOException {
        return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(Map.of(
                "schemaVersion", 1, "kind", "openveyra-ai-check", "provider", provider,
                "source", backup ? "BACKUP" : "ACTIVE", "state", "LOCAL_VERIFIED"));
    }

    static String usageJson(LocalAiUsage.Usage usage) throws java.io.IOException {
        var counts = new EnumMap<LocalAiUsage.Outcome,Integer>(LocalAiUsage.Outcome.class);
        for (var event : usage.recent()) counts.merge(event.outcome(), 1, Integer::sum);
        // Explicit allowlist rather than serializing the private usage record.
        var report = new LinkedHashMap<String,Object>();
        report.put("schemaVersion", 1);
        report.put("kind", "openveyra-ai-usage");
        report.put("utcDate", usage.day().toString());
        report.put("externalLimit", usage.limit());
        report.put("externalAttempts", usage.externalCalls());
        report.put("localAttempts", Long.toString(usage.localCalls())); // Preserve integers beyond JS precision.
        report.put("recentCompleted", counts.getOrDefault(LocalAiUsage.Outcome.COMPLETED, 0));
        report.put("recentFallback", counts.getOrDefault(LocalAiUsage.Outcome.FALLBACK, 0));
        report.put("recentReserved", counts.getOrDefault(LocalAiUsage.Outcome.RESERVED, 0));
        report.put("recentDenied", counts.getOrDefault(LocalAiUsage.Outcome.DENIED, 0));
        report.put("recentLimitChanges", counts.getOrDefault(LocalAiUsage.Outcome.LIMIT_CHANGED, 0));
        return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(report);
    }
}
