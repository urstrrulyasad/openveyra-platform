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
import java.time.Instant;
import java.util.*;

/** Optional interactive, OS-user-local CLI. It never starts the HTTP service or accepts arbitrary prompts. */
final class LocalAiCommand {
    private static final Set<String> SIGNALS = Set.of("heap_pressure", "deadlock", "thread_pressure",
            "cpu_saturation", "high_gc", "allocation_pressure", "latency_regression", "pool_pressure", "vulnerability_review");

    @FunctionalInterface interface SecretPrompt { char[] read(String label); }

    static int main(String[] args) {
        var terminal = System.console();
        return run(args, Path.of(System.getProperty("user.home"), ".openveyra", "ai"),
                terminal == null ? null : label -> terminal.readPassword("%s", label),
                System.getenv(), System.out, System.err);
    }

    static int run(String[] args, Path profiles, SecretPrompt prompt, Map<String, String> env,
                   PrintStream out, PrintStream err) {
        char[] passphrase = null, confirmation = null, apiKey = null;
        try {
            if (args.length == 0 || (args.length == 1 && "--help".equals(args[0]))) {
                out.println("openveyra manage ai usage | limit <external-attempts-per-UTC-day>");
                out.println("openveyra manage ai providers | configure <provider> <model> [--host <dns>] | triage <provider> <signal[,signal...]> [--allow-external] [--host <dns>]");
                out.println("openveyra manage ai change-passphrase <provider>");
                return 0;
            }
            if (args.length == 2 && "change-passphrase".equals(args[0])) {
                var id = ProviderCatalog.get(args[1]).id();
                if (!"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_AI_KILL_SWITCH", "false"))
                        || !ProviderCatalog.get(id).localOnly()
                        && !"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_BANKING_MODE", "true"))) {
                    err.println("Profile operation blocked by local policy.");
                    return 2;
                }
                return ChangePassphrase.run(profiles.resolve(id).resolve("master.key"),
                        prompt == null ? null : prompt::read, out, err);
            }
            if (args.length == 1 && "providers".equals(args[0])) {
                for (var spec : ProviderCatalog.all().values())
                    out.printf("%s\t%s\t%s%n", spec.id(), spec.localOnly() ? "loopback" : "external",
                            ProviderCatalog.supportsFixedEndpoint(spec.id()) ? "adapter available (not live qualified)" : "requires --host (not live qualified)");
                return 0;
            }
            var usage = new LocalAiUsage(profiles, java.time.Clock.systemUTC());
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
            String host = null;
            if (args.length >= 5 && "--host".equals(args[args.length-2])) {
                host = args[args.length-1];
                args = Arrays.copyOf(args, args.length-2);
            }
            boolean configure = args.length == 3 && "configure".equals(args[0]);
            boolean triage = (args.length == 3 || args.length == 4 && "--allow-external".equals(args[3]))
                    && "triage".equals(args[0]);
            if (!configure && !triage) throw new IllegalArgumentException("Invalid command");
            String provider = args[1];
            var spec = ProviderCatalog.get(provider);
            AiProfileStore.config(provider, "validate", host);
            boolean banking = !"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_BANKING_MODE", "true"));
            boolean disabled = !"false".equalsIgnoreCase(env.getOrDefault("OPENVEYRA_AI_KILL_SWITCH", "false"));
            if (disabled || !spec.localOnly() && (banking || triage && args.length != 4)) {
                err.println("AI blocked by local policy. External invocation requires explicit opt-in and Banking Mode off.");
                return 2;
            }
            List<AiGateway.Observation> observations = new ArrayList<>();
            if (configure) {
                AiProfileStore.config(provider, args[2], host);
            } else {
                if (args[2].length() > 4096) throw new IllegalArgumentException("Invalid signals");
                String[] signals = args[2].split(",", -1);
                if (signals.length > AiGateway.MAX_OBSERVATIONS) throw new IllegalArgumentException("Too many signals");
                for (String signal : signals) {
                    if (!SIGNALS.contains(signal)) throw new IllegalArgumentException("Unapproved signal");
                    observations.add(new AiGateway.Observation(observations.size() + 1, signal, Map.of()));
                }
            }
            if (prompt == null) {
                err.println("An interactive terminal is required for hidden credential input.");
                return 2;
            }
            passphrase = prompt.read("Profile passphrase (12+ characters): ");
            if (passphrase == null || passphrase.length < 12 || passphrase.length > 4096) return 2;
            var store = new AiProfileStore(profiles);
            var audit = new AuditLedger();
            if (configure) {
                confirmation = prompt.read("Confirm profile passphrase: ");
                if (!Arrays.equals(passphrase, confirmation)) return 2;
                if (!spec.localOnly()) apiKey = prompt.read("Provider API key: ");
                store.configure(provider, args[2], host, passphrase, apiKey, audit);
                out.println("Encrypted local AI profile saved. No provider call made.");
                return 0;
            }
            var profile = store.unlock(provider, host, passphrase, audit);
            var now = Instant.now();
            var capability = spec.localOnly() ? SentinelEngine.Capability.INVOKE_LOCAL_AI : SentinelEngine.Capability.INVOKE_EXTERNAL_AI;
            var token = new SentinelEngine.ScopedToken(UUID.randomUUID().toString(), "local-ai-cli",
                    Set.of(capability), now.plusSeconds(30), UUID.randomUUID().toString(), 1);
            var policy = new ShieldEngine.ShieldPolicy(ShieldEngine.Mode.PROTECT, Set.of(), Set.of(),
                    Set.of(profile.config().endpoint().getHost()), Set.of(), profiles, false, false, 1);
            var gateway = new AiGateway(new SentinelEngine(audit, banking), profile.vault(),
                    new ShieldEngine(policy), audit, banking);
            var result = usage.invoke(provider, profile.config().maxTokensPerCall(),
                    () -> gateway.triage(token, profile.config(), observations, new HttpAiTransport(), now));
            out.println("Mode: " + result.mode());
            out.println("Order: " + result.orderedIds().stream().map(id -> observations.get(id - 1).signal()).toList());
            out.println("Reason: " + result.reason());
            out.println("Advisory only; no changes applied.");
            return result.usedFallback() ? 2 : 0;
        } catch (LocalAiUsage.Exhausted e) {
            err.println("External AI daily attempt limit reached. No call made. See manage ai usage.");
            return 2;
        } catch (org.openveyra.security.PrivateStateFile.Busy e) {
            err.println("AI ledger is busy. No concurrent call made.");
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
}
