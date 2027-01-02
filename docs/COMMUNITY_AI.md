# Optional local AI profiles — Community

OpenVeyra remains a complete Java installation without AI, a network, or a
model server. AI is optional, advisory-only, and never participates in the
application request path. The following advanced commands use the bundled
management JVM and server archive directly; they do not start Studio or require
a separately installed Java runtime.

```text
openveyra manage ai providers
openveyra manage ai configure ollama my-local-model
openveyra manage ai triage ollama heap_pressure,high_gc,deadlock
```

Use the installed version-specific CLI (for example `openveyra-21` on Linux).
Only a model-backed local triage request requires a running model server at
the catalog loopback endpoint.
Model names are supplied by the operator. The command prompts for a separate
profile passphrase (12–4096 characters) with terminal echo disabled. An external
provider, if explicitly enabled, also prompts for its API key. Neither secret
is an argument, an environment variable, a Studio field, or a log entry. The
command refuses configuration and invocation without an interactive console.
For first-time loopback profile setup, prefer the explicit create-only command:

    openveyra manage ai configure-new ollama LOCAL_MODEL_NAME

Replace LOCAL_MODEL_NAME with the exact independently selected local model
identifier in your terminal. This reserved placeholder is refused by the
create-only command. The command is restricted to loopback providers and
requires an entirely missing provider directory with no unresolved
publication marker. It rechecks after the interactive hidden prompts and
under the stable per-provider writer lock shared by cooperating configure,
restore and passphrase-change writers. Use the trusted OS user's private
profile directory with exclusive maintenance access. Exclude older tools
and manual or non-cooperating same-account filesystem changes. This
boundary protects existing directories and cooperating writers, not hostile
same-user or administrator code racing the final atomic directory move.
The encrypted key/vault pair is
created and authenticated in private staging before create-only publication.
An observed existing, empty or interrupted directory is refused; preserve it
and investigate or recover an intended backup. A refused or uncertain
operation should be followed by a new read-only status observation, not
an unconditional retry. No provider is contacted.
This does not qualify the model or establish server availability. The old
`configure` command remains an explicit update operation when the profile
already exists. Do not use it to bypass a create-only refusal.

To replace an API key or model, run configure with the existing passphrase.
To change only the profile passphrase, use the local terminal command
**openveyra manage ai change-passphrase ollama** (replace ollama with the
exact provider ID). Enter the current passphrase, then enter a different
12–4096 character passphrase twice. Existing provider credentials remain
encrypted; no provider is contacted. Stop concurrent profile edits first.
Retire old protected key copies securely: changing the wrapper neither
invalidates those copies nor rotates the underlying provider API key.

The encrypted, per-OS-user profiles live under
`user.home/.openveyra/ai/<provider>/`. A random AES-256 key is wrapped with
PBKDF2/AES-GCM and each profile field is sealed with scoped authenticated
encryption. File writes are owner-only and atomic; corrupt data, wrong
passphrases, and missing keys are not silently replaced. A stale
`configuring`, `master.key.creating` or publication marker means an interrupted
writer: preserve the directory and marker and investigate locally only after
confirming no writer is running. The key marker can represent interrupted
initialization or passphrase rewrap, even if both protected files exist. Back
up the encrypted profile and its master-key file together and keep the passphrase
separate. Loss of the passphrase cannot be recovered by OpenVeyra.

Banking Mode is on by default for this local command. Only local Ollama, LM
Studio, and llama.cpp endpoints are allowed in that mode. An operator who
explicitly sets `OPENVEYRA_BANKING_MODE=false` for the local CLI can enroll a
fixed catalog external provider, and must additionally pass
`--allow-external` for each triage request. External calls can incur charges.
Never do this on a restricted/air-gapped installation. Setting
`OPENVEYRA_AI_KILL_SWITCH=true` refuses all profile actions and calls.
These settings apply to this per-user process, not to Studio or its service
account; they do not modify service settings or override central policies.
A managed deployment must enforce its own OS-user and network permissions.
The command does not provide a centrally managed secret store or remote
credential provisioning. Its per-invocation Sentinel/audit state is not a
durable service-wide audit ledger.

Only allowlisted diagnostic signal names and temporary ordinal IDs are sent;
no application IDs, metrics, source, raw prompts, or tool schemas are sent.
The result must be a strict permutation of the supplied signals; invalid,
oversized, timed-out or refused responses use deterministic order and return
exit 2. The returned fallback order is still the original input order. The
CLI also prints a separately labeled fixed-priority offline review checklist,
with at most one item per known signal and no reply text or additional
provider invocation. For an otherwise authorized, locally authenticated
profile, an exhausted external attempt budget likewise returns exit 2 and
the offline checklist without a provider call. A valid
model reply does not print this fallback review. Kill-switch, Banking Mode,
missing external opt-in and profile authentication refusals remain refusals;
they do not invoke another provider or bypass local policy. Cancellation
returns no advisory or retry. The provider
response must be valid UTF-8 JSON (no alternate encoding or replacement of
malformed bytes), and both the wire codec and the gateway enforce an exact
JSON permutation schema. No runtime actions are executed by a model. This
is operator-supplied signal ordering, not automatic fleet diagnosis.

External AI transport restricts requests to the catalog or an explicitly enrolled resource host,
resolves DNS once, refuses nonpublic/mixed DNS answers, connects to the checked
address, and performs TLS certificate/hostname verification before sending
credentials. It does not accept redirects, proxies, arbitrary origins,
compressed responses or ambiguous framing. The full response is bounded to
64 KiB in ten seconds. Strict framing intentionally fails closed on unsupported
HTTP features. Provider/model compatibility and live response quality are not
certified. Same-user administrators and local model servers are outside
the filesystem/OS trust boundary. Do not use this feature as a network firewall
or as evidence of banking certification.


## Offline checks and signal review

For a deterministic review without a configured AI provider or network:

    openveyra manage ai offline heap_pressure,high_gc,deadlock

Supply one to nine distinct codes from the list shown by
**openveyra manage ai --help**. The fixed checklist orders deadlocks first,
then advisory review, latency, pools, CPU, threads, heap, GC and allocations.
It prints one observation to check for each selected signal. This is not
a measurement, severity score or model diagnosis. Only known codes are
accepted. This command never prompts, opens profiles, contacts a provider,
or records an attempt. It does not change the fallback order or exit
status of existing provider-backed triage.

To review the same deterministic result in Studio, save only the redacted CLI
stdout (keep stderr separate):

    openveyra manage ai offline heap_pressure,high_gc,deadlock --json

The **AI Providers → Local AI review → Review a redacted triage report** panel
imports a bounded 4 KiB UTF-8 JSON report. It shows the reported order and a
fixed checklist; the offline report preserves the CLI's distinct priority
order. You may compare the distinct codes with the current Studio selection;
this compares only code names, not telemetry, host, authorization or origin.
Supported triage paste events consume the clipboard without inserting raw text;
where only an input event is provided, the input is cleared immediately. Do not
paste prompts, terminal logs, credentials or other sensitive text.
The report is held in memory and cleared on replacement, explicit clear, tab
exit or disconnect. No profile, model, provider or terminal is accessed by
Studio.

An independently authorized provider-backed `manage ai triage` invocation
also accepts `--json` as its final option. Its stdout has precisely the same
four fields (`schemaVersion`, `kind`, `mode`, `orderedSignals`), distinguishing
`MODEL_ORDERED`, `PROVIDER_FALLBACK` and `BUDGET_DENIED`. The latter two
return exit 2 with the original selected input order; duplicates remain
separate observations, while the fixed checklist in Studio shows each code
once. When a fallback or budget denial report is selected, choose **Use
reported signals for offline command** to replace the Studio checkbox draft
with its distinct codes. Review the new fixed `manage ai offline ... --json`
command and independently run it in your terminal if authorized. The imported
report and repeated observations remain unchanged until explicitly replaced or
cleared. A new offline receipt is a separate deterministic observation, not a
successful model retry. The CLI kill switch still applies; do not retry a
provider because of an imported receipt.
`MODEL_ORDERED` returns exit 0 with model order, not a diagnosis. A
policy or profile authentication refusal, invalid input or cancellation
returns exit 2 without a report. This flag never changes external opt-in,
Banking Mode, the kill switch, attempt accounting or profile credentials.
Reports are unauthenticated and have no provider, model, host, profile,
raw reason, timestamp or measurement data. Do not infer permission to
retry or operate from an imported report. No provider action is available
in Studio.


To check a previously enrolled, encrypted profile from an interactive
terminal, without making a request:

    openveyra manage ai check ollama
    openveyra manage ai check azure-openai --host RESOURCE.openai.azure.com

For a resource-specific profile replace RESOURCE with your already enrolled
lowercase resource name. Enter the profile passphrase at the hidden prompt.
The CLI checks the encrypted fields, local configuration and endpoint/model
binding where applicable. It refuses an outstanding configuring marker.
It does not verify provider acceptance of an API key, DNS, connectivity or
model readiness. It does not initialize, repair or rewrite a profile, or
charge the local usage budget. Neither offline command accepts
**--allow-external**. Exit 0 means the local operation succeeded; exit 2
means refusal or invalid input.

Create a verified encrypted backup of the current profile without manually
copying unrelated or mismatched files:

    openveyra manage ai backup ollama --to /absolute/private/new-backup --json

Supply a new absolute directory outside the active profile tree, below an
existing private parent; it must not already exist. For resource-specific
providers append the same required `--host` before the optional `--json`.
Stop profile configuration and passphrase changes first. The CLI prompts
for the current passphrase, copies only the encrypted key and vault to
private staging, authenticates the exact copied pair and provider binding,
rechecks the original bytes and writer markers, and atomically publishes
the new backup directory. Wrong passphrase, corruption, changed source,
policy refusal, or existing destination fails closed. No active file or
marker is changed, no provider called and no usage attempt reserved.
Keep the passphrase separately. This is a point-in-time encrypted copy,
not protection against power loss or a hostile same-account writer.

With `--json`, the backup emits the same redacted successful BACKUP check
report described below. Studio displays the command template, never runs it,
and can review its output after selecting Backup.

For a separately retained backup, keep the original provider subdirectory
(with its matching encrypted `master.key` and `profile.vault`) in an
OS-user-controlled private backup root outside the live AI profile tree.
Before restoring anything, verify the idle backup from a terminal:

    openveyra manage ai check ollama --backup-root /absolute/private/backup

For resource-specific providers append `--host RESOURCE.openai.azure.com`
(or the original provider DNS hostname). On Windows supply the absolute
local backup path, quoting paths with spaces. The command accepts only a
separate root, requires an existing complete pair with protected files
and no configuring or key-creation marker, and prompts for the backup's
passphrase. It authenticates that pair, not the live profile; a live
interrupted marker is untouched. No restore, changes, network call,
or freshness/availability guarantee is provided. Use a stable backup
with no concurrent writer.

To restore a selected backup only when the entire active provider directory
is missing, use an interactive terminal in the original OS account:

    openveyra manage ai restore ollama --backup-root /absolute/private/backup --confirm-offline --json

Use the original resource `--host` after the confirmation flag and before
`--json` when required. Stop configuration and passphrase changes first.
The explicit confirmation flag authorizes only the create-only local
restore of the selected encrypted pair. The CLI refuses any existing
provider directory, even an empty, corrupt or partially configured one,
and refuses an unresolved publication marker. It never replaces or removes
such evidence: investigate and preserve it separately. An ABSENT status
alone is not permission to restore. A separate private backup is required.
Before publication, the CLI authenticates the exact copied pair and
endpoint binding in private staging, checks that source bytes and marker
state have not changed, and checks destination absence again under the
same per-provider OS writer lock used by configuration. Current
cooperating writers cannot create or replace that provider during
publication. The stable lock file is not profile data or a stale marker;
do not delete it. Older CLI versions, same-account manual filesystem
changes, and administrator actions must be excluded throughout. Nothing
is activated or invoked automatically. The backup remains unchanged; no
provider is contacted or usage attempt reserved. The optional redacted
success report has source ACTIVE, for Studio's Active verification review.
The restore does not validate live provider connectivity or credentials.

Append `--json` after all other check options for a redacted success report.
It contains only schema version, kind, catalog provider, source
(`ACTIVE` or `BACKUP`) and `LOCAL_VERIFIED` state. A refusal emits no
JSON report. In Studio's AI Providers tab, select the provider and source
to see the command template. Run it in an interactive terminal, substituting
the backup path and resource host locally only. After exit 0, save the JSON
output to a file and choose that file in Studio. Do not select vault or key
files. Studio accepts only a matching provider and source, rejects extra
fields, and clears its in-memory report when selection changes or disconnects.
The report is unauthenticated, not proof of current profile health or the
identity/freshness of a backup; it never grants permission to call a provider
or restore a profile.

Banking Mode permits offline signal review and local-provider checks only.
The AI kill switch refuses both commands. Studio → AI Providers can display
these commands using fixed selections, never run them. The collector's
catalog is not the CLI user's local profile inventory. Do not enter hosts,
credentials or sensitive data into Studio.

## Resource-specific providers

These three adapters require a lowercase DNS host on both enrollment and
use. The host is not a URL or secret. Choose a trusted, authorized endpoint
and a key dedicated to it. Do not use one provider’s API key with another.
The stored credential is bound to provider, HTTPS endpoint and model. To
change any of these values, enroll again with the key for that endpoint.
Configuration is local and makes no network request.

    openveyra manage ai configure azure-openai DEPLOYMENT --host RESOURCE.openai.azure.com
    openveyra manage ai triage azure-openai high_gc,heap_pressure --allow-external --host RESOURCE.openai.azure.com

Replace RESOURCE with the actual lowercase resource name and DEPLOYMENT with
the deployment name. Banking Mode must already be off for both commands;
external invocation is always separately opt-in. Do not enable external AI
on an air-gapped system. No credentials are accepted on the command line.

| Provider ID | Host | HTTPS interface |
|---|---|---|
| azure-openai | resource.openai.azure.com | [Azure OpenAI](https://learn.microsoft.com/en-us/rest/api/microsoft-foundry/azureopenai/chat) /openai/v1/chat/completions, api-key |
| aws-bedrock | bedrock-mantle.us-east-1.api.aws (choose supported region) | [Bedrock Mantle](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html) /v1/chat/completions, Bedrock API key as bearer, not AWS access keys or SigV4 |
| custom-openai-compatible | operator-selected public DNS name | /v1/chat/completions, bearer |

Only HTTPS on port 443 with the fixed paths above is accepted. No local
addresses, host overrides for fixed providers, extra headers, query strings
or redirects. The selected model must support non-streaming chat completions,
the requested output budget and text-only responses. Offline codec/profile
tests do not establish live access, billing terms or model output quality.

## Local CLI usage controls

    openveyra manage ai usage
    openveyra manage ai limit 10
    openveyra manage ai limit 0

The default ceiling is 20 **external triage attempts per UTC day** across
all providers for the current OS user. Set a whole number from 0 to 1,000,000.
Zero blocks external triage; it does not disable local models. Changing the
limit does not reset the day's counters, enable an external provider, override
Banking Mode, replace the kill switch or grant per-call consent.

An exclusive lock covers reservation, invocation and result recording. A
second process gets a busy response, not a queued call. A reservation counts
even if the API times out, returns invalid output, falls back or the client
exits unexpectedly. An interrupted attempt retains the RESERVED outcome.
No budget is spent on a refused or missing credential before triage.
A corrupt usage file or a clock earlier than the latest recorded event blocks
new attempts rather than silently resetting usage. Inspect local state before
recovery; rollback-resistant storage is not provided.

The private usage.state file in the per-user AI directory stores counters
and at most 64 events (time, catalog provider ID, result category and output
token ceiling or changed limit). It records no prompt, signal, model, host,
token value, account or response body. The per-call ceiling is **not** a
provider's actual usage or invoice. The OS account is trusted: this is a
cooperative guard for the local CLI, not an organization-wide cost cap,
immutable audit trail, or control over applications calling a provider directly.

### Review setup status in Studio

In AI Providers → Local AI review, choose the provider you intended to
configure. Run the displayed status command under the original OS account,
for example `openveyra manage ai status ollama --directory-state --json`. Select only the
redacted JSON output (UTF-8, at most 1 KiB), never the key or vault.
A denied or failed command is not evidence of a missing profile.

Studio requires a matching catalog provider and a known state. It displays
built-in advice rather than file guidance. The snapshot is unauthenticated:
if setup appears interrupted, wait for active configuration to finish and
retry locally before considering recovery. Studio never repairs files or
runs commands. Changing providers, clearing the selection, leaving the tab
or disconnecting discards the in-memory status, not the original file.

### Review a usage snapshot in Studio

Run **openveyra manage ai usage --json** in the profile owner's local
account. Save stdout as a new private UTF-8 JSON file only on exit 0.
In Studio, open AI Providers and select that file for local review.
Do not select a profile, key file or the raw usage.state ledger.

The report contains the UTC ledger day, external attempt limit, daily
external and local attempts, and counts of the last **up to 64 events**.
Recent outcomes can span several days and include both local and external
requests. A reserved event has an unknown result. A denied attempt or limit
change is an event, not a completed call. Lowering a limit below attempts
already made leaves zero remaining. Local attempts are a decimal string to
preserve large counts.

The export does not prompt, invoke a provider, reserve quota, or include
individual timestamps, names of providers, models or credentials. The
snapshot is not authenticated, live, or proof of billing, policy or
permission to call a provider. Treat usage totals as private information.

### Inspect a profile after interrupted setup

    openveyra manage ai status ollama
    openveyra manage ai status ollama --json
    openveyra manage ai status ollama --directory-state --json

Inspect one catalog provider under the current OS account. No terminal,
passphrase, resource host or network is needed. Status checks file metadata
only; it does not list credentials, read file contents, modify files or
remove a marker. The AI kill switch and Banking Mode still apply.

- `ABSENT`: neither file was found. The original report does not distinguish an empty existing provider directory from a wholly missing directory.
- `INCOMPLETE`: only one file was found. Preserve it and review a matching backup.
- `BUSY_OR_INTERRUPTED`: a configuration, key creation/rewrap or publication
  marker was observed. Wait for any writer to finish, then retry. If it persists,
  preserve the directory for local recovery. A marker alone cannot establish that a writer has stopped.
- `PRESENT_UNVERIFIED`: both files were found. Use `manage ai check` to
  authenticate the profile locally. Status cannot detect corrupt contents.

This is a point-in-time observation, not a lock. Exit 0 means the observation
succeeded, not that the profile is usable. JSON includes schemaVersion (1),
kind (openveyra-ai-status), provider, state and guidance. Branch on state,
not guidance. The opt-in `--directory-state --json` form emits kind
(openveyra-ai-directory-status) with the same fields and an additional
`directoryState`: `MISSING` for a wholly missing provider directory, or
`PRESENT` for an existing physical directory (not necessarily empty).
The original JSON shape remains unchanged. A missing directory with a
publication marker can still be BUSY_OR_INTERRUPTED. Only an ABSENT +
MISSING observation enables the Studio recovery command or guided handoff;
older ABSENT reports are inconclusive, and existing directories must be
preserved. Neither kind authenticates a snapshot or authorizes a restore.
Policy denial, invalid arguments, symbolic links encountered
during inspection and permission errors return 2, not an absence report.

## Developer check: offline ordering replay (OV-AI-002)

With JDK 17+ and a populated Maven cache, run from the source root:

```sh
mvn -o -B -pl ai-gateway -am -Dtest=OfflineTriageEvaluationTest -Dsurefire.failIfNoSpecifiedTests=false test
```

Require a successful build **and** three `OV-AI-002 synthetic` lines
(Ollama, llama.cpp and LM Studio). The reactor flag permits upstream modules
without this test to run. The test uses the Banking Mode gateway, local-only
Sentinel tokens and production request/response codecs. In-memory replies
replace HTTP. It opens no model connection and reads no user profile.

- `exactMappings=6/6`: all permutations of three temporary IDs must map
  back to the expected caller IDs, including the unchanged order.
- `repeatableFallbacks=10/10`: invented, repeated or omitted IDs, an extra
  claim, instruction text, a tool request, a truncated generation,
  non-UTF-8 input, malformed UTF-8 and control content each must return
  the original order with the same fallback result twice.
  Each replay must reach the decoder; preemptive policy denial cannot count.

This checks the contract, **not ranking accuracy**. Any valid permutation
can be poor advice. Three protocol fixtures are not three models. Real
qualification still requires at least two distinct, approved local model
builds with recorded digests and runtime settings. Use only synthetic
signals, predeclare expected priorities, and record exact-order matches,
unsupported replies, fallback outcomes, latency and peak memory separately.
Retain aggregate results, not credentials or raw responses. Do not count
timeouts or policy refusals as correct rankings.

### Compare retained local-model runs without contacting a provider

Use the installed management CLI in the account holding your **private
evaluation files**. The template and comparison commands do not open a profile, start a
model, or send data. The AI kill switch applies.

```sh
openveyra manage ai evaluation-template --json
openveyra manage ai compare-evaluations /private/left.json /private/right.json --json
```

1. Before testing, save the template separately for each approved local
   model in a private directory. Use new, regular UTF-8 files (32 KiB limit
   each), absolute paths without symbolic links, and no concurrent writers.
   Keep the three scenarios, their order and both run slots. The expected
   orders are fixed synthetic review priorities, not ground truth.
2. In each copy, enter the local catalog ID (`ollama`, `llama-cpp` or
   `lm-studio`) as `provider`. Record the lowercase SHA-256 hex digests of
   the model artifact, runtime binary and a reproducible, nonsecret settings
   manifest as `modelSha256`, `runtimeSha256` and `settingsSha256`. Never
   enter credentials, raw settings, model names, prompts or terminal logs.
   Use two distinct model digests. The command checks syntax and compares
   declarations, **not** the files behind them or the origin of receipts.
3. For each case, use two independently retained results for the exact
   comma-joined `input`, including repeated signals. For example the first
   case uses `high_gc,heap_pressure,deadlock,heap_pressure`. Replace each
   `UNTESTED` slot in `runs` with the redacted JSON **object** from the
   corresponding `manage ai triage ... --json` call, not a quoted string.
   Keep `PROVIDER_FALLBACK` receipts even though triage exits 2. Use
   `UNAVAILABLE` for an attempted run with no usable receipt. Never fill
   a second slot by copying the first. Offline-rule and budget-denial
   receipts are not local model runs.
4. Compare the two saved files. Exit 0 means the files were compared,
   even if every run is untested. Exit 2 means refusal or output error.
   Check `sameDeclaredProvider`, `sameDeclaredRuntime` and
   `sameDeclaredSettings` before attributing differences to models.

The left/right summaries show six slots each, in template order. Only a
valid model permutation contributes to `modelOrders`; `exactOrders` counts
the subset matching the expected sequence. The first case must preserve
both heap observations; the receipts do not distinguish their identities.
`identicalModelPairs` counts equal model orders, even if both are wrong.
`doubleFallbackPairs` counts pairs of original-order fallback receipts,
not correct rankings or proof of why fallback happened. A timeout, policy
refusal and unsupported response can produce the same receipt. Neither
independent execution nor accuracy, unsupported-output handling, latency,
memory or model safety is certified. Keep separate experimental evidence.

#### Compare repeat suites of the same declared model (optional)

The distinct-model comparison above remains required for the two-model
evaluation requirement. To review repeatability of a single **declared**
model across two separately retained suites (including before/after runtime
or settings changes), use the explicit opt-in command:

    openveyra manage ai compare-evaluations /private/left.json /private/right.json --same-model --json

Use the same lowercase declared model digest in both complete v1 templates.
The command refuses different digests or the same physical file, including
hard links. Two separate files can still be copies; never copy a run or
make up a receipt. Use this review only alongside independently retained
experimental evidence. Matching digest declarations do not verify a model
artifact or establish actual identity. Different declared provider/runtime/
settings make causal attribution unreliable. This command does not invoke,
authenticate or qualify any model.

The output preserves the existing redacted six-slot summary per side and
declared condition equality indicators. Its separate kind
`openveyra-ai-evaluation-repeat-comparison` adds `sameDeclaredModel: true`
and `pairedSlots`, three pairs in the original scenario/run order. The
latter compares corresponding slots only (not timestamps or synchronized
executions):

- IDENTICAL_MODEL_ORDER: both valid model receipts report exactly the same
  ordered signal codes, including multiplicity; both may be wrong.
- DIFFERENT_MODEL_ORDER: both report valid model orders but the sequences differ.
- LEFT_MODEL_ONLY or RIGHT_MODEL_ONLY: only that side reports a valid
  model order; neither a match nor a mismatch.
- BOTH_FALLBACK: both report original-order fallback, not valid rankings.
- NO_MODEL_ORDER: neither reports a valid model order and they are not both
  fallback; consult the retained side outcomes to distinguish unavailable,
  untested and fallback.

No declaration digests, model names, raw input, orders, credentials or
private paths are emitted. The original distinct-model comparison kind and
behavior remain unchanged. Both summaries use DECLARED_ONLY evidence; even
identical slot orders do not establish reproducibility, measured model accuracy,
performance, safety or qualification.

#### Review the comparison in Studio

After a successful `compare-evaluations ... --json` command, save only the
redacted summary output to a private UTF-8 JSON file. Connect to Studio as a
reader, open **AI Providers → Local AI review → Compare declared local AI
evaluations**, and select the comparison JSON (up to 4 KiB). Do not select
the template, profile, model or raw evaluations. The browser checks the
summary's format and consistency, not its provenance. For the optional same-model repeat summary,
it checks that each paired-slot classification is consistent with the
reported side outcomes, and that the aggregate within-file identical-pair
counts are feasible with the reported cross-file matches and mismatches.
It shows paired counts and slots without reconstructing hidden orders. It cannot verify
the underlying orders or independence of the runs. The three scenarios
and six slots per side appear in their original template order. Differences
in declared provider, runtime or settings make model-only attribution
unreliable. Provider fallback and unavailable receipt are separate statuses;
the cause of a fallback is not in this report. The browser makes no provider
request, stores no report and clears the selection on clear, tab change or
disconnect. Nothing is executed or authorized.

For the fixed v1 suite, choose a **Local evaluation CLI provider** in the
same panel. Only Ollama, llama.cpp and LM Studio are offered. The three
manual triage commands exactly preserve the template input sequence,
including the repeated heap signal in case 1. Run each one independently
twice in your authorized terminal; the browser cannot run commands or
receive profile credentials, endpoints, model IDs or settings. Do not
change local policy to permit a denied call. Retain only each redacted
receipt, or the appropriate unavailable/untested marker.

After comparing the two retained suites, the same local review also
accepts a single pasted comparison JSON stdout line (optionally ending in
a single newline). This avoids writing a third comparison file. The
browser consumes the clipboard without inserting the raw text where
supported; its fallback input clears immediately. Multiline logs,
templates and malformed reports are refused. Pasting a new comparison
invalidates any prior in-flight file read. Changing the local provider
changes only the command preview, not the provenance of an imported
comparison. Clear local AI selection, tab exit and disconnect reset
both the preview and comparison.

### Guided first-time local profile enrollment in Studio

Choose Ollama, llama.cpp or LM Studio under **AI Providers → Local AI
review → Guided first-time local profile enrollment**. A fresh-looking
detailed ABSENT + MISSING report is required to prepare the handoff.
These unauthenticated observations cannot prove the same account,
profile, directory or freshness. If you have an intended separate backup,
use the recovery guide instead of creating a new profile.

Choose **Prepare new local profile** to prepare a fixed create-only
terminal command, never to execute it from the browser. Recheck status
under the intended local OS account, exclude other writers and substitute
the exact selected local model identifier in the terminal. The browser
never accepts model IDs, hostnames, prompts, passphrases or profile files.
The CLI requires an interactive console and confirms the new profile
passphrase with echo disabled. It refuses existing or interrupted profile
directories. If a new conflicting status is imported, the guide withholds
the create command, and restore and passphrase-change handoffs stay separate.
All local policy, including the AI kill switch, still applies.

Use **Review fresh setup reports** after your independent terminal operation.
This clears the prior reports and selects ACTIVE verification. Import a new
detailed PRESENT_UNVERIFIED + PRESENT status and a successful local ACTIVE
check receipt. The browser reports only those observations, not that
enrollment occurred or that the correct model, account, identity or
passphrase was independently established. A new separate encrypted backup
is recommended after independently verifying the setup. Changing provider,
source, clearing the review, leaving the tab or disconnecting discards it.
No provider call, profile creation or data upload is available in the browser.

### Guided local profile passphrase change in Studio

For an existing loopback provider (Ollama, llama.cpp or LM Studio), use
**AI Providers → Local AI review → Guided local profile passphrase change**.
The initial handoff requires a detailed directory-status report of
PRESENT_UNVERIFIED + PRESENT and an ACTIVE local check. Older status
reports, missing or interrupted files and a BACKUP-only receipt are not
enough to prepare the guide.

After choosing **Prepare local passphrase change**, the guide discards the
initial observations and switches to BACKUP verification. Use the displayed
terminal commands independently: recheck status under the provider's original
OS account, create a new separate encrypted backup and independently check
that intended backup using the current passphrase. Import the new detailed
status and BACKUP verification. Only then does the guide display the fixed
`manage ai change-passphrase <provider>` command. These unauthenticated
observations cannot prove a common profile, backup, host, provider identity
or freshness. Verify the intended backup is recoverable and preserve its
passphrase separately. Stop all other profile writers, recheck the actual
active profile locally, and stop on any refusal or interrupted marker.

Run the passphrase-change command manually in the terminal, with the current
passphrase and a different new passphrase twice. The AI command requires
a complete idle profile and takes the same stable per-provider writer lock
as configuration and restore before prompting. A held writer lock or an
observed interruption marker refuses the operation; do not remove markers
or the stable lock file. Active profile authentication also refuses an
observed writer marker before and after loading the profile. The passphrase-
change operation rewraps the master key,
not the provider API key or underlying AES key, and does not authenticate
the complete vault or emit a JSON change receipt. No provider is contacted.
Keep old protected copies and their passphrases under the appropriate local
retention policy: the old copies may still be unlocked with the old
passphrase. Never remove evidence to bypass a refusal.

Choose **Review fresh post-change reports** to discard the prior observations
and switch to ACTIVE verification. Collect a new detailed status and a
new local ACTIVE check using the new passphrase in the terminal. Matching
reports only describe reported presence and local verification; they do not
prove a passphrase change occurred or which passphrase was used. Once
independently verified, create a new protected backup. Clearing the guide,
changing provider or source, or leaving/disconnecting resets the review.
The AI kill switch and local policy still apply. Studio never runs these
commands, receives passphrases, prompts for provider credentials, contacts
a model, or keeps the reports in browser storage.

### Guided recovery of a missing local profile in Studio

For Ollama, llama.cpp and LM Studio, select the provider in **Local AI
review**. Import the local directory-status report with ABSENT and MISSING
and an independent BACKUP
verification report, then choose **Prepare offline recovery handoff**.
The guide repeats the checked CLI steps; it does not activate a restore,
prove the intended backup or authorize a model call. Recheck both locally
in the same exclusive maintenance window and verify the entire provider
directory is missing before using the explicit create-only restore.
An existing provider directory without either profile file reports ABSENT
and PRESENT; neither it nor an older inconclusive report enables the
recovery command or guided handoff. The CLI still independently refuses
any existing provider directory. Never remove a directory or interrupted marker to
make this guide proceed.

After an independent terminal restore, choose **Review fresh
post-recovery reports**. The guide clears both prior observations and
selects the ACTIVE verification scope. Import a new status observation and
a new ACTIVE local check report. Interrupted/incomplete metadata or an
absence/active-verification conflict requires local investigation; a
present-status and local authentication pair only reports those two
observations. It cannot prove that restore occurred, the intended backup
was used or a model is available. Provider/source changes, clearing the
review or leaving/disconnecting discard the handoff. No profile files,
paths, passphrases, credentials or model output are accepted.
