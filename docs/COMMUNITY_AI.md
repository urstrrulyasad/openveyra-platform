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
A local model server must already be running at its catalog loopback endpoint.
Model names are supplied by the operator. The command prompts for a separate
profile passphrase (12–4096 characters) with terminal echo disabled. An external
provider, if explicitly enabled, also prompts for its API key. Neither secret
is an argument, an environment variable, a Studio field, or a log entry. The
command refuses configuration and invocation without an interactive console.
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
`configuring` marker means an interrupted writer: preserve the directory and
resolve it locally only after confirming no writer is running. Back up the
encrypted profile and its master-key file together and keep the passphrase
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
exit 2. No runtime actions are executed by a model. This is operator-supplied
signal ordering, not automatic fleet diagnosis.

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
