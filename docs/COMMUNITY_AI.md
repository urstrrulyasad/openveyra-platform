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
For rotation, run the same configure command with the existing passphrase.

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

External AI transport fixes the origin and path to the provider catalog,
resolves DNS once, refuses nonpublic/mixed DNS answers, connects to the checked
address, and performs TLS certificate/hostname verification before sending
credentials. It does not accept redirects, proxies, arbitrary origins,
compressed responses or ambiguous framing. The full response is bounded to
64 KiB in ten seconds. Strict framing intentionally fails closed on unsupported
HTTP features. Provider/model compatibility and live response quality are not
certified; resource-specific Azure OpenAI, Bedrock and custom origins are
not implemented. Same-user administrators and local model servers are outside
the filesystem/OS trust boundary. Do not use this feature as a network firewall
or as evidence of banking certification.
