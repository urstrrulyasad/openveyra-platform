# Sentinel and Flow authorization boundary

## Internal tokens only

`ScopedToken` is an immutable internal value created by trusted management
adapters, not a signed bearer token. Never bind it directly to JSON supplied by
an AI model, untrusted extension, HTTP request or worker. Do not load arbitrary
custom Java code into the management process. Untrusted code requires the
separate fail-closed OS sandbox and brokered capabilities.

Sentinel now binds a token ID to its original agent, capability set, expiry
and call budget. It rejects changed scope, reused nonces, expired or overly
long-lived tokens (maximum 24 hours), time rollback, revoked tokens,
quarantined agents and the emergency kill switch. Each authorized attempt
consumes a budget call. The fixed `authorizeStep` API derives a per-attempt
nonce while retaining the original parent identity and budget. Independent
cross-agent token delegation is deliberately denied until a trusted signed
issuer and verified lineage exist; old `delegate` calls fail closed.

## Local persistent state

When an administrator configures a persistent state file, Sentinel locks
a separate local lock file, reloads state, validates a strict bounded versioned
format with a SHA-256 checksum, and atomically replaces a flushed temporary
file before allowing a call. It persists nonces, budget counts and scope
hashes, trusted-clock high-water, revocation/quarantine and emergency stop.
Lock contention denies the call rather than permitting a duplicate. Malformed,
truncated, oversized, missing-after-observation or unwritable state fails
closed. In-memory mode has only process-local protection.

Use a protected administrator-controlled **local** state directory, never
one writable by an application or worker. The checksum detects accidental
corruption/truncation, not malicious administrator changes; it is not an
HSM signature or external monotonic anchor. Replicated state, directory
power-loss durability and multi-node coordination require separate
qualification. Version-1 nonce-only files cannot establish prior budget or
revocation history and are rejected. An operator must schedule an authorized
migration with old capabilities invalidated, existing state archived and
fresh trusted provisioning; there is no silent reset or automatic migration.

## Trusted orchestration

Flow supports bounded sequential trusted handler execution. Each retry,
including compensation, is independently authorized against the same parent
identity and budget. Revocation, expiry, kill switch and exhausted budget
prevent further calls, including compensation. A compensation is not
guaranteed to run; it is an explicitly registered, authorized action, and
failures/denials are audited. No raw action outputs or exception messages are
included in Flow results. In-flight duplicate requests cannot execute twice
within one engine, and a completed matching request is deduplicated. Failed
or mismatched requests with the same identity are denied rather than retried.
The idempotency admission table is bounded and process-local, not a durable
distributed scheduler.

A protected step in Community execution is denied even if an unsigned
legacy Approval record is provided. Trusted Enterprise adapters use
`executeApprovedSequential` with `ApprovalContext` containing the actual
`GovernanceApproval` gate, authenticated tenant, verified entitlement and
signed approvals. The Ed25519 maker/checker request binds the typed action,
target, flow identity, step identity, capability, exact canonical parameters
and expiry. Protected steps cannot have automatic retries or compensation;
a new approved action is required. The currently supported signed actions
are diagnostic capture and tuning **proposal** approval, not JVM mutation
or arbitrary writes. The signed gate is checked after Sentinel authorizes
the attempt and before the trusted action runs.

No production REST endpoint or Studio privileged execution is unlocked by
this change. Tenant/key provisioning, registered-handler access control,
trusted approval issuance, durable distributed workflow admission/audit and
real deployment qualification remain required.

## Test

Run `mvn -B clean verify` then `bash scripts/test-flow-security.sh`.
It exercises actual local replay state across independent instances and
restart, scope/budget and clock changes, revocation, quarantine, kill switch,
truncation, retry/compensation budgets, revoked parent, concurrent workflow
admission, unsigned approval rejection and signed flow-parameter binding.
