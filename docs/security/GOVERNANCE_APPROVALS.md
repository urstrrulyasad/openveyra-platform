# Enterprise governance: signed maker-checker primitive

The independent `GovernanceApproval` core implements single-use approvals for
three narrowly typed management operations: diagnostic requests, audit exports
and tuning proposal approval (not automatic JVM mutation). It is not a general
command executor and cannot approve financial transactions, shell execution,
permission changes, native actions or disabling security controls.

## Trust boundary

A trusted management adapter must authenticate the tenant, bind the exact
operation and target, serialize its validated parameters deterministically, and
call the gate before dispatch. The adapter must hold the approved immutable
parameter bytes through dispatch. The core accepts an exact signed
`governance` Enterprise entitlement through the existing offline verifier.
Missing, expired or invalid licenses deny this paid action only; ordinary JVM
execution, essential security and audit read remain free.

Provision separate trusted maker/checker Ed25519 public keys in an
administrator-controlled tenant-specific directory. Distinct principal IDs
and public keys are required. Each party signs the request bytes returned by
`Request.signingBytes(Role.MAKER/CHECKER)` using its own private key. The
versioned role-separated, length-prefixed format binds the request UUID,
tenant, both identities, operation enum, target, SHA-256 of exact bounded
parameters, issue timestamp and expiry. Maximum validity is 15 minutes.
Signatures, keys and actual parameters are not logged. Revoked identities,
wrong tenant/action/target/parameters, time mismatch and role confusion deny.
Only trusted callers may supply keys, clock, previous-clock high-water mark,
verified-license configuration and authenticated tenant context. Never accept
these from an AI response, extension or HTTP request body.

## Replay and deployment limitations

Use a pre-provisioned private local filesystem directory writable only by
the trusted management process; never expose it to application or custom agent
accounts. The gate creates one immutable replay marker per approved UUID using
atomic CREATE_NEW and a file flush. A consumed request cannot be retried, even
if dispatch fails. Use a new independently signed request for retry. Missing
storage or duplicate IDs fail closed. The directory has a conservative
10,000-entry admission limit and no automatic deletion. Retention and
provisioning require operator management; do not delete replay evidence to
force retries. This is not a distributed replay database, a crash-consensus
protocol, or protection against a privileged filesystem administrator.
Power-loss durability and shared-filesystem concurrency are not qualified.

The current Studio and REST controller do **not** expose this operation or
activate paid governance. Production needs authenticated adapters, protected
key provisioning, persistent clock/revocation and approval/audit storage,
transactional coordination with action execution, and independent adversarial
qualification. AD/LDAP/SAML, interactive SSO/MFA, ABAC/JIT/break-glass,
PostgreSQL RLS and SIEM export remain outstanding. Existing OIDC/TLS tenant
checks are not replaced.

## Verification

`mvn -B clean verify`, then `bash scripts/test-governance.sh` exercises
real Ed25519 issuance and two-party signatures, tenant/target/action/parameter
binding, Community denial, expiry/clock rollback, revoked identities, same-key
role rejection, swap/tamper detection, concurrent replay across independent
instances, restart replay, missing storage, and audit integrity.
