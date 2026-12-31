# Offline Enterprise entitlement validation

The verifier checks Ed25519 signatures using an operator-configured trusted
public key, rejects revoked key IDs, and validates the signed validity window
(`issuedAt <= now < expiresAt`). License/customer/key identifiers and paid
capability names are bounded; capability names must be lower-case ASCII tokens
using letters, digits, dots, underscores or hyphens. Commas are not allowed.
Timestamps must be expressed at millisecond precision to match the existing
signed format. Each license must contain 1–64 capabilities.

Use `OfflineLicenseVerifier.allowsEntitlement(...)` for each paid feature, not
the general edition indicator. Unknown, absent, expired, malformed, tampered,
or revoked licenses deny paid capabilities. Standard Java execution, essential
security, and audit reads remain enabled. The in-memory license object copies
the capability set, so modifying the original input cannot grant more rights.

This is a verification primitive, **not** production license activation.
Studio remains Community-only until protected license installation,
customer-specific key provisioning, trusted clock/anti-rollback persistence,
revocation distribution, and authenticated authorization at every enterprise
operation are wired and qualified. No license expiry or verification failure
may gate ordinary JVM startup, essential protection or audit access.
