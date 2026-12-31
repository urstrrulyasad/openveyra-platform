# Explicit headless master-key protection

The security-core `HeadlessKeyFileProtector` implements `KeyProtector` for installations without a desktop keyring, including Linux servers. It is explicitly selected by trusted local administration code; it is not an automatic plaintext or weaker fallback for the Windows DPAPI or Linux Secret Service implementations.

Use a strong operator-managed passphrase supplied as a mutable character array from a trusted, non-echoing input or approved secret injection mechanism. Do not put the passphrase in command-line arguments, logs, source, environment variables, or a plaintext key file. The caller must clear its passphrase array after use.

```java
// Trusted local caller acquires and later clears passphrase[].
try (var protector = new HeadlessKeyFileProtector(keyFile, passphrase)) {
    SecretKey key = protector.unlock(); // fails closed if not provisioned
    LocalVault vault = new FileVaultStore(vaultFile).loadInto(key, auditLedger);
    // Use the existing Sentinel-mediated credential broker, not raw secret export.
} finally {
    java.util.Arrays.fill(passphrase, '\\0');
}
```

Only an explicit, authorized first-time provisioning step may call `unlockOrCreate(true)`. This generates an independent random 256-bit master key and protects it under a random salt and AES-256-GCM nonce. Format V1 has a fixed PBKDF2-HMAC-SHA256 work factor of 600,000, consistent with the [OWASP PBKDF2 work-factor guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2). The exact version header and parameters are authenticated, unknown formats and arbitrary work factors are rejected, and only the encrypted envelope is persisted with the existing private atomic file mechanism. The protector's stored passphrase array is cleared at close. JVM memory cannot be guaranteed erased.

Wrong passphrase, tampering, missing/unsafe file, or concurrent creation refusal never triggers replacement of an existing master key. A stale creation marker left by a terminated process requires local operator investigation; do not remove it during active initialization. Losing the passphrase/keyfile can make existing vault credentials unrecoverable. Keep protected recovery material separate.

The provider does not create a desktop Secret Service binding or unattended OS-keystore equivalent. It is not FIPS certified. Secure operator provisioning, passphrase rewrapping and recovery, gateway/Studio wiring and independent security qualification remain pending. The encrypted key file protects data at rest against access without the passphrase; it does not protect secrets from trusted-process compromise or an OS administrator who controls the running process.
