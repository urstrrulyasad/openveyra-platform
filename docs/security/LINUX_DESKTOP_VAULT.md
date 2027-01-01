# Linux desktop vault: explicit Secret Service binding

The Community security-core SPI can unlock a **pre-provisioned OpenVeyra
vault** through the local desktop Secret Service. This is a Java library
integration for a trusted local management process. It does not enable remote
key access, expose key material through Studio, or change the default server,
headless AI profile or recovery key provider.

Use an independently managed high-entropy 32-byte vault key and a unique,
non-secret random vault UUID. In your approved desktop provisioning process,
create one private Secret Service item containing the standard padded
Base64 encoding of those bytes (44 ASCII characters, no whitespace). Use
these exact, non-secret lookup attributes:

| Attribute | Value |
| --- | --- |
| application | org.openveyra.vault |
| purpose | master-key-v1 |
| vault-id | canonical lowercase UUID for this vault |

Never use a password as the key. Keep a protected recovery copy independent
of the desktop. Set the expected fingerprint to the 64 lowercase hex digits
of SHA-256 of the **raw key bytes** in trusted local configuration, independent
of the keyring item. Do not accept it from an untrusted application, agent
or the encrypted vault file. Do not put secrets into process arguments,
environment variables, labels, attributes, log messages or shell history.

    var protector = new KeyProtector.LinuxSecretServiceKeyProtector(vaultId, expectedSha256);
    var vault = new FileVaultStore(existingPrivateVaultPath).loadInto(protector.unlock(), audit);

This does not convert a vault protected by another key. An incorrect key
or corrupt vault is an error, not a request to initialize a new vault.
The older boolean constructor remains source-compatible but cannot select
a trusted item, even with true.

## Requirements and limits

- Non-root Linux desktop session with a private, user-owned 0700 runtime
  directory and the user's socket at /run/user/UID/bus. A trusted system
  installation of [libsecret's secret-tool](https://manpages.debian.org/trixie/libsecret-tools/secret-tool.1.en.html)
  at /usr/bin/secret-tool is optional for this provider only.
- The adapter fixes the selector and system executable, clears inherited
  environment variables, selects the local user bus and invokes lookup
  without a shell. It does not store, delete, enumerate or replace items.
  A desktop may ask the operator to unlock the keyring. The helper is given
  ten seconds to exit. Missing items, nonzero exits, timeout, malformed
  data and fingerprint mismatch are refused with a generic error.
- isAvailable checks local prerequisites only. It cannot establish that a
  keyring is unlocked or a matching item exists. No implicit fallback to
  [headless key files](HEADLESS_VAULT.md) or other weaker storage occurs.
- Local administrators, the trusted desktop user, OS, session bus and
  Secret Service are part of the trust boundary. This is not an HSM. The
  returned key exists in process memory; JVM erasure cannot be guaranteed.

LinuxDesktopKeyTest uses only synthetic process output and a temporary
encrypted vault. It covers the fixed selector, rejection paths, timeout and
sealed reopen. It never looks up a real desktop secret. Live desktop
compatibility and administrative recovery are separate qualification steps.
