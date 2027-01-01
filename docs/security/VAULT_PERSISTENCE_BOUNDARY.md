# Local credential persistence boundary

A platform-managed vault stores AES-256-GCM authenticated, scoped, versioned
ciphertext envelopes, not API keys or passwords in plaintext. Use the Vault
only from trusted platform code. Neither an AI model nor an arbitrary agent
may receive direct Vault access or authority to select arbitrary credential
scopes.

The file store writes bounded canonical Base64 envelopes to a randomly named
temporary private file, applies owner-only permissions **before** writing,
flushes the file, and uses a same-volume atomic move. It refuses non-atomic
replacement. On Linux it rejects group/other permission bits, multiple hard
links and writable-by-other-users parent directories. On Windows it sets and
checks owner-only file ACLs. Symbolic links, including path components, are
denied. Reads enforce size, entry count, canonical encoding, duplicate-key
rejection and private file permissions; re-opening the encrypted vault verifies
GCM authentication for every entry before returning a usable vault object.
A wrong key or corrupted ciphertext fails the whole load, rather than allowing
a partially valid credential inventory. Vault operations and master-key
rotation are synchronized to avoid mixed-key reads and writes.

Windows DPAPI CurrentUser is explicitly used only on Windows. The wrapped
master-key blob is bounded, checked for private permissions, and written
through the same atomic private-file mechanism. An exclusive creation marker
prevents two cooperating processes from overwriting one another's newly
created key; administrators must investigate stale markers after abnormal
termination rather than silently create a new master key. The DPAPI helper
uses the system PowerShell location and rejects oversized or failed output.
No plaintext master key is saved to disk. The OS user/process environment,
the parent directory controlled by that user, and local administrators remain
trusted boundaries; no claim is made against a compromised OS user or admin.
Windows does not expose the POSIX hard-link count through this Java API.

The existing passphrase protector remains available for explicit trusted
local use. The [desktop Secret Service adapter](LINUX_DESKTOP_VAULT.md)
is opt-in for pre-provisioned keys; [headless protection](HEADLESS_VAULT.md)
is a separate explicit choice. Live desktop qualification, HSM integration,
multi-process vault transactions, independent recovery/rotation tests, and
admin-only BYOAI credential setup remain separate work. Java String copies
used by credential-bearing HTTP headers cannot be guaranteed erased from JVM
memory. The protections do not replace process isolation or independent
security testing.

Local regression checks cover encrypted reopen, wrong-key and corrupt-file
rejection, duplicate entries, size caps, old predictable-temporary symlink
attacks, destination symlinks, public POSIX permissions, hard links, and
concurrent rotation/read/write. Native Windows DPAPI qualification is covered
by the Windows CI gate, not by Linux-only source compilation.
