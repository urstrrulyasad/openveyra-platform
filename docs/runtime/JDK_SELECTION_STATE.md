# Local JDK selection rollback

`openveyra jdk use <version>` changes the operator's default application JDK
preference, not the installed JVM binaries or the protected signed-update
sequence. Per-project pins continue to take precedence.

Current and previous selections are now written together in the
`jdk-selection-v2` file under the existing local JDK state directory. A
cooperating-process OS file lock serializes mutations; the replacement file
is flushed and atomically moved. No non-atomic fallback is used. Selecting the
already active version preserves the previous selection; the initial implicit
default is preserved on the first change. Rollback is one step and consumes
the saved predecessor rather than flipping repeatedly between versions.

Older `active-jdk` and `previous-jdk` preferences are recognized when no v2
file is present. The first actual change or rollback writes the v2 state;
legacy files are left untouched. A malformed v2 file fails rather than
silently reverting to old state. Back up preferences before changing tool
versions. Older tools do not understand the new snapshot, so do not run old
and new managers concurrently against the same state directory. A package
downgrade to an older manager may require manually restoring its old preference.

This local preference mechanism assumes a trusted user-owned state directory
and cooperating writers; it is not a cryptographic anti-rollback control or
a power-loss durability certification. Installed application JDKs still
receive a live version probe before explicit execution.
