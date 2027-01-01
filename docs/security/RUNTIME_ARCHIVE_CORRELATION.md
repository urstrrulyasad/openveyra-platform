# Offline runtime archive correlation

For the existing modern-agent private POSIX inventory producer, set
`OPENVEYRA_RUNTIME_INVENTORY_DIR` to an owner-only directory before starting
the opted-in Java process. The agent writes a bounded shutdown snapshot with
archive SHA-256 fingerprints and observed class-origin counts; no absolute paths,
class names, payloads or tokens are included.

Use the bundled management CLI, without Python or a server:

    openveyra inventory correlate --snapshot openveyra-loaded-example.json --archive application.jar --json

Repeat `--archive` up to 16 times. The snapshot is a bounded 64 KiB JSON
file, and each nonlinked input archive is limited to 16 MiB to match the
producer's per-archive budget. Counter types, totals, structure, hashes and
duplicate field names are checked. An unmatched archive is reported as
runtime loading not established, not as absent or safe.

Results are **unauthenticated, operator-supplied archive evidence only**.
They compare a file hash to the hash reported for a loaded class's code source
path when the inventory was generated. Replaced files, truncated inventories,
unknown/custom class loaders, nested archives and unobserved execution limit
coverage. A match does not establish individual method reachability,
vulnerability exploitability, or trusted attestation. This command does not
load classes, query a service, or change the existing SBOM/advisory result.
It does not add an inventory producer on Windows or Java 8/11.
