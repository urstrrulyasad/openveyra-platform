# OpenVeyra — Community development handover

**Evidence snapshot:** 2027-01-01, main through `6105494ff30d5d3e5c5389bf8410098d7df755c7`.
See the [live main branch](https://github.com/urstrrulyasad/openveyra-platform/commits/main/) and
[master task tracker](../planning/master_task_tracker.json) for subsequent changes.

## What has been built and exercised

- Native OpenVeyra application JVMs for JDK 8, 11, 17, 21 and 25, Windows x64
  and Linux amd64, plus a separate bundled Java 21 management runtime.
- Fifteen actual native installers (five Linux DEBs, five Windows MSIs and
  five offline Burn EXEs). Embedded H2 and Studio require no external cloud,
  database, installed Java or Node.js at runtime.
- [Native candidate RC2 run 53131723133](https://github.com/urstrrulyasad/openveyra-platform/actions/runs/53131723133)
  completed at `b257fe954921caa1933f9a5ada2cc46ba0b0588f`.
  The unsigned draft `community-v0.1.0-rc.2` contains 161 assets; it is not
  a published production release or a build of current main.

| Main-merged development increment | Evidence |
| --- | --- |
| Studio real Shield/Sentinel, entitlements, extension policy and fleet advisories | [PR 81](https://github.com/urstrrulyasad/openveyra-platform/pull/81), all five hosted workflows passed |
| Versioned native candidate packages, same-source upgrade/downgrade operations and service coexistence | [PR 82](https://github.com/urstrrulyasad/openveyra-platform/pull/82), six development workflows passed; fresh unchanged Windows native source build run 53141220540 also passed |
| Performance interval calculations and numeric CSV export | [PR 83](https://github.com/urstrrulyasad/openveyra-platform/pull/83), all five hosted workflows passed |
| Offline CLI-produced SBOM/advisory report import and viewing (no upload) | [PR 84](https://github.com/urstrrulyasad/openveyra-platform/pull/84), five hosted workflows passed on the tested tree |
| Atomic local JDK selection and one-step rollback | [PR 85](https://github.com/urstrrulyasad/openveyra-platform/pull/85), all four hosted workflows passed |
| Protected signed update verification and locked create-only staging (no activation) | [PR 86](https://github.com/urstrrulyasad/openveyra-platform/pull/86), all six hosted workflows passed |
| Bounded read-only parallel diagnostics and backward compatible workflow templates | [PR 87](https://github.com/urstrrulyasad/openveyra-platform/pull/87), all eight hosted workflows passed |
| Java 8/11 opt-in memory/operation telemetry and coherent health | [PR 88](https://github.com/urstrrulyasad/openveyra-platform/pull/88), all six hosted workflows passed, including actual legacy JVMs |
| Bounded DPAPI helper transport and process cleanup | [PR 90](https://github.com/urstrrulyasad/openveyra-platform/pull/90), all three hosted workflows passed, including real Windows DPAPI |
| Java-only runtime archive inventory correlation | [PR 91](https://github.com/urstrrulyasad/openveyra-platform/pull/91), real-agent interoperability and full Maven passed; repeated packaging validation separate |

Development packages and native candidates are distinct. Package version
mapping is now implemented for future candidates; the already-built RC2
does not retrospectively gain the new code or internal package version.
The version lifecycle exercise uses successive native package versions
built from the same code, not a cross-source or schema migration qualification.

The embedded H2 functional acceptance now includes seven real database tests
and two backup/restore cases passed in hosted full Maven job 164580728183,
including concurrent tenant writes and transaction rollback on an induced audit
constraint failure. PostgreSQL upgrade and expiry workflow 53148061096 passed.
The zero-Node embedded Studio requirement is also verified.

## Development-only scope

Community and shared tracker entries: 55 total, 10 VERIFIED, 31 IMPLEMENTED,
8 IN PROGRESS, 3 EXTERNAL VALIDATION REQUIRED, 1 BLOCKED, 2 RESEARCH REQUIRED.
41 of 55 are IMPLEMENTED or higher by the tracker's status definitions.
This is a task count, **not a functional completeness percentage**, nor a
release readiness percentage. Enterprise-only entries are not included.

No external legal opinion, commercial AI subscription, signing ceremony,
dedicated performance hardware, official compatibility certification or
independent audit is required to continue development. Do not convert these
excluded external qualifications into artificial pass results.

Remaining internal engineering includes:

- Real Windows AppContainer/restricted token process isolation and trusted
  worker integration; keep untrusted Windows execution disabled until an
  actual OS boundary and escape checks pass.
- Native signed-update activation and transactional committed sequence /
  rollback, with protected local trust material; verification/staging is
  not installation.
- Durable and scheduled workflows, branching, pause/resume, approved
  protected actions, and cross-agent identity/authorization. Keep
  Community telemetry actions read-only and prevent arbitrary tool code.
- Remaining protected local-management Studio/CLI parity, credential and
  extension installation/administration integration, local vault handling,
  and broader framework instrumentation/tracing.
- Offline vulnerability range breadth, remediation/review and live
  reachability integration, and optional provider configuration where it
  can be implemented safely without a live commercial account.
- Functional cross-source upgrade, migration and recovery testing, and
  real failure-injection coverage, distinct from external certification.

Do not mark the entire Community Edition as 100% developed while these
functional paths remain incomplete. The master tracker remains
authoritative for individual requirements and acceptance evidence.

## Distribution and contribution

See [Community quickstart](../COMMUNITY_QUICKSTART.md) and
[engineering preview candidate instructions](../distribution/COMMUNITY_PREVIEW_RELEASE.md).
Pinned JDK sources and package identity are maintained in
[the build registry](../../build/config/jdk-versions.yaml). Development
changes are integrated via focused PRs and hosted tests; a fresh candidate
must be generated from the intended release revision.
