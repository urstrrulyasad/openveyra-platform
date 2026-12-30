# Implementation tracker

**Snapshot — 30 Dec 2026:** Local monitoring MVP [PR #21](https://github.com/urstrrulyasad/openveyra-platform/pull/21) and Spring Boot/PostgreSQL enterprise collector plus offline analysis tooling [PR #22](https://github.com/urstrrulyasad/openveyra-platform/pull/22) merged into main (latest implementation merge `7de25d0b011bf3300aed10d35e22ab2dd7418084`). [PR CI](https://github.com/urstrrulyasad/openveyra-platform/actions/runs/52717509104) passed Java 17, 21, 25 and PostgreSQL integration; 27 local API end-to-end checks, 4 offline tool tests, and 10 enterprise integration checks. All 20 original work items remain open pending full acceptance. Ten have partial implementation: OV-001, OV-002, OV-003, OV-004, OV-006, OV-007, OV-009, OV-010, OV-011, OV-013. Remaining ten are backlog. Not production-ready; customized JDK, Angular, JFR, OIDC, Kubernetes, AI and performance qualification are not complete. See [Enterprise quickstart](docs/ENTERPRISE.md) and [Local quickstart](docs/QUICKSTART.md).

GitHub Issues are the single source of truth. The links below display the current issue state, owner, comments, and linked PR. No duplicated status fields need manual maintenance.

- [All work items](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue)
- [Available work: open, unassigned](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aopen+no%3Aassignee+-label%3A%22in+progress%22)
- [In progress](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aopen+label%3A%22in+progress%22)
- [Claimed work](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aopen+-no%3Aassignee)
- [Completed work](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aclosed+reason%3Acompleted)
- [Pull requests under review](https://github.com/urstrrulyasad/openveyra-platform/pulls?q=is%3Apr+is%3Aopen)
- [Good first issues](https://github.com/urstrrulyasad/openveyra-platform/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)

## Backlog index

| ID | Release | Work item | Depends on | Live issue |
|---|---|---|---|---|
| OV-001 | 0.1 | Finalize architecture, scope and licensing boundaries | — | [#3](https://github.com/urstrrulyasad/openveyra-platform/issues/3) |
| OV-002 | 0.1 | Bootstrap Maven multi-module build and CI | OV-001 | [#4](https://github.com/urstrrulyasad/openveyra-platform/issues/4) |
| OV-003 | 0.1 | Build Java monitoring agent | OV-002 | [#1](https://github.com/urstrrulyasad/openveyra-platform/issues/1) |
| OV-004 | 0.1 | Implement collector and sample banking workload | OV-002, OV-003 | [#2](https://github.com/urstrrulyasad/openveyra-platform/issues/2) |
| OV-005 | 0.1 | Create OpenJDK build and distribution pipeline | OV-001, OV-002 | [#7](https://github.com/urstrrulyasad/openveyra-platform/issues/7) |
| OV-006 | 0.2 | PostgreSQL telemetry persistence and fleet inventory | OV-004 | [#5](https://github.com/urstrrulyasad/openveyra-platform/issues/5) |
| OV-007 | 0.2 | Angular management console | OV-006 | [#8](https://github.com/urstrrulyasad/openveyra-platform/issues/8) |
| OV-008 | 0.2 | JFR profiling, thread dumps and alerts | OV-003, OV-006 | [#6](https://github.com/urstrrulyasad/openveyra-platform/issues/6) |
| OV-009 | 0.2 | Authentication, RBAC and audit logging | OV-004, OV-006 | [#11](https://github.com/urstrrulyasad/openveyra-platform/issues/11) |
| OV-010 | 0.3 | SBOM and runtime dependency inventory | OV-003, OV-006 | [#9](https://github.com/urstrrulyasad/openveyra-platform/issues/9) |
| OV-011 | 0.3 | CVE scanner and remediation workflow | OV-010 | [#10](https://github.com/urstrrulyasad/openveyra-platform/issues/10) |
| OV-012 | 0.4 | Reproducible JVM benchmark suite | OV-005, OV-004 | [#12](https://github.com/urstrrulyasad/openveyra-platform/issues/12) |
| OV-013 | 0.4 | Safe JVM tuning and GC recommendation engine | OV-008, OV-012 | [#15](https://github.com/urstrrulyasad/openveyra-platform/issues/15) |
| OV-014 | 0.4 | Warm-up and AOT optimization experiments | OV-005, OV-012 | [#16](https://github.com/urstrrulyasad/openveyra-platform/issues/16) |
| OV-015 | 0.5 | Kubernetes and OpenShift deployment | OV-007, OV-009 | [#14](https://github.com/urstrrulyasad/openveyra-platform/issues/14) |
| OV-016 | 0.5 | Local AI-assisted diagnostic analysis | OV-008, OV-013 | [#13](https://github.com/urstrrulyasad/openveyra-platform/issues/13) |
| OV-017 | 1.0 | Release engineering and multi-platform validation | OV-005, OV-011, OV-012, OV-015 | [#19](https://github.com/urstrrulyasad/openveyra-platform/issues/19) |
| OV-018 | Research | Advanced compiler and distributed compilation feasibility | OV-012, OV-014 | [#18](https://github.com/urstrrulyasad/openveyra-platform/issues/18) |
| OV-019 | 0.1 | Complete brand and trademark clearance | — | [#17](https://github.com/urstrrulyasad/openveyra-platform/issues/17) |
| OV-020 | 1.0 | Production readiness and support policy | OV-009, OV-011, OV-015, OV-016, OV-017 | [#20](https://github.com/urstrrulyasad/openveyra-platform/issues/20) |

## State policy

- **Backlog:** open, unassigned, without the `in progress` label. Check dependency readiness before claiming.
- **Claimed:** open, assigned to a contributor; add a comment with planned approach.
- **In progress:** labeled `in progress`, with a linked draft PR or progress comment. The label also reserves assistant-led work without assigning it personally to the maintainer.
- **Blocked:** comment with dependency/decision and next step; do not close.
- **Review:** ready-for-review linked PR and acceptance checklist.
- **Done:** close as completed only after merged code and verified acceptance evidence (or reviewed documentation for documentation-only tasks).
- **Not planned:** close with reason and explain; do not count as completed.

Every contributor should update issue comments when status changes. Maintainers should review acceptance, unblock work and update release notes after a merge. Use closed-completed issue count / planned issue count for tracking; do not infer technical completion from commits alone.
