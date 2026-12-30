# Contributing to OpenVeyra

Everyone may contribute to this free, open-source project. Start with [STATUS.md](STATUS.md), choose an open unassigned issue whose dependencies are ready, and comment to request assignment. Maintainers can assign it; avoid duplicate work. Do not claim more than you can actively work on.

## Workflow
1. Fork or clone the repository. Create a branch such as `feature/OV-003-jvm-agent` from current main.
2. Discuss scope, interface changes and acceptance criteria in the issue; ask before altering unrelated modules.
3. Open a draft PR early with the issue link; keep changes focused and testable.
4. Include tests, reproducible commands/results, docs and security considerations. Use `Closes #<issue-number>` only after the work satisfies acceptance criteria.
5. Request review. Address feedback and merge only after required checks/review; close the issue as completed only when validation is recorded.

## Engineering standards
- Java 21/25 platform and Java 17-compatible agent initially; newer or older runtime support through explicit compatibility tests.
- Use clear Java APIs, constructor injection, bounded resources, timeouts and structured logging. Never log credentials, production banking data, tokens or raw unredacted dumps.
- Tests: unit and integration for each module, real end-to-end demo, benchmark methodology for performance changes, negative/security tests for auth and input parsing. Do not fabricate results; record unverified claims as such.
- No proprietary code, confidential company data or assets without permission. Use synthetic banking fixtures only. Original platform code is Apache-2.0; OpenJDK-derived sources and dependencies retain upstream licenses. No paywalled feature requirement.
- Keep telemetry local by default; any external reporting must be explicit opt-in. AI recommendations require evidence and human approval before applying configuration changes.

## Pull request checklist
- [ ] Linked issue and scope agreed
- [ ] Acceptance criteria met and evidence attached
- [ ] Automated tests executed, failures disclosed
- [ ] Documentation and licenses updated where relevant
- [ ] No secrets or private data committed
- [ ] Review completed

Report security vulnerabilities privately via the repository's private vulnerability reporting if enabled; do not expose exploitable details publicly. If unavailable, request a secure reporting channel without including sensitive details.
