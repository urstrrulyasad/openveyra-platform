#!/usr/bin/env python3
"""Validate master_task_tracker.json and generate MASTER_TASK_TRACKER.md automatically."""
import argparse, collections, json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_TRACKER = ROOT / "docs/planning/master_task_tracker.json"
DEFAULT_OUTPUT = ROOT / "docs/planning/MASTER_TASK_TRACKER.md"

VALID_STATUSES = {
    "NOT STARTED", "READY", "IN PROGRESS", "IMPLEMENTED", "IN REVIEW",
    "VERIFIED", "BLOCKED", "RESEARCH REQUIRED", "EXTERNAL VALIDATION REQUIRED",
    "RELEASE READY",
}
DONE_STATUSES = {"VERIFIED", "RELEASE READY"}
VALID_EDITIONS = {"Community", "Enterprise", "shared"}
VALID_PRIORITIES = {"P0", "P1", "P2", "P3"}
VALID_COMPLEXITY = {"low", "medium", "high", "research"}
REQUIRED_FIELDS = (
    "taskId", "requirementId", "epic", "phase", "module", "edition",
    "description", "priority", "dependencies", "estimatedDays", "complexity",
    "owner", "status", "acceptanceCriteria", "testRequirements",
    "securityImpact", "performanceImpact", "evidence", "blockers",
    "contributionReadiness",
)


def validate(data):
    errors = []
    if data.get("schemaVersion") != "2.0":
        errors.append("schemaVersion must be '2.0'")
    tasks = data.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        return ["tasks must be a non-empty array"]

    by_id = {}
    for idx, t in enumerate(tasks):
        tid = t.get("taskId", f"<index {idx}>")
        if not isinstance(t.get("taskId"), str) or not re.fullmatch(r"OV-[A-Z]+-[0-9]{3}", t["taskId"]):
            errors.append(f"{tid}: invalid taskId format")
        if tid in by_id:
            errors.append(f"{tid}: duplicate taskId")
        by_id[tid] = t
        for field in REQUIRED_FIELDS:
            if field not in t:
                errors.append(f"{tid}: missing required field '{field}'")
        if t.get("status") not in VALID_STATUSES:
            errors.append(f"{tid}: invalid status '{t.get('status')}'")
        if t.get("edition") not in VALID_EDITIONS:
            errors.append(f"{tid}: invalid edition '{t.get('edition')}'")
        if t.get("priority") not in VALID_PRIORITIES:
            errors.append(f"{tid}: invalid priority '{t.get('priority')}'")
        if t.get("complexity") not in VALID_COMPLEXITY:
            errors.append(f"{tid}: invalid complexity '{t.get('complexity')}'")
        if not isinstance(t.get("estimatedDays"), (int, float)) or t["estimatedDays"] < 0:
            errors.append(f"{tid}: estimatedDays must be a non-negative number")
        if not isinstance(t.get("phase"), int) or not 0 <= t["phase"] <= 13:
            errors.append(f"{tid}: phase must be integer 0..13")
        if not isinstance(t.get("dependencies"), list):
            errors.append(f"{tid}: dependencies must be an array")

    # Missing dependency references
    for tid, t in by_id.items():
        for dep in t.get("dependencies", []):
            if dep not in by_id:
                errors.append(f"{tid}: missing dependency '{dep}'")

    # Legacy mapping check
    for legacy, mapped in data.get("legacyIssueMapping", {}).items():
        for tid in mapped:
            if tid not in by_id:
                errors.append(f"legacy {legacy}: references missing taskId '{tid}'")

    # Cycle detection (DFS)
    state = {}  # 0=visiting, 1=done
    def dfs(node, trail):
        state[node] = 0
        for dep in by_id[node].get("dependencies", []):
            if dep not in by_id:
                continue
            if state.get(dep) == 0:
                errors.append(f"circular dependency: {' -> '.join(trail + [node, dep])}")
            elif dep not in state:
                dfs(dep, trail + [node])
        state[node] = 1
    for tid in by_id:
        if tid not in state:
            dfs(tid, [])

    # READY invariant: all blocking deps must be VERIFIED or RELEASE READY
    for tid, t in by_id.items():
        if t.get("status") == "READY":
            unmet = [d for d in t.get("dependencies", []) if d in by_id and by_id[d].get("status") not in DONE_STATUSES]
            if unmet:
                errors.append(f"{tid}: marked READY but has unverified dependencies: {', '.join(unmet)}")

    return errors


def compute_metrics(tasks):
    total = len(tasks)
    by_status = collections.Counter(t["status"] for t in tasks)
    by_phase_days = collections.defaultdict(float)
    by_module_days = collections.defaultdict(float)
    for t in tasks:
        by_phase_days[t["phase"]] += float(t["estimatedDays"])
        by_module_days[t["module"]] += float(t["estimatedDays"])

    def pct(subset):
        if not subset:
            return 0.0
        done = sum(1 for t in subset if t["status"] in DONE_STATUSES)
        return round((done / len(subset)) * 100.0, 1)

    def impl_pct(subset):
        if not subset:
            return 0.0
        active = sum(1 for t in subset if t["status"] in DONE_STATUSES | {"IMPLEMENTED", "IN REVIEW"})
        return round((active / len(subset)) * 100.0, 1)

    community = [t for t in tasks if t["edition"] in ("Community", "shared")]
    enterprise = [t for t in tasks if t["edition"] in ("Enterprise", "shared")]
    banking = [t for t in tasks if t["module"] in ("Banking Mode", "OpenVeyra Shield", "OpenVeyra Sentinel", "OpenVeyra Vault", "QA & Assurance")]
    security = [t for t in tasks if t["module"] in ("OpenVeyra Shield", "OpenVeyra Sentinel", "OpenVeyra Vault", "OpenVeyra Secure Update", "OpenVeyra Governance")]
    win_pkg = [t for t in tasks if t["taskId"].startswith("OV-INSTALL") and "windows" in t["description"].lower()]
    lin_pkg = [t for t in tasks if t["taskId"].startswith("OV-INSTALL") and ("deb" in t["description"].lower() or "linux" in t["description"].lower())]
    jdk_tasks = [t for t in tasks if t["taskId"].startswith("OV-JDK") or t["taskId"].startswith("OV-JVM")]

    total_days = sum(float(t["estimatedDays"]) for t in tasks)
    verified_days = sum(float(t["estimatedDays"]) for t in tasks if t["status"] in DONE_STATUSES)
    impl_days = sum(float(t["estimatedDays"]) for t in tasks if t["status"] in DONE_STATUSES | {"IMPLEMENTED", "IN REVIEW"})

    return {
        "totalTasks": total,
        "totalEstimatedDays": round(total_days, 1),
        "byStatus": dict(sorted(by_status.items())),
        "byPhaseDays": {int(k): round(v, 1) for k, v in sorted(by_phase_days.items())},
        "byModuleDays": {k: round(v, 1) for k, v in sorted(by_module_days.items())},
        "readiness": {
            "verifiedCompletionPct": pct(tasks),
            "implementationOrHigherPct": impl_pct(tasks),
            "effortWeightedVerifiedPct": round((verified_days / total_days) * 100.0, 1) if total_days else 0.0,
            "effortWeightedImplOrHigherPct": round((impl_days / total_days) * 100.0, 1) if total_days else 0.0,
            "securityVerificationPct": pct(security),
            "javaRuntimeVerificationPct": pct(jdk_tasks),
            "communityVerificationPct": pct(community),
            "enterpriseVerificationPct": pct(enterprise),
            "bankingVerificationPct": pct(banking),
            "windowsPackagingVerificationPct": pct(win_pkg),
            "linuxPackagingVerificationPct": pct(lin_pkg),
            "releaseReadyPct": round((by_status.get("RELEASE READY", 0) / total) * 100.0, 1),
        },
    }


def render_markdown(data, metrics):
    tasks = data["tasks"]
    lines = [
        "# OpenVeyra — Master Task Tracker (Auto-Generated)",
        "",
        f"> **Do not edit manually.** Generated by `scripts/validate_tracker.py` from `docs/planning/master_task_tracker.json` (schema v{data['schemaVersion']}, audited commit `{data['auditedCommit']}`, date `{data['auditDate']}`).",
        "",
        "## Computed Summary",
        "",
        f"- **Total atomic tasks:** {metrics['totalTasks']}",
        f"- **Total remaining/planned effort:** {metrics['totalEstimatedDays']} person-days (excludes external legal/VAPT/TCK & open-ended research)",
        "",
        "| Status | Count |",
        "|---|---:|",
    ]
    for status, count in metrics["byStatus"].items():
        lines.append(f"| `{status}` | {count} |")

    lines += [
        "",
        "## Evidence-Based Readiness Metrics",
        "",
        "*(Only `VERIFIED` and `RELEASE READY` count toward verification %. `IMPLEMENTED` is tracked separately.)*",
        "",
        "| Metric | Value |",
        "|---|---:|",
    ]
    for k, v in metrics["readiness"].items():
        lines.append(f"| `{k}` | {v}% |")

    lines += ["", "## Effort by Phase (Person-Days)", "", "| Phase | Person-Days |", "|---|---:|"]
    for ph, days in metrics["byPhaseDays"].items():
        lines.append(f"| Phase {ph} | {days} |")

    def section(title, subset):
        lines.extend(["", f"## {title} ({len(subset)})", ""])
        if not subset:
            lines.append("_None._")
            return
        lines.append("| Task ID | Phase | Module | Edition | Priority | Days | Status | Deps | Description |")
        lines.append("|---|---|---|---|---|---:|---|---|---|")
        for t in subset:
            deps = ", ".join(t["dependencies"]) if t["dependencies"] else "—"
            desc = t["description"].replace("|", "\\|")
            lines.append(f"| `{t['taskId']}` | {t['phase']} | {t['module']} | {t['edition']} | {t['priority']} | {t['estimatedDays']} | `{t['status']}` | {deps} | {desc} |")

    section("Verified / Release Ready Tasks", [t for t in tasks if t["status"] in DONE_STATUSES])
    section("In Progress / Implemented / In Review", [t for t in tasks if t["status"] in {"IN PROGRESS", "IMPLEMENTED", "IN REVIEW"}])
    section("Ready Contributor Tasks (All Deps Verified)", [t for t in tasks if t["status"] == "READY"])
    section("Blocked Tasks", [t for t in tasks if t["status"] == "BLOCKED"])
    section("External Validation Required", [t for t in tasks if t["status"] == "EXTERNAL VALIDATION REQUIRED"])
    section("Research Tasks", [t for t in tasks if t["status"] == "RESEARCH REQUIRED"])
    section("Not Started (Queued / Dependent)", [t for t in tasks if t["status"] == "NOT STARTED"])
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tracker", type=pathlib.Path, default=DEFAULT_TRACKER)
    p.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUTPUT)
    p.add_argument("--check-only", action="store_true")
    args = p.parse_args()

    data = json.loads(args.tracker.read_text(encoding="utf-8"))
    errors = validate(data)
    if errors:
        for e in errors:
            print("ERROR:", e, file=sys.stderr)
        return 1
    metrics = compute_metrics(data["tasks"])
    print(json.dumps(metrics, indent=2))
    if not args.check_only:
        args.out.write_text(render_markdown(data, metrics), encoding="utf-8")
        print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
