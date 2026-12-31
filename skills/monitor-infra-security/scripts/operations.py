"""Offline onboarding, preflight and independent monitoring health."""

import json
import os
import shutil
from collections import Counter
from pathlib import Path

from ledger import has_table, pending_filter, queue_state, setting
from policy import KINDS, RELEASE, parse, require, slug, stamp, utc, validate


def initialize(destination, monitor, scope, owner, environment, feeds):
    dest = Path(destination)
    require(not dest.exists() and not dest.is_symlink(), "setup-target-exists")
    cfg = {
        "version": 1,
        "monitor": slug(monitor),
        "scopes": {
            slug(scope): {
                "owner": slug(owner),
                "environment": environment,
                "criticality": "unknown",
                "exposure": "unknown",
                "assets": {},
                "required_sources": [],
            }
        },
        "sources": [],
        "changes": [],
    }
    for arg in feeds or ["security-feed=normalized", "releases=normalized"]:
        sid, sep, kind = arg.partition("=")
        require(sep and kind in KINDS and kind != "deployment-inventory", "invalid-setup-source")
        slug(sid)
        cfg["scopes"][scope]["required_sources"].append(sid)
        cfg["sources"].append(
            {
                "id": sid,
                "scope": scope,
                "kind": kind,
                "input": "file",
                "path": "exports/" + sid + ".json",
            }
        )
    require(
        len({s["id"].lower() for s in cfg["sources"]}) == len(cfg["sources"]), "duplicate-source"
    )
    validate(cfg)
    dest.mkdir(parents=True, mode=0o700)
    (dest / "exports").mkdir(mode=0o700)
    with (dest / "policy.json").open("x", encoding="utf-8") as stream:
        json.dump(cfg, stream, indent=2)
        stream.write("\n")
    if os.name == "posix":
        (dest / "policy.json").chmod(0o600)
    return {
        "release": RELEASE,
        "created": "policy.json",
        "monitor": cfg["monitor"],
        "expected_files": [s["path"] for s in cfg["sources"]],
        "live": False,
        "scheduled": False,
        "next": [
            "Review policy.json and inventory with service owners.",
            "Provide complete authorized exports, then run doctor with this policy.",
            "Run a supervised first window. Keep the resulting state directory.",
        ],
    }


ACTIONS = {
    "fresh-pilot-required": "Run an authorized monitoring window before enrolling any single-session response.",
    "unverified-source-binding": "Check two distinct mandatory normalized feeds, identifiers and the same explicit scope and realm.",
    "invalid-guard-options": "Use --policy for preview, --policy and --confirm for approval, or --id and --review for release.",
    "approval-must-be-private": "Use an operator-owned regular file with mode 0600 outside the skill.",
    "approval-not-confirmed": "Stop enrollment and verify the current policy, target and approval independently.",
    "session-ineligible": "Keep alerts active. Only a verified, independently approved standard interactive human session can qualify.",
    "session-already-enrolled": "Check guard status. Do not renew or replay approvals.",
    "gate-monitor-mismatch": "Reconcile the active gate, original monitoring ledger and their approved storage paths.",
    "fresh-window-required": "Check the latest authorized collection and alert the incident owner directly.",
    "invalid-workspace": "Choose a new private directory outside this skill. Use an absolute MONITOR_WORKSPACE path and avoid links.",
    "setup-profile-mismatch": "Check that setup.json, policy.json and state belong to the same monitor. Preserve the original ledger.",
    "invalid-setup-options": "Generate the offline planner using only setup --html FILE.",
    "setup-required": "Start guided setup in a terminal or run setup --status for the three questions.",
    "choose-infrastructure": "Choose at least one listed platform. Use other for a supplied custom feed.",
    "invalid-interval_minutes": "Choose a whole number of minutes from 1 to 1440. In a terminal you can also type hourly or daily.",
    "choose-alert-channel": "Choose local, slack, teams, pagerduty, ticket, host or https. Email and raw URLs are excluded.",
    "missing-destination": "Supply the destination as a nonpersonal service alias. Do not supply a URL, address, key or token.",
    "invalid-extra-feeds": "Select the parent infrastructure before adding an optional feed. List each feed only once.",
    "invalid-direct-selector": "Use direct selectors only for chosen CLI-capable sources. Check the approved fields in references/setup.md.",
    "invalid-aws-selector": "Check the AWS account, region, profile or detector format. Never enter keys.",
    "invalid-azure-selector": "Use the tenant and subscription GUIDs. Authenticate separately.",
    "invalid-project": "Use a Google Cloud project ID with 6 to 30 lowercase letters, digits or hyphens.",
    "setup-answers-missing": "Locate the downloaded answer file and specify its actual path. For guided entry without a file, run setup in a terminal.",
    "answers-required": "Preview verified answers with setup --answers FILE before adding --save.",
    "pilot-required": "Live access is available only on an explicitly authorized setup --pilot, run or watch.",
    "use-existing-workspace": "Use the existing policy and original ledger with the run command. The guided pilot is only for new guided workspaces.",
    "pilot-already-started": "Resume with setup --status. Use the existing ledger for later runs or recover it before proceeding.",
    "setup-inputs-incomplete": "Run setup --test and correct missing, incomplete or invalid inputs before a supervised pilot.",
    "practice-input-failed": "Check the packaged adapters and local practice records. No coverage has been established.",
    "practice-alert-failed": "The simulated critical alert was missing. Recheck the installed skill before using it.",
    "practice-replay-failed": "The practice queue did not survive replay correctly. Verify local SQLite and the skill installation.",
    "practice-preview-failed": "The synthetic alert preview failed. Verify the installation and keep real delivery disabled.",
    "public-feed-disabled": "Use an authorized local catalog or explicitly permit a public KEV refresh.",
    "catalog-regressed": "Keep the prior cache and verify the local clock and upstream release time.",
    "catalog-source-unavailable": "Check approved egress and the official mirror. The prior cache remains unchanged.",
    "invalid-catalog-path": "Choose a dedicated JSON path in an existing private directory.",
    "unrelated-catalog-target": "Select a new path or the existing cache generated by this helper.",
    "file-unavailable": "Supply the authorized export at the configured path.",
    "stale-window": "Check upstream delivery time and obtain a current complete export.",
    "incomplete-export": "Finish all pages and partitions before marking the export complete.",
    "unverified-window": "Wrap the records in a source-bound export with an explicit verified window.",
    "invalid-json": "Validate the JSON and remove duplicate keys or invalid numbers.",
    "identity-risk-unavailable": "Verify risk telemetry permissions, licensing and independent identity detections.",
    "cli-unavailable": "Install the trusted vendor CLI or use a controlled export.",
    "live-access-disabled": "Use approved exports or obtain authorization for precisely the configured CLI scopes.",
    "provider-read-failed": "Check the read-only identity, target, provider availability and quotas.",
    "source-timeout": "Check upstream health and reduce the authorized collection workload.",
    "result-limit": "Narrow upstream filters, split scopes or increase the bounded limit after measuring volume.",
    "unread-page": "Complete provider pagination. Split the feed or raise its limit within the documented cap.",
    "missing-prior-interval": "Reconcile and replay the uncovered interval using independent evidence.",
    "missing-workload": "Confirm the workload still exists and restore its inventory export.",
    "stale-workload": "Obtain a fresh observation from the running workload.",
    "state-must-be-private": "Use a dedicated owner-only local directory with mode 0700 and a 0600 ledger.",
    "ledger-busy": "Wait for the active writer to finish. Check the last committed review with health.",
    "state-unavailable": "Check the configured path. Recover the protected ledger before another recurring run.",
    "invalid-state-directory": "Point to an existing private state directory when continuity is required.",
    "invalid-config-fields": "Check policy keys and required fields against references/sources.md. Keep secret values out of the policy.",
    "invalid-source-kind-or-scope": "Verify that the source kind is supported and its scope is declared.",
    "source-binding-changed": "Revert an accidental selector change. Give a different trust boundary its own reviewed source and ledger.",
    "invalid-alias": "Use a nonpersonal role or service alias beginning with a letter. Use only letters, digits, dots, underscores or hyphens.",
    "setup-target-exists": "Choose a new directory. Setup never replaces an existing workspace.",
    "invalid-setup-source": "Provide a source as id=kind. Add deployment inventory after defining trusted digests.",
    "no-saved-review": "Complete a supervised run before checking current health.",
    "backup-target-exists": "Choose a new private directory for this backup.",
    "route-not-confirmed": "Check the approved route and exact fingerprint. Preview again before delivery.",
    "delivery-credential-unavailable": "Provide the dedicated bearer token to the delivery process only.",
}


def doctor(cfg, root, now):
    """Validate local records and selectors. A passing check is not proof of cloud access."""
    results = []
    warnings = []
    blockers = []
    for scope, ctx in cfg["scopes"].items():
        if ctx.get("owner", "unassigned") == "unassigned":
            warnings.append({"scope": scope, "code": "missing-owner"})
        if any(
            ctx.get(k, "unknown") == "unknown" for k in ("environment", "criticality", "exposure")
        ):
            warnings.append({"scope": scope, "code": "incomplete-context"})
        configured = {s["id"] for s in cfg["sources"] if s["scope"] == scope}
        if not configured:
            blockers.append({"scope": scope, "code": "scope-unmonitored"})
        needed = set(ctx.get("required_sources", [])) | {
            a["deployment"]["source"] for a in ctx.get("assets", {}).values() if "deployment" in a
        }
        for missing in sorted(needed - configured):
            blockers.append({"scope": scope, "source": missing, "code": "required-source-missing"})
    for s in cfg["sources"]:
        row = {k: s[k] for k in ("id", "scope", "kind", "input")}
        issues = set()
        if s["kind"] == "github-audit" and not s.get("organization"):
            warnings.append(
                {"scope": s["scope"], "source": s["id"], "code": "unpinned-github-organization"}
            )
        if s["input"] == "cli":
            tool = (
                "aws"
                if s["kind"].startswith("aws-")
                else "gcloud"
                if s["kind"] == "gcp-audit"
                else "az"
            )
            row["binary"] = tool
            row["provider_access"] = "not-tested"
            if not shutil.which(tool):
                issues.add("cli-unavailable")
            if (
                s.get("account") == "0" * 12
                or s.get("tenant") == "00000000-0000-4000-8000-000000000002"
                or s.get("project") == "example-project-id"
            ):
                issues.add("example-cloud-selector")
        else:
            # Use the same record checks and workload comparisons as a first collection.
            # The isolated memory database is discarded, even when records are malformed.
            from engine import per_source
            from ledger import connect

            db = connect()
            try:
                trial = per_source(db, s, root, False, cfg, os.urandom(32), now, set(), set(), {})
            finally:
                db.close()
            issues.update(trial["gaps"])
            row.update(rows=trial["rows"], invalid=trial["invalid"], observed=trial["observed"])
            if not issues:
                row["through"] = trial["checkpoint"]
        row["issues"] = sorted(issues)
        row["status"] = (
            "needs-attention"
            if issues
            else "selector-only"
            if s["input"] == "cli"
            else "records-checked"
        )
        for issue in sorted(issues):
            blockers.append(
                {
                    "source": s["id"],
                    "code": issue,
                    "action": ACTIONS.get(
                        issue, "Review this source with its operator before use."
                    ),
                }
            )
        results.append(row)
    for c in cfg.get("changes", []):
        if stamp(c["end"]) < now:
            warnings.append({"code": "expired-window", "ticket": c["ticket"]})
    if "kev" in cfg:
        from intelligence import read_catalog

        status = read_catalog(cfg, root, now)[1]
        if status != "loaded":
            blockers.append({"code": "kev-" + status})
    return {
        "monitor": cfg["monitor"],
        "release": RELEASE,
        "status": "attention" if blockers else "preflight-complete",
        "provider_access_tested": False,
        "notifications_tested": False,
        "collection_performed": False,
        "checks": "Policy, local export windows, records, workload coverage and installed CLI selectors. No persistent review or provider reads.",
        "sources": results,
        "blockers": blockers,
        "warnings": warnings,
    }


def health(db, now):
    saved = setting(db, "last_summary")
    require(saved, "no-saved-review")
    summary = parse(saved)
    return assess(db, summary, now)


def assess(db, report, now):
    collected = stamp(report["as_of"])
    interval = report.get("interval_minutes", 5)
    sla = report.get("delivery_sla_minutes", 10)
    age = now - collected
    deadline = collected + interval * 120 + 60
    reasons = []
    if age < -60:
        reasons.append("clock-uncertain")
    if now > deadline:
        reasons.append("missed-heartbeat")
    if report["coverage_status"] != "checked-configured-windows":
        reasons.append("partial-coverage")
    late_sources = [
        s["id"]
        for s in report["coverage"]
        if s.get("checkpoint")
        and now > stamp(s["checkpoint"]) + 60 * s.get("stale_after_minutes", 15)
    ]
    if late_sources:
        reasons.append("stale-sources")
    count, oldest, late = db.execute(
        "SELECT COUNT(*),MIN(queued),COUNT(CASE WHEN queued<=? THEN 1 END) FROM outbox WHERE "
        + pending_filter(db),
        (now - sla * 60,),
    ).fetchone()
    if late:
        reasons.append("overdue-delivery")
    failures = 0
    interrupted = 0
    if has_table(db, "attempts"):
        failures = db.execute(
            "SELECT COUNT(*) FROM attempts a JOIN outbox o ON o.id=a.id WHERE o.receipt IS NULL AND a.result NOT IN ('sending','accepted')"
        ).fetchone()[0]
        if failures:
            reasons.append("delivery-failed")
        interrupted = db.execute(
            "SELECT COUNT(*) FROM attempts a JOIN outbox o ON o.id=a.id WHERE o.receipt IS NULL AND a.result='sending' AND a.retry<=?",
            (now,),
        ).fetchone()[0]
        if interrupted:
            reasons.append("interrupted-delivery")
    if "interval_minutes" not in report:
        reasons.append("refresh-after-upgrade")
    return {
        "monitor": report["monitor"],
        "status": "attention" if reasons else "current",
        "reasons": reasons,
        "evaluated_at": utc(now),
        "last_collection": report["as_of"],
        "last_collection_age_seconds": int(age),
        "heartbeat_due_by": utc(deadline),
        "late_sources": late_sources,
        "pending": count,
        "overdue": late,
        "oldest_pending_at": utc(oldest) if oldest is not None else None,
        "last_attempt_failed": failures,
        "interrupted_attempts": interrupted,
        "delivery_sla_minutes": sla,
        "scope": "Runner and queue health only. Review incident priority separately.",
    }


def enrich(db, report, now):
    report["health"] = assess(db, report, now)
    if has_table(db, "timeline"):
        # Keep response history visible in status after the handoff queue has cleared.
        # These are historical records only. The application verifies enforcement.
        recent = db.execute(
            "SELECT case_id,at,event,body FROM timeline WHERE event IN ('session_hold','session_release') "
            "ORDER BY seq DESC LIMIT 21"
        ).fetchall()
        if recent:
            report["response_history"] = [
                {
                    "case_id": cid,
                    "recorded_at": utc(at),
                    "event": event,
                    **{
                        k: v
                        for k, v in parse(body).items()
                        if k in ("approval_ref", "alert_id", "expires_at")
                    },
                }
                for cid, at, event, body in recent[:20]
            ]
            report["earlier_responses"] = len(recent) > 20
    active = {c["id"] for c in report["cases"]}
    cases = [c for c in report["cases"] if c.get("related_to") not in active]
    report["review_counts"] = dict(Counter(c["priority"] for c in cases))
    report["linked_signals"] = len(report["cases"]) - len(cases)
    report["inventory"] = [
        {**item, "scope": src["scope"], "source": src["id"]}
        for src in report["coverage"]
        for item in src.get("inventory", [])
    ]
    report["delivery_status"] = {
        "pending": len(report["pending"]),
        "details": queue_state(db, report["pending"], now),
        "receipts_retained": db.execute(
            "SELECT COUNT(*) FROM outbox WHERE receipt IS NOT NULL"
        ).fetchone()[0],
    }
    return report
