"""One supervised pass. Commit collection first, then use only explicitly enabled integrations."""

import time

from delivery import deliver
from ledger import connect, outbox, setting
from operations import enrich
from policy import Invalid, require, stamp, utc


def boundary_report(cfg, coverage):
    """Expose what the operator actually declared. Never infer inventory from a quiet log."""
    result = []
    for name, scope in cfg["scopes"].items():
        sources = [s for s in coverage if s["scope"] == name]
        required = set(scope.get("required_sources", []))
        assets = list(scope.get("assets", {}).values())
        baselines = [asset["deployment"] for asset in assets if "deployment" in asset]
        required.update(b["source"] for b in baselines)
        checked = {s["id"] for s in sources if not s["gaps"] and s["checkpoint"]}
        missing = sorted(required - checked)
        warnings = []
        if any(
            s["kind"] == "github-audit" and s["scope"] == name and not s.get("organization")
            for s in cfg["sources"]
        ):
            warnings.append("unpinned-github-organization")
        if not required:
            warnings.append("expected-feeds-undeclared")
        if not assets:
            warnings.append("asset-inventory-undeclared")
        if not baselines:
            warnings.append("running-versions-unchecked")
        if scope.get("owner", "unassigned") == "unassigned":
            warnings.append("owner-unassigned")
        result.append(
            {
                "scope": name,
                "owner": scope.get("owner", "unassigned"),
                "configured_sources": len(sources),
                "checked_sources": len(checked),
                "required_unverified": missing,
                "declared_assets": len(assets),
                "deployment_baselines": len(baselines),
                "limits": warnings,
            }
        )
    return result


def handoff(report, now):
    pending = report["pending"]
    details = report["delivery_status"]["details"]
    blocked, ready, waiting = [], [], []
    for a in pending:
        aid = a["id"]
        state = details.get(aid, {})
        if state.get("hold") or state.get("last_result") not in (None, "temporary", "sending"):
            blocked.append(aid)
        elif state.get("retry_after") or state.get("last_result") == "sending":
            waiting.append(aid)
        else:
            ready.append(aid)
    active = {c["id"] for c in report["cases"]}
    urgent = [
        c["id"]
        for c in report["cases"]
        if c["priority"] in ("P1", "P2")
        and not c["state"].startswith("verify-")
        and c.get("related_to") not in active
    ]
    deadline = min(
        (stamp(a["queued_at"]) + report["delivery_sla_minutes"] * 60 for a in pending), default=None
    )
    return {
        "urgent_cases": urgent,
        "unconfirmed_alerts": len(pending),
        "review_before_delivery": blocked,
        "waiting_or_in_flight": waiting,
        "pending_review": ready,
        "earliest_receipt_due": utc(deadline) if deadline else None,
        "receipt_due_in_seconds": int(deadline - now) if deadline else None,
        "next_expected_window": utc(stamp(report["as_of"]) + report["interval_minutes"] * 60),
        "scheduler_verified": False,
        "next_action": (
            "Use the approved fallback for delivery or coverage failures. Check receiver history before any retry."
            if report["health"]["reasons"] or blocked or report.get("watch_errors")
            else "Verify receipt through the authorized channel. Keep unconfirmed alerts in the queue."
            if pending
            else "Check urgent cases with the responsible on-call role and verify containment independently."
            if urgent
            else "Review scope limits and the next host heartbeat. Keep native urgent alerts enabled."
        ),
    }


def finish(report, cfg, args):
    """A route or guard failure must never hide already collected incidents."""
    errors = []
    attempts = []
    report["watch_errors"] = errors
    report["boundaries"] = boundary_report(cfg, report["coverage"])
    report["notification_passes"] = attempts
    report["session_response"] = {"mode": "off", "holds_created": 0}
    total = 0

    def send_pass():
        nonlocal total
        try:
            require(
                args.route is not None or not (args.send or args.confirm_route), "route-required"
            )
            if args.route is None:
                return
            result, code = deliver(
                args.state_dir, args.route, args.confirm_route, args.send, args.limit
            )
            if code:
                errors.append("delivery-incomplete")
            if (
                args.gate_dir is not None
                and args.send
                and any(
                    boundary["scope"] not in result["scopes"] for boundary in report["boundaries"]
                )
            ):
                errors.append("gate-requires-complete-route")
            items = [
                {
                    k: item[k]
                    for k in (
                        "id",
                        "status",
                        "priority",
                        "attempted_at",
                        "confirmed_at",
                        "queue_to_receipt_seconds",
                    )
                    if k in item
                }
                for item in result["items"]
            ]
            attempts.append(
                {
                    "mode": result["mode"],
                    "route": result["route"],
                    "fingerprint": result["fingerprint"],
                    "items": items,
                }
            )
            if args.send:
                report["delivery"] = "authorized-intake"
                total += sum(x["status"] == "accepted" for x in items)
        except Invalid as e:
            errors.append(str(e))
        except Exception:
            errors.append("delivery-unavailable-check-receiver")

    send_pass()
    if args.gate_dir is not None and (errors or (args.route is not None and not args.send)):
        errors.append("session-response-needs-review")
        report["session_response"] = {
            "mode": "skipped",
            "holds_created": 0,
            "reason": "delivery-error-or-preview",
        }
    elif args.gate_dir is not None:
        try:
            from session_guard import evaluate

            update = evaluate(args.state_dir, args.gate_dir)
            report["session_response"] = update
            report["new_alert_ids"].extend(
                entry["notice"] for entry in update["decisions"] if "notice" in entry
            )
            if update["holds_created"] and args.send:
                send_pass()
            if update.get("needs_review"):
                errors.append("session-response-needs-review")
        except Exception as e:
            errors.append(str(e) if isinstance(e, Invalid) else "gate-unavailable")
            report["session_response"] = {"mode": "unverified", "holds_created": None}
    report["confirmed_deliveries"] = total
    report["external_actions"] = total
    report["queue_verified_after_actions"] = False
    now = int(time.time())
    try:
        db = connect(args.state_dir, create=False, readonly=True)
        try:
            require(
                setting(db, "monitor") == report["monitor"]
                and float(setting(db, "last_run")) == stamp(report["as_of"]),
                "newer-window-committed",
            )
            report["pending"] = outbox(db)
            enrich(db, report, now)
            report["queue_verified_after_actions"] = True
        finally:
            db.close()
    except Exception:
        errors.append("recheck-current-queue-before-retry")
    report["frontline"] = handoff(report, now)
    return (
        2
        if (
            errors
            or report["pending"]
            or report["frontline"]["urgent_cases"]
            or report["health"]["reasons"]
        )
        else 0
    )
