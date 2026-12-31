"""Single-writer SQLite ledger. Alert intent and incident changes commit together."""

import os
import sqlite3
import stat
import time
from pathlib import Path

from policy import DAY, HISTORY, dump, key, parse, require, slug, utc

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, binding TEXT, checkpoint REAL)",
    "CREATE TABLE IF NOT EXISTS events (ref TEXT PRIMARY KEY, at REAL NOT NULL, payload TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, status TEXT, updated REAL, notified REAL, payload TEXT)",
    "CREATE TABLE IF NOT EXISTS outbox (id TEXT PRIMARY KEY, case_id TEXT, queued REAL, receipt TEXT, payload TEXT)",
    "CREATE TABLE IF NOT EXISTS reviews (case_id TEXT, reviewed REAL, ticket TEXT)",
    "CREATE TABLE IF NOT EXISTS timeline (seq INTEGER PRIMARY KEY, case_id TEXT, at REAL, event TEXT, body TEXT)",
    "CREATE INDEX IF NOT EXISTS timeline_case ON timeline(case_id,seq)",
    "CREATE INDEX IF NOT EXISTS timeline_response ON timeline(seq) WHERE event IN ('session_hold','session_release')",
    "CREATE INDEX IF NOT EXISTS event_time ON events(at)",
    "CREATE INDEX IF NOT EXISTS outbox_case ON outbox(case_id,queued)",
    "CREATE INDEX IF NOT EXISTS outbox_receipt ON outbox(receipt,queued)",
    "CREATE TABLE IF NOT EXISTS retired (id TEXT PRIMARY KEY, at REAL, ticket TEXT)",
    "CREATE TABLE IF NOT EXISTS notices (id TEXT PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, route TEXT, tries INTEGER, retry REAL, lease TEXT, result TEXT)",
)


def connect(folder=None, create=True, readonly=False):
    require(not readonly or (not create and folder is not None), "invalid-open-mode")
    path = ":memory:"
    if folder is not None:
        p = Path(folder)
        if create:
            p.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(p.is_dir() and not p.is_symlink(), "invalid-state-directory")
        dest = p / "monitor.sqlite3"
        require(not dest.is_symlink() and (create or dest.is_file()), "state-unavailable")
        if os.name == "posix":
            for entry in (p, dest):
                if entry.exists():
                    st = entry.stat()
                    require(
                        st.st_uid == os.geteuid() and not (stat.S_IMODE(st.st_mode) & 0o077),
                        "state-must-be-private",
                    )
                    if entry == dest:
                        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "invalid-ledger")
        path = dest.resolve().as_uri() + "?mode=ro" if readonly else str(dest)
    db = sqlite3.connect(path, timeout=2, isolation_level=None, uri=readonly)
    try:
        if not readonly and folder is not None and os.name == "posix":
            os.chmod(path, 0o600)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN" if readonly else "BEGIN IMMEDIATE")
        if not create:
            require(
                setting(db, "schema") == "1" and setting(db, "monitor"), "ledger-version-mismatch"
            )
        if not readonly:
            for stmt in SCHEMA:
                db.execute(stmt)
        return db
    except Exception:
        db.close()
        raise


def setting(db, name, default=None):
    row = db.execute("SELECT value FROM settings WHERE name=?", (name,)).fetchone()
    return row[0] if row else default


def save(db, name, value):
    db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (name, str(value)))


def bind(db, monitor, now):
    if setting(db, "monitor") is None:
        save(db, "monitor", monitor)
        save(db, "schema", 1)
        save(db, "salt", os.urandom(32).hex())
    require(setting(db, "monitor") == monitor, "monitor-mismatch")
    require(setting(db, "schema") == "1", "ledger-version-mismatch")
    prev = float(setting(db, "last_run", 0))
    require(prev <= now, "clock-moved-backwards")
    save(db, "last_run", now)
    db.execute("DELETE FROM events WHERE at<?", (now - HISTORY,))
    db.execute("DELETE FROM outbox WHERE receipt IS NOT NULL AND queued<?", (now - 30 * DAY,))
    db.execute(
        "DELETE FROM cases WHERE status='resolved' AND updated<? AND id NOT IN (SELECT case_id FROM outbox WHERE receipt IS NULL)",
        (now - 30 * DAY,),
    )
    db.execute("DELETE FROM reviews WHERE reviewed<?", (now - 90 * DAY,))
    db.execute("DELETE FROM timeline WHERE at<?", (now - 90 * DAY,))
    db.execute(
        "DELETE FROM outbox WHERE id IN (SELECT id FROM retired WHERE at<?)", (now - 30 * DAY,)
    )
    db.execute("DELETE FROM retired WHERE at<?", (now - 30 * DAY,))
    db.execute("DELETE FROM attempts WHERE id NOT IN (SELECT id FROM outbox WHERE receipt IS NULL)")
    db.execute("DELETE FROM notices WHERE id NOT IN (SELECT id FROM outbox)")
    return bytes.fromhex(setting(db, "salt")), prev


def pending_filter(db):
    return (
        "receipt IS NULL AND id NOT IN (SELECT id FROM retired)"
        if has_table(db, "retired")
        else "receipt IS NULL"
    )


def outbox(db):
    items = [
        parse(r[0]) for r in db.execute("SELECT payload FROM outbox WHERE " + pending_filter(db))
    ]
    return sorted(items, key=lambda a: (a["priority"], -a.get("score", 0), a["queued_at"], a["id"]))


def later_alert(db, aid):
    """Newest alert for the same case. Use insertion order for same-second updates."""
    skip = " AND b.id NOT IN (SELECT id FROM notices)" if has_table(db, "notices") else ""
    return db.execute(
        "SELECT b.id,b.receipt FROM outbox a JOIN outbox b ON a.case_id=b.case_id "
        "WHERE a.id=? AND b.rowid>a.rowid " + skip + " ORDER BY b.rowid DESC LIMIT 1",
        (aid,),
    ).fetchone()


def hold_reason(db, alert):
    """A pending alert can outlive the facts or review that originally justified it."""
    # A factual response notice remains deliverable after case closure or early release.
    if alert.get("category") in ("session_hold", "session_release"):
        return None
    current = db.execute(
        "SELECT c.status,c.notified,c.payload,o.queued FROM cases c "
        "JOIN outbox o ON c.id=o.case_id WHERE o.id=? AND c.id=?",
        (alert["id"], alert["case_id"]),
    ).fetchone()
    if not current or current[0] == "resolved" or current[0].startswith("verify-"):
        return "review-case-first"
    if (current[1] is not None and current[1] > current[3]) or later_alert(db, alert["id"]):
        return "superseded"
    case = parse(current[2])
    if case.get("related_to"):
        related = db.execute(
            "SELECT status FROM cases WHERE id=?", (case["related_to"],)
        ).fetchone()
        if related and related[0] != "resolved" and not related[0].startswith("verify-"):
            return "grouped-review"
    # An immutable payload must never be silently repurposed for a different owner or context.
    if (
        case.get("priority") != alert["priority"]
        or case.get("asset") != alert["asset"]
        or case["context"]["owner"] != alert["owner"]
    ):
        return "review-case-first"
    return None


def queue_state(db, items, now):
    details = {}
    attempts = (
        {row[0]: row[1:] for row in db.execute("SELECT id,tries,retry,result FROM attempts")}
        if has_table(db, "attempts")
        else {}
    )
    for alert in items:
        aid = alert["id"]
        hold = hold_reason(db, alert)
        item = {}
        if hold:
            item["hold"] = hold
        if aid in attempts:
            total, retry, last = attempts[aid]
            item.update(attempts=total, last_result=last)
            if retry > now:
                item["retry_after"] = utc(retry)
        if item:
            details[aid] = item
    return details


def log_event(db, case_id, at, event, **body):
    db.execute(
        "INSERT INTO timeline(case_id,at,event,body) VALUES(?,?,?,?)",
        (case_id, at, event, dump(body)),
    )


def has_table(db, name):
    return (
        db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        is not None
    )


def history(db, case_id, limit=100):
    row = db.execute("SELECT status,updated,payload FROM cases WHERE id=?", (case_id,)).fetchone()
    log = []
    if has_table(db, "timeline"):
        for seq, ts, event, body in db.execute(
            "SELECT seq,at,event,body FROM timeline WHERE case_id=? ORDER BY seq DESC LIMIT ?",
            (case_id, limit + 1),
        ):
            log.append({"seq": seq, "at": utc(ts), "event": event, **parse(body)})
    require(row or log, "unknown-case")
    return {
        "monitor": setting(db, "monitor"),
        "case_id": case_id,
        "state": row[0] if row else "archived",
        "case": present(parse(row[2])) if row else None,
        "earlier_entries": len(log) > limit,
        "timeline": list(reversed(log[:limit])),
    }


def review(db, case_id, stage, ticket, now):
    slug(ticket)
    require(stage in ("investigating", "contained", "monitoring"), "invalid-review-stage")
    row = db.execute("SELECT status,payload FROM cases WHERE id=?", (case_id,)).fetchone()
    require(row and row[0] != "resolved", "unknown-or-resolved-case")
    c = parse(row[1])
    info = {"stage": stage, "review": ticket, "at": utc(now)}
    if (c.get("review", {}).get("stage"), c.get("review", {}).get("review")) != (stage, ticket):
        c["review"] = info
        log_event(db, case_id, now, "review", stage=stage, ticket=ticket)
        db.execute("UPDATE cases SET updated=?,payload=? WHERE id=?", (now, dump(c), case_id))
    return {"case_id": case_id, **c["review"], "pending_alerts_unchanged": True}


def backup(db, directory):
    target = Path(directory)
    require(not target.exists() and not target.is_symlink(), "backup-target-exists")
    target.mkdir(parents=True, mode=0o700)
    file = target / "monitor.sqlite3"
    dst = sqlite3.connect(str(file))
    try:
        db.backup(dst)
        require(dst.execute("PRAGMA quick_check").fetchone() == ("ok",), "backup-integrity-failed")
        require(setting(dst, "monitor") == setting(db, "monitor"), "backup-monitor-mismatch")
    finally:
        dst.close()
    if os.name == "posix":
        file.chmod(0o600)
    return {
        "monitor": setting(db, "monitor"),
        "last_run": utc(float(setting(db, "last_run"))),
        "integrity": "ok",
        "contains_private_state": True,
    }


def mark_delivered(db, alert_id, receipt, now=None):
    slug(receipt)
    require(
        not db.execute("SELECT 1 FROM retired WHERE id=?", (alert_id,)).fetchone(), "alert-retired"
    )
    row = db.execute("SELECT receipt,case_id FROM outbox WHERE id=?", (alert_id,)).fetchone()
    require(row is not None, "unknown-alert")
    require(row[0] is None or row[0] == receipt, "receipt-conflict")
    if row[0] is None:
        log_event(
            db,
            row[1],
            int(time.time()) if now is None else now,
            "receipt",
            alert_id=alert_id,
            receipt=receipt,
        )
    db.execute("UPDATE outbox SET receipt=? WHERE id=?", (receipt, alert_id))
    db.execute("DELETE FROM attempts WHERE id=?", (alert_id,))
    return {"acknowledged": alert_id, "receipt": receipt}


def resolve(db, case_id, ticket, now):
    slug(ticket)
    row = db.execute("SELECT status FROM cases WHERE id=?", (case_id,)).fetchone()
    require(row is not None and row[0] != "resolved", "unknown-or-resolved-case")
    db.execute("UPDATE cases SET status='resolved',updated=? WHERE id=?", (now, case_id))
    db.execute("INSERT INTO reviews VALUES (?,?,?)", (case_id, now, ticket))
    log_event(db, case_id, now, "resolved", ticket=ticket)
    return {"resolved": case_id, "review": ticket, "pending_alerts_unchanged": True}


def present(case):
    return {**case, "first": utc(case["first"]), "last": utc(case["last"])}


def reconcile(db, candidates, changed, inactive, now, cfg, salt):
    old = {r[0]: (r[1], r[2], r[3], parse(r[4])) for r in db.execute("SELECT * FROM cases")}
    pending = {
        r[0]
        for r in db.execute(
            "SELECT case_id FROM outbox WHERE id NOT IN (SELECT id FROM notices) AND "
            + pending_filter(db)
        )
    }
    results, new_alerts, observations = [], [], []

    def enqueue(case, reason):
        aid = key(
            salt,
            "alert",
            case["id"],
            reason,
            now,
            case["last"],
            case["score"],
            case["count"],
            case.get("gaps"),
            case.get("workload_set_ref"),
            [p["ref"] for p in case["proofs"]],
        )
        alert = {
            "id": aid,
            "monitor": cfg["monitor"],
            "case_id": case["id"],
            "category": case["category"],
            "queued_at": utc(now),
            "reason": reason,
            "priority": case["priority"],
            "score": case["score"],
            "scope": case["scope"],
            "owner": case["context"]["owner"],
            "asset": case["asset"],
            "title": case["title"],
            "confidence": case["confidence"],
            "outcome": case["outcome"],
            "evidence": case["proofs"],
            "verify_now": case["advice"]["verify_now"],
            "proposed_containment": case["advice"]["proposed_containment"],
        }
        if case.get("session_match"):
            alert["session_match"] = case["session_match"]
        if case.get("related_cases"):
            alert["related_cases"] = case["related_cases"]
            alert["related_owners"] = case["related_owners"]
        if case.get("gaps"):
            alert["gaps"] = case["gaps"]
            for k in (
                "uncovered_from",
                "uncovered_to",
                "export_through",
                "prior_checkpoint",
                "affected_workloads",
                "affected_workload_count",
            ):
                if k in case:
                    alert[k] = case[k]
        created = db.execute(
            "INSERT OR IGNORE INTO outbox VALUES (?,?,?,NULL,?)",
            (aid, case["id"], now, dump(alert)),
        )
        if not created.rowcount:
            return
        log_event(
            db, case["id"], now, "queued", alert_id=aid, reason=reason, priority=case["priority"]
        )
        new_alerts.append(aid)

    for cid in sorted(set(candidates) | set(old)):
        prior = old.get(cid)
        case = candidates.get(cid)
        if case is None and prior and prior[0] == "resolved":
            continue
        status, updated, notified, previous = prior or (None, now, None, None)
        if case is None:
            case = previous
            if case["category"] == "coverage":
                state = "verify-recovery"
            elif any(p["ref"] in inactive for p in case["proofs"]):
                state = "verify-source-closure"
            else:
                state = "verify-current-state"
        else:
            gap = case["category"] == "coverage"
            new_evidence = any(p["ref"] in changed for p in case["proofs"])
            if previous and gap:
                case["first"] = previous["first"]
                case["count"] = previous["count"] + 1
            worse = previous and (
                case["priority"] < previous["priority"]
                or (case["immediate"] and not previous["immediate"])
            )
            if not previous:
                state = "new"
            elif status in ("verify-source-closure", "verify-current-state"):
                state = "reopened"
            elif status == "resolved":
                if not gap and not new_evidence and not worse and case["last"] <= previous["last"]:
                    continue
                state = "reopened"
            elif worse:
                state = "escalated"
            elif gap and (
                case["gaps"] != previous.get("gaps")
                or status == "verify-recovery"
                or case.get("workload_set_ref") != previous.get("workload_set_ref")
            ):
                state = "changed-gap"
            elif not gap and (
                new_evidence
                or case["score"] != previous["score"]
                or case["last"] > previous["last"]
            ):
                state = "updated"
            else:
                state = "ongoing"
            if not previous and case["priority"] == "P4" and not case["immediate"]:
                if new_evidence:
                    observations.append(present(case))
                continue
            if previous:
                case["first"] = min(case["first"], previous["first"])
        if state.startswith("verify-"):
            if state != status:
                updated = now
        elif state != "ongoing":
            updated = now
        if (
            previous
            and previous.get("review")
            and state not in ("reopened", "escalated", "changed-gap")
        ):
            case["review"] = previous["review"]
        if state not in ("ongoing",) and (not state.startswith("verify-") or status != state):
            log_event(
                db,
                cid,
                now,
                state,
                priority=case["priority"],
                score=case["score"],
                references=[p["ref"] for p in case["proofs"]],
                gaps=case.get("gaps", []),
            )
        # Do not withdraw queued alerts. Re-page on escalation even while an earlier message is pending.
        if case["immediate"] and not case.get("related_to") and not state.startswith("verify-"):
            send_reason = (
                state if state in ("new", "reopened", "escalated", "changed-gap") else None
            )
            if (
                state == "updated"
                and new_evidence
                and (cid not in pending or cfg.get("alert_mode") == "proactive")
            ):
                if case["priority"] == "P1":
                    send_reason = "new-critical-evidence"
                elif cfg.get("alert_mode") == "proactive":
                    send_reason = "new-evidence"
            if (
                not send_reason
                and cid not in pending
                and (notified is None or now - notified >= cfg["remind_minutes"] * 60)
            ):
                send_reason = "reminder"
            if send_reason:
                enqueue(case, send_reason)
                notified = now
        db.execute(
            "INSERT OR REPLACE INTO cases VALUES (?,?,?,?,?)",
            (cid, state, updated, notified, dump(case)),
        )
        results.append({**present(case), "state": state, "last_change": utc(updated)})
    results.sort(key=lambda c: (c["state"].startswith("verify-"), -c["score"], c["id"]))
    observations.sort(key=lambda c: (-c["score"], c["id"]))
    return results, new_alerts, observations
