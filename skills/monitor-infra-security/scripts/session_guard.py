"""Operator-managed, single-use holds on one application session. No IAM or provider writes."""

import hashlib
import os
import secrets
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from ledger import connect, hold_reason, log_event, save, setting
from policy import (
    Invalid,
    allowed,
    dump,
    key,
    parse,
    read_text,
    require,
    slug,
    stamp,
    utc,
)
from session_gate import (
    FILE,
    SCHEMA,
    SESSION,
    STANDARD,
    GateUnavailable,
    private_store,
    target_id,
)

ACTIONS = ("data_exfiltration", "approval_bypass")
TARGET = ("monitor", "scope", "realm", "actor", "resource", "session_ref")
FIELDS = {
    *TARGET,
    "version",
    "purpose",
    "ticket",
    "session_class",
    "identity_source",
    "activity_source",
    "action",
    "valid_from",
    "valid_until",
    "hold_seconds",
    "independent_feeds",
    "integration_verified",
}
MAX_AGE = 300
MAX_APPROVALS = 100
DEF = """CREATE TABLE gate.grants (
    id TEXT PRIMARY KEY, target TEXT UNIQUE NOT NULL, session TEXT UNIQUE NOT NULL,
    issued REAL NOT NULL, valid_from REAL NOT NULL, valid_until REAL NOT NULL,
    rule TEXT NOT NULL, activated REAL, expires REAL, released REAL, incident TEXT,
    alert TEXT, release_ticket TEXT
)"""


def remember_context(db, cfg, root, salt, current_refs):
    """Bind an approval to the actual policy and two mandatory, physically distinct files."""
    feeds = {}
    for s in cfg["sources"]:
        spec = cfg["scopes"][s["scope"]]
        if not (
            s["input"] == "file"
            and s["kind"] == "normalized"
            and s.get("realm")
            and s["id"] in spec.get("required_sources", [])
        ):
            continue
        path = Path(root) / s["path"]
        try:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                continue
            feeds[s["id"]] = {
                "scope": s["scope"],
                "realm": s["realm"],
                "file": key(salt, "file", st.st_dev, st.st_ino),
            }
        except (ValueError, OSError):
            continue
    # A watch pass intentionally promotes alerting without changing the trust boundary.
    policy = key(
        salt,
        "guard-policy",
        str(Path(root).resolve()),
        {k: v for k, v in cfg.items() if k != "alert_mode"},
    )
    save(
        db,
        "guard-context",
        dump({"policy": policy, "feeds": feeds, "observed": sorted(current_refs)}),
    )


def identity(db):
    return setting(db, "monitor"), bytes.fromhex(setting(db, "salt"))


@contextmanager
def opened(directory, gate, create=False):
    """Use one rollback-journal transaction for a gate decision and its durable notice."""
    require(os.name == "posix", "unsupported-gate-platform")
    gate = Path(gate)
    db = connect(directory, create=False)
    try:
        monitor, salt = identity(db)
        if create:
            require(not gate.exists() and not gate.is_symlink(), "gate-already-exists")
            gate.mkdir(mode=0o700)
            os.close(os.open(gate / FILE, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
        file = private_store(gate)
        db.commit()
        db.execute("ATTACH DATABASE ? AS gate", (str(file),))
        for name in ("main", "gate"):
            require(
                db.execute(f"PRAGMA {name}.journal_mode").fetchone() == ("delete",),
                "unsupported-journal",
            )
            db.execute(f"PRAGMA {name}.synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        binding = key(salt, "gate", str(file), monitor)
        if create:
            db.execute(
                "CREATE TABLE gate.metadata (version TEXT, monitor TEXT,binding TEXT,instance TEXT)"
            )
            db.execute(
                "INSERT INTO gate.metadata VALUES (?,?,?,?)",
                (SCHEMA, monitor, binding, secrets.token_hex(16)),
            )
            db.execute(DEF)
        parts = db.execute("SELECT version,monitor,binding,instance FROM gate.metadata").fetchall()
        require(
            len(parts) == 1 and parts[0][:3] == (SCHEMA, monitor, binding), "gate-monitor-mismatch"
        )
        require(
            not setting(db, "gate-instance") or setting(db, "gate-instance") == parts[0][3],
            "gate-instance-mismatch",
        )
        if create:
            save(db, "gate-instance", parts[0][3])
        else:
            require(setting(db, "gate-instance") == parts[0][3], "unregistered-gate")
        yield db
        db.commit()
    except GateUnavailable as exc:
        raise Invalid(str(exc)) from None
    finally:
        db.close()


def current(db):
    saved = setting(db, "last_summary")
    raw = setting(db, "guard-context")
    require(saved and raw, "fresh-pilot-required")
    summary = parse(saved)
    require(not summary["demo"] and summary["monitor"] == setting(db, "monitor"), "invalid-pilot")
    return summary, parse(raw)


def check_coverage(summary, context, rule, now, age_limit):
    require(summary["coverage_status"] == "checked-configured-windows", "incomplete-coverage")
    require(0 <= now - stamp(summary["as_of"]) <= age_limit, "fresh-window-required")
    refs = (rule["identity_source"], rule["activity_source"])
    require(refs[0] != refs[1], "independent-feeds-required")
    files = set()
    for sid in refs:
        feed = context["feeds"].get(sid)
        require(
            feed and feed["realm"] == rule["realm"] and feed["scope"] == rule["scope"],
            "unverified-source-binding",
        )
        row = next((s for s in summary["coverage"] if s["id"] == sid), None)
        require(
            row
            and row["checkpoint"]
            and not row["gaps"]
            and 0
            <= now - stamp(row["checkpoint"])
            <= min(age_limit, 60 * row["stale_after_minutes"]),
            "fresh-feeds-required",
        )
        files.add(feed["file"])
    require(len(files) == 2, "independent-feeds-required")


def load_approval(path):
    p = Path(path)
    st = p.lstat()
    require(
        os.name == "posix"
        and stat.S_ISREG(st.st_mode)
        and st.st_nlink == 1
        and st.st_uid == os.geteuid()
        and not stat.S_IMODE(st.st_mode) & 0o077,
        "approval-must-be-private",
    )
    raw = parse(read_text(p, 16384))
    allowed(raw, FIELDS, FIELDS)
    require(
        type(raw["version"]) is int
        and raw["version"] == 1
        and raw["purpose"] == "single-session-hold",
        "invalid-session-approval",
    )
    for field in (
        "monitor",
        "scope",
        "realm",
        "actor",
        "resource",
        "ticket",
        "identity_source",
        "activity_source",
    ):
        slug(raw[field])
    require(
        isinstance(raw["session_ref"], str) and SESSION.fullmatch(raw["session_ref"]),
        "invalid-session-alias",
    )
    require(
        raw["session_class"] == STANDARD
        and raw["independent_feeds"] is True
        and raw["integration_verified"] is True,
        "session-ineligible",
    )
    require(raw["action"] in ACTIONS, "action-ineligible")
    require(
        type(raw["hold_seconds"]) is int and 30 <= raw["hold_seconds"] <= 300,
        "invalid-session-duration",
    )
    require(
        0 < stamp(raw["valid_until"]) - stamp(raw["valid_from"]) <= 3600, "invalid-session-window"
    )
    return raw


def approval(db, path, confirm=None):
    raw = load_approval(path)
    now = time.time()
    summary, context = current(db)
    monitor, salt = identity(db)
    require(raw["monitor"] == monitor, "approval-monitor-mismatch")
    start, end = stamp(raw["valid_from"]), stamp(raw["valid_until"])
    require(start - 3600 <= now < end, "approval-outside-window")
    check_coverage(summary, context, raw, now, MAX_AGE)
    target = target_id(**{k: raw[k] for k in TARGET})
    scope, realm = raw["scope"], raw["realm"]
    actor = key(salt, "actor", scope, realm, raw["actor"])
    resource = key(salt, "asset", scope, raw["resource"])
    session = key(salt, "session_ref", scope, realm, raw["session_ref"])
    rule = {
        k: raw[k]
        for k in (
            "scope",
            "realm",
            "ticket",
            "action",
            "identity_source",
            "activity_source",
            "hold_seconds",
        )
    }
    rule.update(actor=actor, resource=resource, session_ref=session, policy=context["policy"])
    fp = hashlib.sha256(
        dump([SCHEMA, raw, rule, setting(db, "gate-instance")]).encode()
    ).hexdigest()
    gid = fp[:20]
    require(
        not db.execute(
            "SELECT 1 FROM gate.grants WHERE target=? OR session=?", (target, session)
        ).fetchone(),
        "session-already-enrolled",
    )
    result = {
        "mode": "preview",
        "monitor": monitor,
        "approval_ref": gid,
        "fingerprint": fp,
        "action": raw["action"],
        "scope": scope,
        "realm": realm,
        "ticket": raw["ticket"],
        "actor_ref": actor,
        "resource_ref": resource,
        "session_alias_ref": session,
        "hold_seconds": raw["hold_seconds"],
        "valid_from": utc(start),
        "valid_until": utc(end),
        "holds_created": 0,
    }
    if confirm is not None:
        require(confirm == fp, "approval-not-confirmed")
        require(
            db.execute(
                "SELECT COUNT(*) FROM gate.grants WHERE released IS NULL AND valid_until>?", (now,)
            ).fetchone()[0]
            < MAX_APPROVALS,
            "approval-capacity",
        )
        db.execute(
            "INSERT INTO gate.grants (id,target,session,issued,valid_from,valid_until,rule) VALUES (?,?,?,?,?,?,?)",
            (gid, target, session, now, start, end, dump(rule)),
        )
        result["mode"] = "approved"
    return result


def candidate(db, rule, context, issued, now):
    """Require two current exporter observations and an accepted, matching P1 envelope."""
    _, salt = identity(db)
    seen = set(context["observed"])
    matched = {}
    for (payload,) in db.execute(
        "SELECT payload FROM events WHERE at BETWEEN ? AND ?", (now - MAX_AGE, now)
    ):
        item = parse(payload)
        if item.get("actor") != rule["actor"] or item["scope"] != rule["scope"]:
            continue
        if item["category"] == "emergency_access" and not item["closed"]:
            return None, "emergency-context"
        if item["at"] < issued or any(item.get(k) != rule[k] for k in ("resource", "session_ref")):
            continue
        if (
            item["closed"]
            or item["confidence"] != "high"
            or item["severity"] not in ("high", "critical")
            or key(salt, "observed", item) not in seen
        ):
            continue
        if (
            item["category"] == "account_compromise"
            and item["source"] == rule["identity_source"]
            and item["outcome"] in ("observed", "success")
        ) or (
            item["category"] == rule["action"]
            and item["source"] == rule["activity_source"]
            and item["outcome"] == "success"
        ):
            matched[item["ref"]] = item
    if len(matched) < 2:
        return None, "awaiting-corroboration"
    for status, packed in db.execute("SELECT status,payload FROM cases WHERE status!='resolved'"):
        case = parse(packed)
        if (
            case.get("session_match") != "same-alias"
            or case["category"] != "identity_sequence"
            or case["priority"] != "P1"
            or case["confidence"] != "high"
            or status.startswith("verify-")
            or case.get("related_to")
            or case.get("review", {}).get("stage") in ("contained", "monitoring")
        ):
            continue
        proofs = case["proofs"]
        if len(proofs) < 2:
            continue
        first, last = [matched.get(p["ref"]) for p in proofs[-2:]]
        if (
            not first
            or not last
            or first["category"] != "account_compromise"
            or last["category"] != rule["action"]
        ):
            continue
        if not (issued <= first["at"] < last["at"] == case["last"] <= now):
            continue
        latest = db.execute(
            "SELECT receipt,payload,queued FROM outbox WHERE case_id=? AND id NOT IN "
            "(SELECT id FROM notices) ORDER BY rowid DESC LIMIT 1",
            (case["id"],),
        ).fetchone()
        if not latest or not latest[0] or not last["at"] <= latest[2] <= now:
            return None, "responder-receipt-required"
        alert = parse(latest[1])
        if (
            alert["category"] != "identity_sequence"
            or alert["priority"] != "P1"
            or alert["confidence"] != "high"
            or alert["evidence"] != proofs
            or hold_reason(db, alert)
        ):
            return None, "receipt-evidence-mismatch"
        return (case, alert), "matched"
    return None, "no-current-sequence"


def notice(db, gid, original, now, end, released=False):
    """Persist the operator notice and local decision in the very same transaction."""
    monitor, salt = identity(db)
    cid = original["case_id"]
    event = "session_release" if released else "session_hold"
    aid = key(salt, "response", gid, event)
    title = (
        "Application session hold released early"
        if released
        else "Temporary application session hold recorded"
    )
    verify = (
        "Check the application's access audit and independent recovery process. "
        if released
        else "Verify the application actually enforced the hold and other sessions still work. "
    )
    verify += (
        "Check the gate status and the original incident. Expiry alone does not resolve the case."
    )
    msg = {
        "monitor": monitor,
        "id": aid,
        "case_id": cid,
        "priority": "P1",
        "score": original["score"],
        "owner": original["owner"],
        "scope": original["scope"],
        "asset": original["asset"],
        "evidence": original["evidence"],
        "confidence": "high",
        "outcome": "observed",
        "queued_at": utc(now),
        "action_at": utc(now),
        "expires_at": utc(end),
        "approval_ref": gid,
        "reason": "response-recorded",
        "title": title,
        "category": event,
        "verify_now": verify,
        "proposed_containment": "Review any other sessions or grants independently. No provider account, payment or credential was changed.",
    }
    db.execute("INSERT INTO notices VALUES (?)", (aid,))
    db.execute("INSERT INTO outbox VALUES (?,?,?,NULL,?)", (aid, cid, now, dump(msg)))
    log_event(db, cid, now, event, alert_id=aid, approval_ref=gid, expires_at=utc(end))
    return aid


def evaluate(directory, gate):
    with opened(directory, gate) as db:
        summary, context = current(db)
        now = time.time()
        results = []
        holds = 0
        review = False
        rows = db.execute(
            "SELECT id,issued,valid_from,valid_until,rule FROM gate.grants "
            "WHERE activated IS NULL AND released IS NULL AND valid_until>? ORDER BY issued",
            (now,),
        ).fetchall()
        require(len(rows) <= MAX_APPROVALS, "approval-capacity")
        for gid, issued, start, end, packed in rows:
            rule = parse(packed)
            item = {"approval_ref": gid}
            results.append(item)
            if start > now:
                item["status"] = "not-started"
                continue
            if now < issued:
                item["status"] = "clock-uncertain"
                review = True
                continue
            if rule["policy"] != context["policy"]:
                item["status"] = "policy-changed"
                review = True
                continue
            try:
                check_coverage(summary, context, rule, now, 60)
            except Invalid as exc:
                item["status"] = str(exc)
                review = True
                continue
            hit, reason = candidate(db, rule, context, max(start, issued), now)
            if hit is None:
                item["status"] = reason
                review |= reason in (
                    "receipt-evidence-mismatch",
                    "responder-receipt-required",
                    "emergency-context",
                )
                continue
            case, alert = hit
            cutoff = min(end, case["last"] + rule["hold_seconds"])
            at = time.time()
            if not (now <= at < cutoff and at - stamp(summary["as_of"]) <= 60):
                item["status"] = "too-late-for-hold"
                review = True
                continue
            size = db.execute(
                "UPDATE gate.grants SET activated=?,expires=?,incident=?,alert=? "
                "WHERE id=? AND released IS NULL AND activated IS NULL",
                (at, cutoff, case["id"], alert["id"], gid),
            ).rowcount
            require(size == 1, "approval-state-changed")
            aid = notice(db, gid, alert, at, cutoff)
            item.update(
                status="hold-recorded",
                expires_at=utc(cutoff),
                incident=case["id"],
                notice=aid,
                application_enforcement_verified=False,
            )
            holds += 1
        return {
            "mode": "evaluate",
            "holds_created": holds,
            "decisions": results,
            "needs_review": review,
        }


def release(db, gid, ticket):
    slug(ticket)
    row = db.execute(
        "SELECT activated,expires,alert,released,valid_until FROM gate.grants WHERE id=?", (gid,)
    ).fetchone()
    require(row, "unknown-session-approval")
    activated, end, aid, released, until = row
    now = time.time()
    if released is not None:
        return {"approval_ref": gid, "status": "already-released"}
    if now >= (end if activated else until):
        return {"approval_ref": gid, "status": "expired"}
    db.execute("UPDATE gate.grants SET released=?,release_ticket=? WHERE id=?", (now, ticket, gid))
    if not activated:
        return {"approval_ref": gid, "status": "approval-cancelled"}
    saved = db.execute("SELECT payload FROM outbox WHERE id=?", (aid,)).fetchone()
    require(saved, "missing-original-notice")
    alert = parse(saved[0])
    log_event(db, alert["case_id"], now, "operator-release", approval_ref=gid, ticket=ticket)
    return {
        "approval_ref": gid,
        "status": "released",
        "notice": notice(db, gid, alert, now, end, True),
    }


def status(db):
    now = time.time()
    rows = []
    for gid, issued, start, end, activated, expires, released, incident in db.execute(
        "SELECT id,issued,valid_from,valid_until,activated,expires,released,incident "
        "FROM gate.grants ORDER BY issued DESC LIMIT 101"
    ):
        state = (
            "released"
            if released is not None
            else "expired"
            if now >= (expires or end)
            else "hold-recorded"
            if activated
            else "approved"
            if now >= start
            else "not-started"
        )
        rows.append(
            {
                "approval_ref": gid,
                "state": state,
                "issued": utc(issued),
                "expires_at": utc(expires or end),
                "incident": incident,
            }
        )
    return {
        "monitor": setting(db, "monitor"),
        "approvals": rows[:100],
        "older_entries": len(rows) > 100,
        "application_enforcement_verified": False,
    }


def options(p):
    p.add_argument(
        "operation", choices=("init", "preview", "approve", "evaluate", "status", "release")
    )
    p.add_argument("--gate-dir", type=Path, required=True)
    p.add_argument("--policy", type=Path)
    p.add_argument("--confirm")
    p.add_argument("--id")
    p.add_argument("--review")


def execute(args):
    op = args.operation
    extras = {k for k in ("policy", "confirm", "id", "review") if getattr(args, k) is not None}
    require(
        extras
        == {
            "preview": {"policy"},
            "approve": {"policy", "confirm"},
            "release": {"id", "review"},
        }.get(op, set()),
        "invalid-guard-options",
    )
    if op == "evaluate":
        result = evaluate(args.state_dir, args.gate_dir)
        return result, 2 if result["needs_review"] or result["holds_created"] else 0
    with opened(args.state_dir, args.gate_dir, op == "init") as db:
        if op in ("preview", "approve"):
            return approval(db, args.policy, args.confirm), 0
        if op == "release":
            return release(db, args.id, args.review), 0
        return status(db), 0
