"""Opt-in HTTPS delivery for a preapproved, non-email incident intake endpoint.

Preview does no networking. Collection never imports credentials from this transport.
Only the receiver can attest acceptance. Store a short receipt, never the reply body.
"""

import hashlib
import http.client
import os
import re
import secrets
import ssl
import time
from urllib.parse import urlsplit

from ledger import (
    connect,
    has_table,
    hold_reason,
    later_alert,
    log_event,
    mark_delivered,
    outbox,
    setting,
)
from policy import (
    Invalid,
    allowed,
    dump,
    parse,
    read_text,
    require,
    slug,
    stamp,
    string,
    utc,
)

TOKEN = "MONITOR_DELIVERY_TOKEN"
MAX_ATTEMPTS = 5
LEASE_SECONDS = 90
SAFE_PATH = re.compile(r"/[a-zA-Z0-9_./-]{1,256}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CREDENTIAL = re.compile(r"[A-Za-z0-9._~+/=-]{16,4096}")


def load_route(path):
    raw = parse(read_text(path, 32768))
    keys = {"version", "monitor", "route", "endpoint", "scopes", "purpose"}
    allowed(raw, keys, keys)
    require(
        type(raw["version"]) is int
        and raw["version"] == 1
        and raw["purpose"] == "non-email-incident-intake",
        "unsupported-route",
    )
    slug(raw["monitor"])
    slug(raw["route"])
    require(
        isinstance(raw["scopes"], list) and 0 < len(raw["scopes"]) <= 257, "invalid-route-scopes"
    )
    for scope in raw["scopes"]:
        slug(scope)
    require(len(set(raw["scopes"])) == len(raw["scopes"]), "duplicate-route-scope")
    url = string(raw["endpoint"], code="invalid-endpoint")
    require(url.isascii() and not any(ord(c) <= 32 for c in url), "invalid-endpoint")
    try:
        p = urlsplit(url)
        host = p.hostname or ""
    except ValueError:
        raise Invalid("invalid-endpoint") from None
    require(
        p.scheme == "https"
        and host == p.netloc
        and host.count(".") >= 1
        and len(host) < 254
        and all(LABEL.fullmatch(v) for v in host.split("."))
        and host.split(".")[-1].isalpha()
        and not p.fragment
        and not p.query
        and SAFE_PATH.fullmatch(p.path)
        and "//" not in p.path
        and not {".", ".."} & set(p.path.split("/"))
        and url == "https://" + host + p.path,
        "invalid-endpoint",
    )
    # Bind approval to the exact destination, permitted scopes and monitor. Fingerprint is public.
    fp = hashlib.sha256(dump(raw).encode()).hexdigest()
    return {**raw, "fingerprint": fp, "host": host, "path": p.path}


def payload(alert, route):
    fields = (
        "monitor",
        "case_id",
        "queued_at",
        "priority",
        "score",
        "scope",
        "owner",
        "asset",
        "title",
        "outcome",
        "confidence",
        "category",
        "reason",
        "verify_now",
        "proposed_containment",
        "gaps",
        "uncovered_from",
        "uncovered_to",
        "export_through",
        "prior_checkpoint",
        "affected_workloads",
        "affected_workload_count",
        "action_at",
        "expires_at",
        "approval_ref",
        "related_owners",
        "session_match",
    )
    return {
        "version": 1,
        "alert_id": alert["id"],
        "route": route["route"],
        **{k: alert[k] for k in fields if k in alert},
        "evidence": [
            {k: v[k] for k in ("ref", "source", "event", "time", "outcome") if k in v}
            for v in alert.get("evidence", [])[-8:]
        ],
    }


def post(route, body, credential):
    """Exactly one direct POST. No redirect handling, URL parameters, proxies or response logging."""
    conn = None
    try:
        conn = http.client.HTTPSConnection(
            route["host"], timeout=8, context=ssl.create_default_context()
        )
        conn.request(
            "POST",
            route["path"],
            body=dump(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Idempotency-Key": body["alert_id"],
                "Authorization": "Bearer " + credential,
                "Connection": "close",
            },
        )
        res = conn.getresponse()
        if res.status == 429 or res.status in (408, 425) or 500 <= res.status <= 599:
            raw = res.getheader("Retry-After", "")
            if raw and not re.fullmatch(r"[0-9]{1,7}", raw):
                return "review-retry-time", None, 0
            return "temporary", None, int(raw or 0)
        if res.status not in (200, 201, 202):
            return "receiver-rejected", None, 0
        if res.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return "unverified-receipt", None, 0
        raw = res.read(8193)
        require(len(raw) <= 8192, "reply-too-large")
        data = parse(raw)
        require(
            isinstance(data, dict)
            and data.get("accepted") is True
            and data.get("alert_id") == body["alert_id"],
            "unverified-receipt",
        )
        receipt = slug(data.get("receipt"))
        require(credential not in receipt, "unverified-receipt")
        return "accepted", receipt, 0
    except ssl.SSLCertVerificationError:
        return "certificate-rejected", None, 0
    except (OSError, http.client.HTTPException):
        return "temporary", None, 0
    except (Invalid, UnicodeError, TypeError, ValueError):
        return "unverified-receipt", None, 0
    finally:
        if conn is not None:
            conn.close()


def eligible(db, alert, route, now):
    aid = alert["id"]
    if alert["scope"] not in route["scopes"]:
        return "outside-route"
    if (
        has_table(db, "retired")
        and db.execute("SELECT 1 FROM retired WHERE id=?", (aid,)).fetchone()
    ):
        return "retired"
    if not db.execute("SELECT 1 FROM outbox WHERE id=? AND receipt IS NULL", (aid,)).fetchone():
        return "already-accepted"
    hold = hold_reason(db, alert)
    if hold:
        return hold
    row = (
        db.execute("SELECT route,tries,retry,result FROM attempts WHERE id=?", (aid,)).fetchone()
        if has_table(db, "attempts")
        else None
    )
    if row:
        fp, tries, retry, result = row
        if fp != route["fingerprint"]:
            return "route-changed"
        if retry > now:
            return "in-flight" if result == "sending" else "backoff"
        if tries >= MAX_ATTEMPTS or result not in ("sending", "temporary"):
            return "review-delivery-first"
    return "ready"


def control(db, aid, review, now, retire=False):
    """A reviewed retirement is not a receipt. No network use or changes to case status."""
    slug(review)
    row = db.execute(
        "SELECT o.case_id,c.status FROM outbox o JOIN cases c ON c.id=o.case_id WHERE o.id=? AND o.receipt IS NULL",
        (aid,),
    ).fetchone()
    require(
        row and not db.execute("SELECT 1 FROM retired WHERE id=?", (aid,)).fetchone(),
        "unknown-or-retired-alert",
    )
    attempt = db.execute("SELECT retry,result FROM attempts WHERE id=?", (aid,)).fetchone()
    require(not attempt or attempt[1] != "sending" or attempt[0] <= now, "alert-in-flight")
    if retire:
        successor = later_alert(db, aid)
        require(row[1] == "resolved" or (successor and successor[1]), "resolve-case-first")
        db.execute("INSERT INTO retired VALUES(?,?,?)", (aid, now, review))
        action = "retired-undelivered"
    else:
        require(attempt, "no-attempt")
        action = "delivery-reset"
    db.execute("DELETE FROM attempts WHERE id=?", (aid,))
    log_event(db, row[0], now, action, alert_id=aid, ticket=review)
    return {"alert_id": aid, "action": action, "delivered": False}


def deliver(directory, route_path, confirm=None, send=False, limit=10):
    require(1 <= limit <= 20, "invalid-batch-limit")
    route = load_route(route_path)
    if send:
        require(confirm == route["fingerprint"], "route-not-confirmed")
        require(
            not route["host"].endswith((".invalid", ".test", ".example", ".localhost")),
            "example-endpoint",
        )
        credential = string(os.environ.get(TOKEN), CREDENTIAL, "delivery-credential-unavailable")
    else:
        require(not confirm, "preview-only")
    db = connect(directory, create=False, readonly=not send)
    try:
        require(setting(db, "monitor") == route["monitor"], "route-monitor-mismatch")
        items = outbox(db)
        db.commit()
        results = []
        sent = 0
        for a in items:
            aid = a["id"]
            current = int(time.time())
            db.execute("BEGIN IMMEDIATE" if send else "BEGIN")
            status = eligible(db, a, route, current)
            if status == "ready" and sent >= limit:
                status = "batch-limit"
            entry = {"id": aid, "priority": a["priority"], "status": status}
            results.append(entry)
            if status != "ready":
                db.commit()
                continue
            body = payload(a, route)
            sent += 1
            if not send:
                entry["preview"] = body
                db.commit()
                continue
            before = db.execute("SELECT tries FROM attempts WHERE id=?", (aid,)).fetchone()
            n = 1 + (before[0] if before else 0)
            lease = secrets.token_hex(16)
            db.execute(
                "INSERT OR REPLACE INTO attempts VALUES(?,?,?,?,?,'sending')",
                (aid, route["fingerprint"], n, current + LEASE_SECONDS, lease),
            )
            log_event(
                db,
                a["case_id"],
                current,
                "delivery-attempt",
                alert_id=aid,
                route=route["route"],
                attempt=n,
            )
            db.commit()
            # Receipt verification may take time. Keep SQLite available to the next collector.
            entry["attempted_at"] = utc(current)
            outcome, receipt, delay = post(route, body, credential)
            db.execute("BEGIN IMMEDIATE")
            still_owned = db.execute(
                "SELECT 1 FROM attempts WHERE id=? AND lease=?", (aid, lease)
            ).fetchone()
            current = int(time.time())
            if not still_owned:
                entry["status"] = "concurrent-update"
            elif outcome == "accepted":
                mark_delivered(db, aid, receipt, current)
                entry.update(
                    status="accepted",
                    receipt=receipt,
                    confirmed_at=utc(current),
                    queue_to_receipt_seconds=int(current - stamp(a["queued_at"])),
                )
            else:
                retry = (
                    current + max(delay, 60 * 2 ** (n - 1))
                    if outcome == "temporary" and n < MAX_ATTEMPTS
                    else 0
                )
                db.execute(
                    "UPDATE attempts SET result=?,retry=?,lease=NULL WHERE id=?",
                    (outcome, retry, aid),
                )
                log_event(
                    db, a["case_id"], current, "delivery-failed", alert_id=aid, result=outcome
                )
                entry.update(status=outcome, next_attempt_at=utc(retry) if retry else None)
            db.commit()
        remaining = len(outbox(db))
        result = {
            "mode": "send" if send else "preview",
            "monitor": route["monitor"],
            "route": route["route"],
            "fingerprint": route["fingerprint"],
            "endpoint": route["endpoint"],
            "scopes": route["scopes"],
            "pending": remaining,
            "items": results,
        }
        failed = any(
            x["status"] not in ("accepted", "outside-route", "already-accepted") for x in results
        )
        return result, 2 if send and failed else 0
    finally:
        db.close()
