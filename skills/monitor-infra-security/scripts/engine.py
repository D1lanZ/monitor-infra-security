"""One bounded collection and triage cycle. The caller commits or rolls back the whole cycle."""

from collections import Counter

from adapters import normalize
from collect import collect
from intelligence import read_catalog
from ledger import bind, outbox, present, reconcile, save, setting
from operations import enrich
from policy import (
    DEFAULTS,
    HISTORY,
    RELEASE,
    Invalid,
    dump,
    key,
    parse,
    require,
    stamp,
    utc,
)
from response import advice
from triage import Policy


def issue(salt, name, scope, gaps, now, ctx):
    return {
        "id": key(salt, "coverage", scope, name),
        "category": "coverage",
        "scope": scope,
        "title": "Monitoring coverage needs attention",
        "priority": "P2",
        "score": 70,
        "weights": {"visibility-gap": 70},
        "confidence": "high",
        "immediate": True,
        "asset": name,
        "context": {k: ctx.get(k, v) for k, v in DEFAULTS.items()},
        "family": "coverage",
        "outcome": "observed",
        "subject": None,
        "count": 1,
        "first": now,
        "last": now,
        "proofs": [],
        "gaps": sorted(gaps),
        "ticket": None,
        "cve": None,
        "source_severity": None,
    }


def record(db, event, changed, inactive, gaps):
    ref = event["ref"]
    packed = dump(event)
    previous = db.execute("SELECT at,payload FROM events WHERE ref=?", (ref,)).fetchone()
    enriched = False
    if previous:
        if previous[0] > event["at"] or previous[1] == packed:
            return False
        past = parse(previous[1])
        # Additional origin metadata must not turn upgrading an existing ledger into a new incident.
        if (
            previous[0] == event["at"]
            and {k: v for k, v in event.items() if k not in ("origin", "auth_reason")} == past
        ):
            enriched = True
        if (
            event["category"] in ("deployment_drift", "untracked_deployment")
            and {**past, "at": event["at"]} == event
        ):
            enriched = True
        if previous[0] == event["at"]:
            # Risk can be reassessed after a sign-in. Its subject must still be identical.
            same_subject = all(past[k] == event[k] for k in ("actor", "resource", "cve"))
            categories = {past["category"], event["category"]}
            risk_update = categories <= {"signin", "risky_signin", "account_compromise"}
            conflict = (
                not same_subject
                or any(
                    past.get(field) and past.get(field) != event.get(field)
                    for field in ("session_ref", "payment_ref", "beneficiary_ref")
                )
                or (len(categories) > 1 and not risk_update)
                or (past["outcome"] != event["outcome"] and "account_compromise" not in categories)
                or (
                    past.get("origin") and event.get("origin") and past["origin"] != event["origin"]
                )
                or (
                    past.get("artifact")
                    and event.get("artifact")
                    and past["artifact"] != event["artifact"]
                )
            )
            if conflict:
                gaps.add("conflicting-event-id")
                return False
    db.execute("INSERT OR REPLACE INTO events VALUES (?,?,?)", (ref, event["at"], packed))
    if not enriched:
        changed.add(ref)
    if event["closed"]:
        inactive.add(ref)
    return not enriched


def per_source(
    db, source, root, live, cfg, salt, now, changed, inactive, previous, current_refs=None
):
    sid = source["id"]
    binding = key(
        salt,
        "binding",
        {k: v for k, v in source.items() if k not in ("limit", "stale_minutes", "profile", "path")},
    )
    saved, last = previous.get(sid, (None, None))
    inventory = source["kind"] == "deployment-inventory"
    initial_anchor = "initial-window:" + sid
    initial = float(setting(db, initial_anchor, now - cfg["initial_minutes"] * 60))
    desired = (last - cfg["overlap_minutes"] * 60) if last is not None else initial
    start = max(desired, now - cfg["max_catchup_minutes"] * 60)
    report = {
        "id": sid,
        "kind": source["kind"],
        "scope": source["scope"],
        "input": source["input"],
        "requested_from": utc(start),
        "requested_through": utc(now),
        "prior_checkpoint": utc(last) if last else None,
        "checkpoint": utc(last) if last else None,
        "rows": 0,
        "changed": 0,
        "routine": 0,
        "invalid": 0,
        "outside_window": 0,
        "duplicates": 0,
        "source_inactive": 0,
        "observed": {},
        "stale_after_minutes": source.get("stale_minutes", cfg["stale_minutes"]),
        "semantics": "snapshot" if inventory else "window",
    }
    if saved and saved != binding:
        return {**report, "gaps": ["source-binding-changed"], "status": "incomplete"}
    batch = collect(source, root, start, now, source.get("limit", cfg["limit"]), live)
    gaps = batch.gaps
    if batch.through > now + 60:
        gaps.add("future-window")
    if batch.through < now - 60 * source.get("stale_minutes", cfg["stale_minutes"]):
        gaps.add("stale-window")
    if last and batch.through < last:
        gaps.add("window-regressed")
    if (
        source["input"] == "file"
        and "unverified-window" not in gaps
        and (not gaps or batch.records or batch.start != start or batch.through != now)
    ):
        report["export_from"] = utc(batch.start)
        report["export_through"] = utc(batch.through)
    report["rows"] = len(batch.records)
    counts = Counter()
    identity = Counter()
    expected = {}
    seen = set()
    aligned = []
    if inventory:
        report["inventory"] = []
        for raw, spec in cfg["scopes"][source["scope"]].get("assets", {}).items():
            if spec.get("deployment", {}).get("source") == sid:
                expected[key(salt, "asset", source["scope"], raw)] = spec["alias"]
    for raw in batch.records:
        try:
            e = normalize(raw, source, cfg, salt, gaps)
            if e["at"] > now + 60:
                raise Invalid("future-event")
            # The Defender list endpoint returns a subscription snapshot without a time filter.
            if source["input"] == "cli" and source["kind"] == "azure-defender" and e["at"] < start:
                if not db.execute("SELECT 1 FROM events WHERE ref=?", (e["ref"],)).fetchone():
                    report["outside_window"] += 1
                    continue
            if e["at"] < now - HISTORY:
                report["outside_window"] += 1
                gaps.add("outside-history")
                continue
            if (
                source["input"] == "file"
                and "unverified-window" not in gaps
                and (e["at"] < batch.start or e["at"] > batch.through + 1)
            ):
                gaps.add("record-outside-export")
            if inventory:
                target = e["resource"]
                prior = db.execute(
                    "SELECT at,payload FROM events WHERE ref=?", (e["ref"],)
                ).fetchone()
                if prior and prior[0] > e["at"]:
                    gaps.add("workload-observation-regressed")
                    seen.add(target)
                    report["inventory"].append(
                        {
                            "asset": expected.get(target, "res-" + target[:12]),
                            "time": utc(e["at"]),
                            "state": "regressed",
                            "ref": e["ref"],
                        }
                    )
                    counts["regressed"] += 1
                    continue
                if prior and prior[0] == e["at"] and parse(prior[1])["artifact"] != e["artifact"]:
                    gaps.add("conflicting-workload-observation")
                    seen.add(target)
                    report["inventory"].append(
                        {
                            "asset": expected.get(target, "res-" + target[:12]),
                            "time": utc(e["at"]),
                            "state": "conflict",
                            "ref": e["ref"],
                        }
                    )
                    counts["conflict"] += 1
                    continue
                require(target not in seen, "duplicate-workload")
                seen.add(target)
                too_old = e["at"] < now - 60 * report["stale_after_minutes"]
                state = (
                    "stale"
                    if too_old
                    else "untracked"
                    if target not in expected
                    else "aligned"
                    if e["closed"]
                    else "drift"
                )
                report["inventory"].append(
                    {
                        "asset": expected.get(target, "res-" + target[:12]),
                        "time": utc(e["at"]),
                        "state": state,
                        "ref": e["ref"],
                    }
                )
                counts[state] += 1
                if too_old:
                    gaps.add("stale-workload")
                if e["closed"]:
                    # Defer positive recovery until the entire inventory is verified.
                    aligned.append(e)
                    continue
            else:
                counts[e["category"]] += 1
                if e["category"] in ("signin", "risky_signin"):
                    identity["signins"] += 1
                    identity["with_origin"] += int("origin" in e)
                    identity["with_actor"] += int(bool(e["actor"]))
                    if e.get("auth_reason"):
                        identity[e["auth_reason"]] += 1
            if e["closed"]:
                report["source_inactive"] += 1
                inactive.add(e["ref"])
            if e["category"] == "other":
                report["routine"] += 1
                continue
            if record(db, e, changed, inactive, gaps):
                report["changed"] += 1
            else:
                report["duplicates"] += 1
            if (
                current_refs is not None
                and e.get("session_ref")
                and not e["closed"]
                and e["category"] in ("account_compromise", "data_exfiltration", "approval_bypass")
                and now - 300 <= e["at"] <= now
            ):
                # Match the exact retained observation. A stale export cannot attest a newer revision.
                if db.execute("SELECT payload FROM events WHERE ref=?", (e["ref"],)).fetchone() == (
                    dump(e),
                ):
                    current_refs.add(key(salt, "observed", e))
        except Invalid as exc:
            report["invalid"] += 1
            gaps.add(str(exc))
        except (
            KeyError,
            AttributeError,
            ValueError,
            TypeError,
            OverflowError,
            IndexError,
            RecursionError,
        ):
            report["invalid"] += 1
            gaps.add("malformed-event")
    if inventory:
        for target in sorted(expected.keys() - seen):
            gaps.add("missing-workload")
            report["inventory"].append(
                {"asset": expected[target], "state": "missing", "time": None}
            )
        if not gaps:
            for e in aligned:
                if record(db, e, changed, inactive, gaps):
                    report["changed"] += 1
                else:
                    report["duplicates"] += 1
        report["inventory"].sort(key=lambda row: (row["state"] == "aligned", row["asset"]))
    report["observed"] = dict(counts)
    if identity:
        report["identity_activity"] = dict(identity)
    if not gaps:
        # A current complete interval can restart collection after a blind spot. Retain the gap as a case.
        prior_end = last if last is not None else desired
        if not inventory and batch.start > prior_end + 1:
            gaps.add("missing-prior-interval")
            report["uncovered_from"], report["uncovered_to"] = utc(prior_end), utc(batch.start)
        last = min(batch.through, now)
        report["checkpoint"] = utc(last)
        db.execute("DELETE FROM settings WHERE name=?", (initial_anchor,))
    elif not inventory:
        if last is None:
            save(db, initial_anchor, initial)
        report["uncovered_from"] = utc(last or initial)
        report["uncovered_to"] = utc(now)
    db.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?)", (sid, binding, last))
    return {**report, "gaps": sorted(gaps), "status": "incomplete" if gaps else "checked"}


def cycle(db, cfg, root, now, live=False, demo=False):
    salt, prev = bind(db, cfg["monitor"], now)
    previous = {
        row[0]: row[1:] for row in db.execute("SELECT name,binding,checkpoint FROM sources")
    }
    kinds = {s["id"]: s["kind"] for s in cfg["sources"]}
    coverage, changed, inactive, problems = [], set(), set(), {}
    kev, kev_status, kev_info = read_catalog(cfg, root, now)
    previously_configured = setting(db, "kev-configured") == "yes"
    if "kev" in cfg:
        save(db, "kev-configured", "yes")
    if kev_status == "not-configured" and previously_configured:
        kev_status = "removed"
    # Data loss must never lower the priority of a previously matched, still-retained exposure.
    if kev_status != "loaded":
        kev.update(parse(setting(db, "kev-matches", "[]")))

    def gap(name, scope, codes, details=None):
        ctx = cfg["scopes"].get(scope, {})
        case = issue(salt, name, scope, codes, now, ctx)
        if details:
            for k in ("uncovered_from", "uncovered_to", "export_through", "prior_checkpoint"):
                if details.get(k):
                    case[k] = details[k]
            if "inventory" in details:
                affected = sorted(
                    w["asset"]
                    for w in details["inventory"]
                    if w["state"] in ("stale", "missing", "regressed", "conflict")
                )
                case["affected_workloads"] = affected[:20]
                case["affected_workload_count"] = len(affected)
                case["workload_set_ref"] = key(salt, "affected", scope, name, affected)
        if case["id"] in problems:
            case["gaps"] = sorted(set(problems[case["id"]]["gaps"] + case["gaps"]))
        problems[case["id"]] = case

    if kev_status not in ("loaded", "not-configured"):
        gap("kev-catalog", "monitor", ["kev-" + kev_status])
    if prev and now - prev > cfg["interval_minutes"] * 120 + 60:
        gap("scheduler", "monitor", ["missed-run-interval"])
    for retired in previous.keys() - kinds.keys():
        gap(retired, "monitor", ["source-removed"])
    for missing in cfg["scopes"].keys() - {s["scope"] for s in cfg["sources"]}:
        gap("inventory", missing, ["scope-unmonitored"])
    for scope, spec in cfg["scopes"].items():
        configured = {s["id"] for s in cfg["sources"] if s["scope"] == scope}
        expected_feeds = {
            a["deployment"]["source"] for a in spec.get("assets", {}).values() if "deployment" in a
        }
        for required in (expected_feeds | set(spec.get("required_sources", []))) - configured:
            gap(required, scope, ["required-source-missing"])
    current_refs = set()
    for source in cfg["sources"]:
        item = per_source(
            db, source, root, live, cfg, salt, now, changed, inactive, previous, current_refs
        )
        coverage.append(item)
        if item["gaps"]:
            gap(item["id"], item["scope"], item["gaps"], item)
    if not demo:
        from session_guard import remember_context

        remember_context(db, cfg, root, salt, current_refs)
    # A source must retain its scope binding to contribute to new correlations.
    eligible = {r["id"] for r in coverage if "source-binding-changed" not in r["gaps"]}
    events = []
    for (row,) in db.execute("SELECT payload FROM events ORDER BY at"):
        event = parse(row)
        if event["source"] in eligible and event["scope"] in cfg["scopes"]:
            events.append(event)
            if event["closed"]:
                inactive.add(event["ref"])
    matches = {
        e["cve"]
        for e in events
        if not e["closed"] and e["category"] == "vulnerability" and e["cve"] in kev
    }
    save(db, "kev-matches", dump(sorted(matches)))
    if kev_status != "not-configured":
        kev_info["distinct_matching_cves"] = len(matches)
    groups = Policy(cfg, salt, kev).build(events, changed)
    groups.update(problems)
    for case in groups.values():
        case["advice"] = advice(case, kinds)
    cases, new, observations = reconcile(db, groups, changed, inactive, now, cfg, salt)
    pending = outbox(db)
    report = {
        "version": 1,
        "release": RELEASE,
        "alert_mode": cfg.get("alert_mode", "standard"),
        "interval_minutes": cfg["interval_minutes"],
        "delivery_sla_minutes": cfg["delivery_sla_minutes"],
        "monitor": cfg["monitor"],
        "as_of": utc(now),
        "demo": demo,
        "previous_run": utc(prev) if prev else None,
        "checked_sources": len(coverage),
        "evaluated_source_count": len(coverage),
        "verified_source_count": sum(
            s["status"] == "checked" and bool(s.get("checkpoint")) for s in coverage
        ),
        "coverage_status": "incomplete" if problems else "checked-configured-windows",
        "coverage": coverage,
        "kev": kev_status,
        "kev_details": kev_info,
        "open_counts": dict(Counter(c["priority"] for c in cases)),
        "new_alert_ids": new,
        "pending": pending,
        "cases": cases,
        "observations": observations,
        "delivery": "local-only",
        "external_actions": 0,
    }
    save(
        db,
        "last_summary",
        dump(
            {
                k: v
                for k, v in report.items()
                if k not in ("pending", "cases", "observations", "new_alert_ids", "open_counts")
            }
        ),
    )
    return enrich(db, report, now)


def snapshot(db, now=None):
    """Use only committed evidence and current local dispositions. Do not poll or advance time."""
    summary = setting(db, "last_summary")
    require(summary is not None, "no-saved-review")
    cases = []
    for state, updated, payload in db.execute(
        "SELECT status,updated,payload FROM cases WHERE status!='resolved'"
    ):
        cases.append({**present(parse(payload)), "state": state, "last_change": utc(updated)})
    cases.sort(key=lambda c: (c["state"].startswith("verify-"), -c["score"], c["id"]))
    report = {
        **parse(summary),
        "snapshot": True,
        "cases": cases,
        "pending": outbox(db),
        "open_counts": dict(Counter(c["priority"] for c in cases)),
        "new_alert_ids": [],
        "observations": [],
    }
    return enrich(db, report, now if now is not None else stamp(report["as_of"]))
