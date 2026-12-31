"""Human-readable view of the same local decision record used by schedulers."""


def human(word):
    return str(word).replace("_", " ").replace("-", " ")


def markdown(r):
    lines = []

    def line(x=""):
        lines.append(x)

    line("# " + ("Simulation · " if r["demo"] else "") + "Infrastructure security review")
    line()
    line(f"**{r['monitor']}** · {r['as_of']} · {r['checked_sources']} configured sources")
    line()
    if "verified_source_count" in r:
        line(
            f"**Verified source windows** {r['verified_source_count']} of {r['evaluated_source_count']} evaluated"
        )
        line()
    if r.get("snapshot"):
        line(
            "**Saved review.** The time above is the last collection. This view shows open cases and pending alerts without polling."
        )
        line()
    if r["demo"]:
        line("Synthetic evidence only. No live accounts, notifications or infrastructure changes.")
        line()
    if r.get("health", {}).get("status") == "attention":
        line("**Monitor needs attention** · " + ", ".join(human(g) for g in r["health"]["reasons"]))
        line()
    counts = r.get("review_counts", r["open_counts"])
    line(
        " · ".join(f"**{p}** {counts.get(p, 0)}" for p in ("P1", "P2", "P3", "P4"))
        + f" · **Pending alerts** {len(r['pending'])}"
    )
    line()
    if r.get("linked_signals"):
        line(
            f"{r['linked_signals']} linked signal(s) appear below their parent cases in the evidence. Priority counts exclude these duplicates."
        )
        line()
    if r["coverage_status"] == "incomplete":
        line(
            "**Coverage is incomplete.** Check the gaps below before drawing conclusions about quiet systems."
        )
    else:
        line(
            "Configured windows were checked. Unconnected assets and uncollected event types remain outside this review."
        )
    line()
    active = {c["id"] for c in r["cases"]}
    main = [c for c in r["cases"] if c.get("related_to") not in active]
    linked = {}
    for c in r["cases"]:
        if c.get("related_to") in active:
            linked.setdefault(c["related_to"], []).append(c)
    if main:
        c = main[0]
        line("## First action")
        line()
        line(
            f"**{c['priority']} · {c['title']}** on `{c['scope']}/{c['asset']}` · {c['context']['owner']}"
        )
        line()
        if c["state"].startswith("verify-"):
            line(
                "Confirm the current status with the incident owner before acting on historical evidence."
            )
        line(c["advice"]["verify_now"])
        line()
    else:
        line(
            "No open cases in this ledger. This alone cannot establish that the environment is secure."
        )
        line()
    line("## Coverage")
    line()
    line("| Source | Scope | Records | New or changed | Last complete through UTC | Gaps |")
    line("|---|---|---:|---:|---|---|")
    for src in r["coverage"]:
        line(
            f"| {src['id']} | {src['scope']} | {src['rows']} | {src['changed']} | {src['checkpoint'] or 'Unverified'} | {', '.join(src['gaps']) or 'None detected'} |"
        )
    line()
    if r.get("inventory"):
        line("## Running deployments")
        line()
        for w in r["inventory"]:
            line(f"- {w['scope']}/{w['asset']} · {w['state']} · {w['time'] or 'No observation'}")
        line()
    line("Known exploited vulnerability catalog · " + human(r["kev"]) + ".")
    line()
    if "checked_at" in r.get("kev_details", {}):
        k = r["kev_details"]
        line(
            f"Checked {k['checked_at']} · {k['entries']} entries · {k['distinct_matching_cves']} distinct matching CVEs in retained active signals."
        )
        line()
    if r["cases"]:
        line("## Open cases")
        line()
        line(
            "Cases can share evidence. Scores set review order. They do not estimate the probability of compromise."
        )
        line()
    for c in main:
        ctx = c["context"]
        line(f"### {c['priority']} · {c['title']} · {c['score']}/100")
        line()
        line(
            f"**{human(c['state']).capitalize()}** · `{c['id']}` · {c['scope']}/{c['asset']} · {ctx['owner']} · {ctx['environment']}"
        )
        line()
        line(
            f"Last observed {c['last']} · {c['count']} match(es) · Outcome {c['outcome']} · {c['confidence']} confidence in signal"
        )
        line()
        if c.get("session_match"):
            line("**Session comparison** · " + human(c["session_match"]))
            line()
        if c["subject"]:
            line(f"Subject `{c['subject']}`")
            line()
        if c.get("cve"):
            line(f"Vulnerability `{c['cve']}`")
            line()
        if c.get("review"):
            line(
                f"Latest review · {c['review']['stage']} · {c['review']['review']} · {c['review']['at']}"
            )
            line()
        if c.get("uncovered_from"):
            line(f"Unverified interval · {c['uncovered_from']} to {c['uncovered_to']}")
            line()
        if c.get("distinct_identities"):
            line(f"Distinct identities · {c['distinct_identities']}")
            line()
        if c.get("affected_workloads"):
            line(
                f"Affected workloads · {c.get('affected_workload_count', len(c['affected_workloads']))} total · "
                + ", ".join(c["affected_workloads"])
            )
            line()
        if c.get("gaps"):
            line("**Gaps** · " + ", ".join(c["gaps"]))
            line()
        line("**Score** · " + " · ".join(f"{human(k)} {v:+d}" for k, v in c["weights"].items()))
        line()
        for e in c["proofs"]:
            label = e.get("operation") or human(e["event"])
            line(f"- {e['time']} · {e['source']} · {label} · {e['outcome']} · `{e['ref']}`")
        if c["proofs"]:
            line()
        if c["id"] in linked:
            line("**Related signals**")
            line()
            for child in linked[c["id"]]:
                line(
                    f"- {child['priority']} · {child['title']} · {child['asset']} · {child['context']['owner']} · `{child['id']}`"
                )
            line()
        if c["advice"].get("potential_impact"):
            line("**Potential impact** · " + c["advice"]["potential_impact"])
            line()
            line("**Other explanations** · " + c["advice"]["alternative"])
            line()
        for k, title in (
            ("verify_now", "Check now"),
            ("proposed_containment", "Proposed containment"),
            ("durable_fix", "Longer-term fix"),
            ("validation_and_rollback", "Verify and recover"),
        ):
            line(f"- **{title}** — {c['advice'][k]}")
        line()
    if r["observations"]:
        line("## New informational observations")
        line()
        for c in r["observations"]:
            ticket = " · " + c["ticket"] if c["ticket"] else ""
            line(f"- {c['asset']} · {c['title']}{ticket} · {c['last']}")
        line()
    line("## Delivery")
    line()
    line(
        (
            "Alerts are queued locally. Delivery requires an authorized host and a receipt. "
            if r["pending"]
            else "No alerts are pending in the local queue. "
        )
        + (
            "No remediation was applied."
            if not r.get("response_history")
            and r.get("session_response", {}).get("mode", "off") == "off"
            else "Check the optional session response separately."
        )
    )
    line()
    line(
        f"Pending {len(r['pending'])} · Overdue {r['health']['overdue']} · Receipts retained {r['delivery_status']['receipts_retained']}"
    )
    line()
    if r.get("response_history"):
        line("### Application response history")
        line()
        line("Latest records first. Verify current gate status and enforcement in the application.")
        for event in r["response_history"]:
            line(
                f"- {event['recorded_at']} · {human(event['event'])} · approval `{event['approval_ref']}` · original expiry {event['expires_at']}"
            )
        line()
    if r.get("frontline"):
        line("**Watch pass** · " + r["frontline"]["next_action"])
        line()
        line(
            f"Verified receipts this pass {r['confirmed_deliveries']} · Application holds recorded {r['session_response']['holds_created'] if r['session_response']['holds_created'] is not None else 'unknown'}"
        )
        for reason in r["watch_errors"]:
            line("- " + human(reason))
        for boundary in r["boundaries"]:
            if boundary["limits"]:
                line(f"- {boundary['scope']} · " + ", ".join(human(x) for x in boundary["limits"]))
        line()
    for a in r["pending"]:
        note = r["delivery_status"].get("details", {}).get(a["id"], {})
        suffix = "".join(
            " · " + human(note[k]) for k in ("hold", "last_result", "retry_after") if k in note
        )
        line(
            f"- {a['priority']} · {a['title']} · {a['asset']} · alert `{a['id']}` · case `{a['case_id']}`{suffix}"
        )
    return "\n".join(lines) + "\n"
