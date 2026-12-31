"""Transparent local priorities. Numbers are routing heuristics, not probabilities."""

from collections import OrderedDict, defaultdict, deque
from itertools import islice

import signals
from policy import DEFAULTS, key, stamp, utc

# Category -> headline, base points, response family
RULES = {
    **signals.APPLICATION_RULES,
    **signals.SEQUENCES,
    "risky_signin": ("Sign-in risk signal", 62, "identity"),
    "account_compromise": ("Source reports a compromised account", 93, "identity"),
    "root_activity": ("Root identity activity", 72, "identity"),
    "credential_change": ("Credential created or changed", 47, "access"),
    "mfa_change": ("Authentication method changed", 52, "identity"),
    "role_change": ("Permissions or trust policy changed", 48, "access"),
    "logging_disabled": ("Audit collection removed or disabled", 70, "visibility"),
    "logging_change": ("Security or logging settings changed", 44, "visibility"),
    "backup_risk": ("Recovery or encryption control changed", 70, "recovery"),
    "destructive_activity": ("Destructive activity reported", 90, "recovery"),
    "ransomware": ("Ransomware activity reported", 97, "recovery"),
    "unusual_transfer": ("Unusual volume of data accessed or moved", 58, "data"),
    "data_exfiltration": ("Source reports data leaving its boundary", 94, "data"),
    "network_change": ("Network or storage settings changed", 33, "network"),
    "public_exposure": ("Public exposure reported", 61, "network"),
    "deployment": ("Release lacks an exact approval match", 23, "supply"),
    "artifact_mismatch": ("Artifact differs from the approved release", 78, "supply"),
    "pipeline_change": ("Build or release controls changed", 51, "supply"),
    "finding": ("Security provider finding", 38, "provider"),
    "vulnerability": ("Vulnerability reported on an asset", 29, "vulnerability"),
    "malware": ("Malware activity reported", 73, "malware"),
    "cost_anomaly": ("Unexpected resource or model consumption", 56, "cost"),
    "workload_access": ("Interactive access or command on a workload", 47, "workload"),
    "secret_access": ("Secret or access material requested", 17, "access"),
    "policy_denial": ("Policy denied an operation", 14, "access"),
    "mfa_incomplete_burst": ("Repeated incomplete MFA attempts", 55, "identity"),
    "success_after_mfa": ("Successful sign-in after repeated incomplete MFA", 72, "identity"),
    "multi_identity_failure": ("Sign-in failures across accounts from one origin", 61, "identity"),
    "success_after_sweep": ("A targeted identity signed in from the same origin", 75, "identity"),
    "deployment_drift": ("Running software differs from the approved baseline", 79, "supply"),
    "untracked_deployment": ("Workload has no matching deployment baseline", 38, "supply"),
    "failed_burst": ("Repeated failed sign-ins for one identity", 41, "identity"),
    "success_after_failures": ("Successful sign-in after repeated failures", 72, "identity"),
    "identity_sequence": ("Suspicious access followed by a sensitive action", 91, "identity"),
    "recovery_sequence": ("Logging and recovery controls both affected", 93, "recovery"),
    "release_sequence": ("Release follows a pipeline or credential change", 63, "supply"),
    "approved_change": ("Change matches the approved scope and window", 5, "approved"),
}
VENDOR = {"informational": 5, "low": 19, "medium": 39, "high": 66, "critical": 88}
ACUTE = signals.ACUTE | {
    "account_compromise",
    "identity_sequence",
    "recovery_sequence",
    "data_exfiltration",
    "ransomware",
    "destructive_activity",
    "artifact_mismatch",
    "deployment_drift",
    "malware",
}
ACCESS = signals.URGENT | {
    "risky_signin",
    "root_activity",
    "account_compromise",
    "failed_burst",
    "mfa_incomplete_burst",
    "success_after_mfa",
    "multi_identity_failure",
    "success_after_sweep",
    "success_after_failures",
    "identity_sequence",
    "workload_access",
}
SENSITIVE_ACTIONS = signals.SENSITIVE | {
    "credential_change",
    "mfa_change",
    "role_change",
    "logging_disabled",
    "logging_change",
    "backup_risk",
    "unusual_transfer",
    "data_exfiltration",
    "secret_access",
    "pipeline_change",
    "deployment",
    "artifact_mismatch",
    "workload_access",
    "public_exposure",
    "cost_anomaly",
}
FAILED = {"failed", "blocked"}


def priority(points):
    return "P1" if points >= 85 else "P2" if points >= 60 else "P3" if points >= 30 else "P4"


class Policy:
    def __init__(self, cfg, salt, kev):
        self.cfg, self.salt, self.kev = cfg, salt, kev
        self.contexts, self.approvals = {}, defaultdict(list)
        for scope, spec in cfg["scopes"].items():
            base = {k: spec.get(k, default) for k, default in DEFAULTS.items()}
            self.contexts[scope, None] = base
            for resource, asset in spec.get("assets", {}).items():
                self.contexts[scope, key(salt, "asset", scope, resource)] = {
                    **base,
                    **{k: v for k, v in asset.items() if k in DEFAULTS or k == "alias"},
                }
        realms = {s["id"]: s.get("realm", s["id"]) for s in cfg["sources"]}
        for c in cfg.get("changes", []):
            source, scope = c["source"], c["scope"]
            actor = key(salt, "actor", scope, realms[source], c["actor"])
            res = key(salt, "asset", scope, c["resource"])
            self.approvals[source, actor, res, c["category"]].append(
                (
                    stamp(c["start"]),
                    stamp(c["end"]),
                    c["ticket"],
                    key(salt, "artifact", c["artifact"]) if "artifact" in c else None,
                )
            )

    def context(self, e):
        return self.contexts.get((e["scope"], e["resource"]), self.contexts[e["scope"], None])

    def change(self, e):
        category = e["category"]
        if e.get("suspicious") or e["outcome"] in FAILED or e["outcome"] == "unknown":
            return category, None
        mismatch = False
        for start, end, ticket, expected in self.approvals.get(
            (e["source"], e["actor"], e["resource"], category), []
        ):
            if start <= e["at"] <= end:
                if expected and e["artifact"] != expected:
                    mismatch |= bool(e["artifact"])
                elif e["severity"] not in ("high", "critical"):
                    return "approved_change", ticket
        return ("artifact_mismatch" if mismatch and category == "deployment" else category), None

    def score(self, e, cat, ctx):
        _, base, _ = RULES[cat]
        points = [("rule", base)]

        def plus(why, amount):
            points.append((why, amount))

        def total():
            return sum(n for _, n in points)

        def cap(why, limit):
            if total() > limit:
                plus(why, limit - total())

        def floor(why, minimum):
            if total() < minimum:
                plus(why, minimum - total())

        if cat == "approved_change":
            return base, {"approved": base}
        if cat == "finding" and e["severity"]:
            points = [("provider-" + e["severity"], VENDOR[e["severity"]])]
        elif e["severity"]:
            floor("provider-" + e["severity"], VENDOR[e["severity"]])
        if ctx["environment"] == "prod":
            plus("production", 8)
        if ctx["criticality"] in ("high", "critical"):
            plus("criticality", 10 if ctx["criticality"] == "critical" else 5)
        if ctx["sensitive"] is True and cat in (
            "unusual_transfer",
            "public_exposure",
            "secret_access",
            "vulnerability",
            "role_change",
            "data_exfiltration",
            "finding",
        ):
            plus("sensitive-data", 7)
        if ctx["exposure"] == "internet" and cat in (
            "public_exposure",
            "vulnerability",
            "network_change",
            "malware",
            "finding",
        ):
            plus("internet", 8)
        if cat == "vulnerability":
            if e["cve"] and e["cve"] in self.kev:
                plus("known-exploited", 18)
                if e["affected"] is True:
                    floor("verified-affected", 60)
            if e["affected"] is False:
                cap("reported-unaffected", 15)
            elif e["affected"] is not True:
                cap("version-unverified", 59)
        if cat == "deployment" and ctx["environment"] == "prod":
            floor("unverified-production-release", 45)
        if e["confidence"] == "low":
            cap("low-confidence", 79)
        if cat not in ACUTE and not (cat == "finding" and e["severity"] == "critical"):
            cap("no-direct-impact-evidence", 84)
        if cat == "finding" and e["severity"] in ("low", "informational"):
            cap("low-provider-signal", 49)
        if cat in ("policy_denial", "secret_access") and e["severity"] not in ("high", "critical"):
            cap("routine-or-denied", 39)
        if e["outcome"] in FAILED:
            cap("unsuccessful", 49)
        elif e["outcome"] == "unknown":
            cap("outcome-unverified", 69)
        cap("maximum", 100)
        return total(), dict(points)

    def build(self, events, changed=None):
        """Evaluate a time-ordered batch including evidence retained across polls."""
        groups = {}
        changed = changed or set()
        self.changed_cases = {}
        limits = self.cfg["thresholds"]
        fail_limit = limits["failed_signins"]
        mfa_limit = limits["incomplete_mfa"]
        span = limits["failure_window_minutes"] * 60
        distinct = limits["distinct_identities"]
        sequence_span = limits["sequence_minutes"] * 60
        payments = signals.PaymentHistory(sequence_span)
        session_risks = {}
        proactive = self.cfg.get("alert_mode") == "proactive"
        origins = defaultdict(OrderedDict)
        histories = defaultdict(
            lambda: {
                "failures": deque(maxlen=fail_limit),
                "mfa": deque(maxlen=mfa_limit),
                "risk": None,
                "logging": None,
                "recovery": None,
                "pipeline": None,
            }
        )

        def add(e, category, related=(), ticket=None, origin=None, cohort=0):
            ctx = self.context({**e, "resource": None} if origin else e)
            low_quality = any(v["confidence"] == "low" for v in (*related, e))
            signal = {**e, "confidence": "low"} if low_quality else e
            if origin:
                signal = {**signal, "outcome": "observed"}
            score, reasons = self.score(signal, category, ctx)
            title, _, family = RULES[category]
            if category not in ("failed_burst", "multi_identity_failure", "mfa_incomplete_burst"):
                if e["outcome"] in FAILED:
                    title = {
                        "logging_disabled": "Attempt to disable logging failed",
                        "role_change": "Attempt to change permissions failed",
                        "risky_signin": "Risky sign-in did not succeed",
                        "root_activity": "Root action did not succeed",
                        "policy_denial": "A policy blocked the operation",
                    }.get(category, "Unsuccessful attempt involving " + category.replace("_", " "))
                elif e["outcome"] == "unknown":
                    title = "Outcome unverified for " + category.replace("_", " ")
            if category == "finding":
                family = e.get("family") or family
            # Preserve old case IDs unless an explicit, namespaced workflow key is available.
            partitions = tuple(
                (k, e[k]) for k in ("payment_ref", "beneficiary_ref", "session_ref") if e.get(k)
            )
            case_id = key(
                self.salt,
                "case",
                e["scope"],
                category,
                origin or e["actor"],
                None if origin else e["resource"],
                e["cve"],
                e["ref"] if category == "finding" or not (e["actor"] or e["resource"]) else None,
                signal["outcome"],
                ticket,
                *partitions,
            )
            evidence = [*related, e]
            first, last = min(v["at"] for v in evidence), e["at"]
            old = groups.get(case_id)
            if old:
                first = min(first, old["first"])
            proofs = list(old["proofs"] if old else [])
            for v in evidence:
                proof = {
                    "ref": v["ref"],
                    "source": v["source"],
                    "time": utc(v["at"]),
                    "event": v["category"],
                    "outcome": v["outcome"],
                }
                if v.get("suspicious"):
                    proof["flagged"] = True
                if v["operation"]:
                    proof["operation"] = v["operation"]
                if v["ref"] in changed:
                    self.changed_cases[case_id] = proof
                # Re-attach the current causal anchors before limiting the visible references.
                if proof in proofs:
                    proofs.remove(proof)
                proofs.append(proof)
            keep_highest = old and old["score"] > score
            if keep_highest:
                score, reasons = old["score"], old["weights"]
            level = priority(score)
            proved = (
                "high"
                if category
                in (
                    "success_after_failures",
                    "success_after_mfa",
                    "identity_sequence",
                    "recovery_sequence",
                )
                else e["confidence"]
            )
            if low_quality:
                proved = "low"
            asset = ctx.get("alias", "res-" + e["resource"][:12] if e["resource"] else "scope-only")
            groups[case_id] = {
                "id": case_id,
                "scope": e["scope"],
                "category": category,
                "title": title,
                "family": family,
                "score": score,
                "priority": level,
                "weights": reasons,
                "immediate": (
                    level in ("P1", "P2")
                    or category in ACCESS
                    or (proactive and level == "P3")
                    or any(p.get("flagged") for p in proofs)
                    or (
                        e["category"] in signals.PAYMENT_STEPS
                        and e["severity"] in ("medium", "high", "critical")
                    )
                ),
                "confidence": old["confidence"] if keep_highest else proved,
                "outcome": signal["outcome"],
                "context": ctx,
                "asset": "identity-service" if origin else asset,
                "subject": "net-" + origin[:12]
                if origin
                else ("id-" + e["actor"][:12])
                if e["actor"]
                else None,
                **({"distinct_identities": cohort} if cohort else {}),
                "count": 1 + (old["count"] if old else 0),
                "first": first,
                "last": last,
                "proofs": proofs[-8:],
                "ticket": ticket,
                "cve": e["cve"],
                "source_severity": old["source_severity"] if keep_highest else e["severity"],
            }

            return case_id

        for e in sorted(events, key=lambda v: (v["at"], v["source"], v["ref"])):
            if e["closed"] or e["category"] == "other":
                continue
            cat, ticket = self.change(e)
            payments.observe(e, add)
            direct = None
            if cat != "signin" and (
                cat not in signals.PAYMENT_STEPS
                or e.get("suspicious")
                or e["severity"] in ("medium", "high", "critical")
            ):
                direct = add(e, cat, ticket=ticket)
            if not e["actor"]:
                continue
            h = histories[e["scope"], e["actor"]]
            now = e["at"]
            failures = h["failures"]
            mfa = h["mfa"]
            while mfa and mfa[0]["at"] < now - span:
                mfa.popleft()
            while failures and failures[0]["at"] < now - span:
                failures.popleft()

            def recent(field, h=h, now=now):
                prior = h[field]
                return prior and 0 < now - prior[-1]["at"] <= sequence_span

            if e["category"] in {"signin", "risky_signin"}:
                origin = e.get("origin")
                attempted = origins.get(origin)
                if e.get("auth_reason") == "mfa-incomplete" and e["outcome"] in FAILED:
                    mfa.append(e)
                    if len(mfa) >= mfa_limit:
                        add(e, "mfa_incomplete_burst", list(mfa)[:-1])
                if attempted is not None:
                    while attempted and next(iter(attempted.values()))["at"] < now - span:
                        attempted.popitem(last=False)
                if e["outcome"] in FAILED and e.get("auth_reason") in (None, "credential"):
                    if origin and attempted is None:
                        attempted = origins[origin]
                    failures.append(e)
                    if len(failures) >= fail_limit:
                        add(e, "failed_burst", list(failures)[:-1])
                    if attempted is not None:
                        attempted[e["actor"]] = e
                        attempted.move_to_end(e["actor"])
                        if len(attempted) >= distinct:
                            recent_failures = list(
                                reversed(list(islice(reversed(attempted.values()), 8)))
                            )
                            add(
                                e,
                                "multi_identity_failure",
                                recent_failures[:-1],
                                origin=origin,
                                cohort=len(attempted),
                            )
                if e["outcome"] == "success":
                    if (
                        attempted is not None
                        and len(attempted) >= distinct
                        and e["actor"] in attempted
                        and attempted[e["actor"]]["at"] < now
                    ):
                        # The same identity must have failed on this origin. Shared egress alone is insufficient.
                        sample = list(reversed(list(islice(reversed(attempted.values()), 7))))
                        if attempted[e["actor"]] not in sample:
                            sample[0] = attempted[e["actor"]]
                        add(e, "success_after_sweep", sample, cohort=len(attempted))
                        h["risk"] = [*sample, e]
                    elif len(failures) >= fail_limit and failures[-1]["at"] < now:
                        add(e, "success_after_failures", list(failures))
                        h["risk"] = [*list(failures)[-6:], e]
                    elif cat == "risky_signin":
                        h["risk"] = [e]
                    if len(mfa) >= mfa_limit and mfa[-1]["at"] < now:
                        add(e, "success_after_mfa", list(mfa))
                        h["risk"] = [*list(mfa)[-6:], e]
                    mfa.clear()
                    failures.clear()
                    if attempted is not None:
                        attempted.pop(e["actor"], None)
            if e["outcome"] in FAILED or e["outcome"] == "unknown":
                continue
            if cat == "account_compromise":
                h["risk"] = [e]
            session = e.get("session_ref")
            bucket = (e["scope"], e["actor"], session)
            if session and h["risk"] and h["risk"][-1]["ref"] == e["ref"]:
                session_risks[bucket] = h["risk"]
            # Prefer the matching session even when another sign-in was more recent.
            if e["category"] in SENSITIVE_ACTIONS:
                exact = session_risks.get(bucket)
                if exact and 0 < now - exact[-1]["at"] <= sequence_span:
                    cid = add(e, "identity_sequence", exact)
                    groups[cid]["session_match"] = "same-alias"
                elif recent("risk"):
                    prior = h["risk"][-1]
                    if session and prior.get("session_ref") and session != prior["session_ref"]:
                        if direct:
                            groups[direct]["session_match"] = "different-alias"
                    else:
                        cid = add(e, "identity_sequence", h["risk"])
                        groups[cid]["session_match"] = "identity-only"
            if cat == "logging_disabled":
                if recent("recovery"):
                    add(e, "recovery_sequence", h["recovery"])
                h["logging"] = [e]
            if cat == "backup_risk":
                if recent("logging"):
                    add(e, "recovery_sequence", h["logging"])
                h["recovery"] = [e]
            if cat in ("pipeline_change", "credential_change"):
                h["pipeline"] = [e]
            if cat in ("deployment", "artifact_mismatch") and recent("pipeline"):
                add(e, "release_sequence", h["pipeline"])
        # A late event outside the last eight references can still reopen an incident.
        for cid, proof in self.changed_cases.items():
            case = groups[cid]
            if proof not in case["proofs"]:
                case["proofs"] = [proof] + case["proofs"][-7:]
        link_notifications(groups)
        return groups


def link_notifications(groups):
    """Group only fully represented, same-scope evidence. Never discard the child decision."""
    index = defaultdict(list)
    sequences = set(signals.SEQUENCES) | {
        "identity_sequence",
        "recovery_sequence",
        "success_after_failures",
        "success_after_sweep",
        "success_after_mfa",
        "release_sequence",
    }
    for item in groups.values():
        if item["category"] in sequences and item["immediate"]:
            refs = frozenset(p["ref"] for p in item["proofs"])
            for ref in refs:
                index[ref].append((refs, item))
    for child in groups.values():
        if (child["priority"] == "P4" and not child["immediate"]) or child["count"] > len(
            child["proofs"]
        ):
            continue
        refs = frozenset(p["ref"] for p in child["proofs"])
        options = [
            (len(keys), parent["score"], parent["id"])
            for keys, parent in index[child["proofs"][-1]["ref"]]
            if parent["scope"] == child["scope"]
            and child["category"] not in signals.SEQUENCES
            and parent["priority"] <= child["priority"]
            and keys > refs
        ]
        if options:
            _, _, cid = max(options)
            child["related_to"] = cid
            groups[cid].setdefault("related_cases", []).append(child["id"])
            groups[cid].setdefault("related_owners", []).append(child["context"]["owner"])
    for item in groups.values():
        if "related_owners" in item:
            item["related_owners"] = sorted(set(item["related_owners"]))
