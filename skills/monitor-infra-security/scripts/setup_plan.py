"""Shared first-run choices for assistants, terminals and the offline planner."""

import copy
import re

from policy import LIVE, allowed, require, slug, validate

# A choice is a bounded starter feed, never a claim of universal coverage.
INFRA = {
    "aws": ("AWS", "CloudTrail management events", ("aws-cloudtrail",)),
    "azure": ("Azure", "Subscription activity", ("azure-activity",)),
    "entra": (
        "Microsoft Entra",
        "Sign-ins and directory changes",
        ("entra-signins", "entra-audit"),
    ),
    "gcp": ("Google Cloud", "Cloud Audit Logs", ("gcp-audit",)),
    "kubernetes": ("Kubernetes", "Cluster audit events", ("k8s-audit",)),
    "cicd": ("CI/CD", "Deployment and pipeline events", ("normalized",)),
    "endpoints": ("Endpoints", "Device and server detections", ("normalized",)),
    "network": ("Network", "Firewall and access events", ("normalized",)),
    "other": ("Other / SIEM", "On-premises, SaaS or custom feeds", ("normalized",)),
    "github": ("GitHub", "Organization audit events", ("github-audit",)),
    "apps": ("Applications", "SaaS permissions, sessions and sensitive exports", ("normalized",)),
    "treasury": ("Treasury", "Beneficiary revisions and payment controls", ("normalized",)),
}
EXTRAS = {
    "aws-guardduty": ("AWS GuardDuty", "aws"),
    "aws-asff": ("AWS Security Hub ASFF", "aws"),
    "azure-defender": ("Defender for Cloud", "azure"),
    "entra-workloads": ("Entra workload sign-ins", "entra"),
}
CONNECTIONS = {
    "local": "Local inbox",
    "slack": "Slack via host",
    "teams": "Microsoft Teams via host",
    "pagerduty": "PagerDuty via host",
    "ticket": "Ticket queue via host",
    "host": "Other host connector",
    "https": "HTTPS incident intake",
}
ALIASES = {
    "payments": "treasury",
    "applications": "apps",
    "google": "gcp",
    "google cloud": "gcp",
    "k8s": "kubernetes",
    "ci/cd": "cicd",
    "ci-cd": "cicd",
    "deployments": "cicd",
    "on-prem": "other",
    "on-premises": "other",
    "onprem": "other",
    "siem": "other",
    "saas": "other",
    "edr": "endpoints",
    "endpoint": "endpoints",
    "servers": "endpoints",
    "microsoft entra": "entra",
    "entra id": "entra",
    "microsoft azure": "azure",
    "networking": "network",
}
HELP = {
    "aws-cloudtrail": "Collect CloudTrail management events for one account and region. Confirm data events separately.",
    "aws-guardduty": "Provide GuardDuty findings for the authorized account, region and detector.",
    "aws-asff": "Supply Security Hub CSPM findings as ASFF records.",
    "azure-activity": "Use Activity Log records for the approved subscription. Sign-ins are separate.",
    "azure-defender": "Include Defender for Cloud alert revisions for this subscription. Check older active alerts separately.",
    "entra-signins": "Include Graph sign-in status and visible risk fields. Confirm tenant-wide read authorization.",
    "entra-audit": "Include directory audit activity, initiating identity and result for the approved tenant.",
    "entra-workloads": "Export service principal or managed identity sign-ins with outcome and resource ID.",
    "gcp-audit": "Use Cloud Audit Logs with protoPayload for the approved project. Verify log-view filters.",
    "github-audit": "Use one GitHub organization audit JSON export. Pin organization in this policy source and verify every page and time window.",
    "k8s-audit": "Export Kubernetes audit events with stage, timestamp and outcome for the approved cluster.",
    "apps": "Export security events from the application. Use stable non-secret references. Never include active session credentials.",
    "treasury": "Map audit records to payee_change and payment stages with opaque revision references, independent identities and exact outcomes. Exclude financial details.",
    "cicd": "Have the pipeline export deployment and pipeline_change events. Include the immutable artifact digest.",
    "network": "Map authorized firewall or network detections to normalized categories and outcomes.",
    "endpoints": "Use normalized endpoint detections with a stable event ID, device ID, category and severity.",
    "normalized": "Map approved events to stable id, time, category and outcome. Include severity for findings.",
    "deployment-inventory": "Compare a fresh runtime snapshot against independently approved workload digests.",
}
QUESTIONS = [
    {
        "field": "infrastructure",
        "ask": "What infrastructure should I monitor?",
        "multiple": True,
        "options": [
            {"id": k, "name": v[0], "detail": v[1], "feeds": list(v[2])} for k, v in INFRA.items()
        ],
    },
    {
        "field": "interval_minutes",
        "ask": "How often should I check it?",
        "default": 5,
        "options": [5, 10, 15, 30, 60, 1440],
        "range": [1, 1440],
    },
    {
        "field": "alerts",
        "ask": "Where should alerts go?",
        "default": "local",
        "options": CONNECTIONS,
        "hint": "Choose a non-email destination. Use a service alias only. Never paste a URL, credential or token.",
    },
]


def catalog():
    return {
        "questions": QUESTIONS,
        "extras": {k: {"name": v[0], "parent": v[1]} for k, v in EXTRAS.items()},
    }


def number_or_alias(value, mapping, aliases=None):
    item = value.strip().lower()
    if item.isascii() and item.isdigit() and len(item) <= 2 and 1 <= int(item) <= len(mapping):
        return list(mapping)[int(item) - 1]
    return (aliases or {}).get(item, item)


def infrastructure(text):
    names = re.split(r"\s*(?:[,;+&]|\band\b)\s*", text.lower().strip())
    result = []
    for name in names:
        if name in ALIASES:
            result.append(ALIASES[name])
        else:
            result.extend(number_or_alias(word, INFRA, ALIASES) for word in name.split())
    require(result and all(item in INFRA for item in result), "choose-infrastructure")
    return list(dict.fromkeys(result))


def minutes(text):
    value = text.lower().strip()
    if value in ("hourly", "every hour", "one hour"):
        return 60
    if value in ("daily", "every day", "once a day"):
        return 1440
    match = re.fullmatch(
        r"(?:every\s+)?([0-9]{1,4})\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)?",
        value,
    )
    require(match, "invalid-interval_minutes")
    n = int(match[1]) * {"h": 60, "d": 1440}.get((match[2] or "m")[0], 1)
    require(1 <= n <= 1440, "invalid-interval_minutes")
    return n


def cadence(n):
    if n == 1440:
        return "daily"
    if n == 60:
        return "hourly"
    if n == 1:
        return "every minute"
    return f"every {n} minutes"


def destination(text):
    mode = number_or_alias(
        text,
        CONNECTIONS,
        {"microsoft teams": "teams", "inbox": "local", "webhook": "https", "jira": "ticket"},
    )
    require(mode in CONNECTIONS, "choose-alert-channel")
    return mode


def check_alerts(raw):
    if isinstance(raw, str):
        raw = {"mode": raw}
    require(
        isinstance(raw, dict) and isinstance(raw.get("mode"), str) and raw["mode"] in CONNECTIONS,
        "choose-alert-channel",
    )
    if raw["mode"] == "local":
        allowed(raw, {"mode"})
    else:
        allowed(raw, {"mode", "destination"})
        require("destination" in raw, "missing-destination")
        slug(raw["destination"])
    return dict(raw)


def feed_id(group, kind):
    return group if kind == "normalized" else kind


def choices(answer):
    required = {"infrastructure", "interval_minutes", "alerts"}
    allowed(
        answer, required | {"monitor", "owner", "environment", "extra_feeds", "direct"}, required
    )
    groups = answer["infrastructure"]
    require(
        isinstance(groups, list)
        and groups
        and all(isinstance(i, str) and i in INFRA for i in groups)
        and len(set(groups)) == len(groups),
        "choose-infrastructure",
    )
    interval = answer["interval_minutes"]
    require(type(interval) is int and 1 <= interval <= 1440, "invalid-interval_minutes")
    extras = answer.get("extra_feeds", [])
    require(
        isinstance(extras, list)
        and all(isinstance(k, str) and k in EXTRAS and EXTRAS[k][1] in groups for k in extras)
        and len(set(extras)) == len(extras),
        "invalid-extra-feeds",
    )
    alerts = check_alerts(answer["alerts"])
    direct = answer.get("direct", {})
    require(isinstance(direct, dict), "invalid-direct-selector")
    cfg = {
        "version": 1,
        "alert_mode": "proactive",
        "monitor": slug(answer.get("monitor", "infra-watch")),
        "interval_minutes": interval,
        "initial_minutes": max(60, interval),
        "max_catchup_minutes": max(1440, interval * 2 + 60),
        "stale_minutes": max(15, min(1440, 2 * interval + 1)),
        "sources": [],
        "scopes": {},
        "changes": [],
    }
    for group in groups:
        scope = {
            "owner": slug(answer.get("owner", "security-ops")),
            "environment": answer.get("environment", "unknown"),
            "criticality": "unknown",
            "exposure": "unknown",
            "required_sources": [],
            "assets": {},
        }
        cfg["scopes"][group] = scope
        for kind in [*INFRA[group][2], *(k for k in extras if EXTRAS[k][1] == group)]:
            sid = feed_id(group, kind)
            scope["required_sources"].append(sid)
            src = {"kind": kind, "scope": group, "id": sid}
            if sid in direct:
                spec = direct[sid]
                require(
                    kind in LIVE and isinstance(spec, dict) and set(spec) <= selector_keys(kind),
                    "invalid-direct-selector",
                )
                src.update(input="cli", **spec)
            else:
                src.update(input="file", path=f"exports/{sid}.json")
            cfg["sources"].append(src)
    require(set(direct) <= {s["id"] for s in cfg["sources"]}, "invalid-direct-selector")
    return validate(copy.deepcopy(cfg)), alerts


def selector_keys(kind):
    if kind.startswith("aws-"):
        return {"account", "region", "profile"} | (
            {"detector"} if kind == "aws-guardduty" else set()
        )
    if kind == "gcp-audit":
        return {"project"}
    return {"tenant", "subscription"}


def feed_steps(cfg):
    rows = []
    for s in cfg["sources"]:
        item = {k: s[k] for k in ("id", "kind", "input", "scope")}
        detail = (
            HELP.get(s["id"])
            if s["kind"] == "normalized"
            and s["id"] in ("network", "cicd", "endpoints", "apps", "treasury")
            else None
        )
        item["instruction"] = detail or HELP[s["kind"]]
        if s["input"] == "file":
            item["path"] = s["path"]
        else:
            item["binary"] = (
                "aws"
                if s["kind"].startswith("aws-")
                else "gcloud"
                if s["kind"] == "gcp-audit"
                else "az"
            )
        rows.append(item)
    return rows


def describe(cfg, alerts):
    return {
        "monitor": cfg["monitor"],
        "infrastructure": list(cfg["scopes"]),
        "interval_minutes": cfg["interval_minutes"],
        "cadence": cadence(cfg["interval_minutes"]),
        "first_window_minutes": cfg["initial_minutes"],
        "feeds": feed_steps(cfg),
        "alerts": alerts,
        "alert_mode": cfg.get("alert_mode", "standard"),
        "alerts_label": CONNECTIONS[alerts["mode"]] if alerts else "Existing route unknown",
        "has_cli": any(s["input"] == "cli" for s in cfg["sources"]),
        "schedule": "unverified",
        "delivery": "local-queue-only" if alerts and alerts["mode"] == "local" else "unverified",
    }
