"""Trusted policy, time handling and non-identifying evidence references."""

import hashlib
import hmac
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from signals import APPLICATION_RULES

VERSION = 1
RELEASE = "3.1.0"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
DAY = 86400
HISTORY = 7 * DAY
MAX_BYTES = 32 * 1024 * 1024
MAX_RECORDS = 20000
SLUG = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")
GUID = re.compile(r"[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
KINDS = {
    "aws-cloudtrail",
    "aws-guardduty",
    "aws-asff",
    "azure-activity",
    "azure-defender",
    "entra-signins",
    "entra-audit",
    "entra-workloads",
    "gcp-audit",
    "k8s-audit",
    "github-audit",
    "normalized",
    "deployment-inventory",
}
LIVE = KINDS - {
    "deployment-inventory",
    "aws-asff",
    "entra-workloads",
    "github-audit",
    "k8s-audit",
    "normalized",
}
SEVERITIES = ("informational", "low", "medium", "high", "critical")
CATEGORIES = set(APPLICATION_RULES) | {
    "signin",
    "risky_signin",
    "account_compromise",
    "root_activity",
    "credential_change",
    "mfa_change",
    "role_change",
    "logging_disabled",
    "logging_change",
    "backup_risk",
    "destructive_activity",
    "ransomware",
    "unusual_transfer",
    "data_exfiltration",
    "network_change",
    "public_exposure",
    "deployment",
    "artifact_mismatch",
    "pipeline_change",
    "finding",
    "vulnerability",
    "malware",
    "cost_anomaly",
    "workload_access",
    "secret_access",
    "policy_denial",
    "other",
}
CHANGEABLE = {
    "deployment",
    "pipeline_change",
    "network_change",
    "role_change",
    "credential_change",
    "mfa_change",
    "logging_change",
}
CONTEXT = {"environment", "criticality", "exposure", "sensitive", "owner"}
DEFAULTS = {
    "environment": "unknown",
    "criticality": "unknown",
    "exposure": "unknown",
    "sensitive": None,
    "owner": "unassigned",
}
LIMITS = {
    "initial_minutes": (60, 1, 10080),
    "overlap_minutes": (30, 1, 1440),
    "max_catchup_minutes": (1440, 5, 10080),
    "stale_minutes": (15, 1, 1440),
    "remind_minutes": (60, 5, 1440),
    "limit": (2000, 10, MAX_RECORDS),
    "interval_minutes": (5, 1, 1440),
    "delivery_sla_minutes": (10, 1, 1440),
}


THRESHOLDS = {
    "failed_signins": (5, 3, 40),
    "incomplete_mfa": (5, 3, 40),
    "distinct_identities": (5, 3, 40),
    "failure_window_minutes": (10, 1, 60),
    "sequence_minutes": (30, 1, 120),
}


class Invalid(ValueError):
    """A fixed, safe error code. Never interpolate untrusted input."""


def require(test, code="invalid-record"):
    if not test:
        raise Invalid(code)


def string(v, pattern=None, code="invalid-record"):
    require(
        isinstance(v, str)
        and v.strip()
        and len(v) <= 4096
        and (not pattern or pattern.fullmatch(v)),
        code,
    )
    return v


def slug(v):
    return string(v, SLUG, "invalid-alias")


def _object(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "duplicate-json-key")
        result[k] = v
    return result


def parse(text):
    def invalid(_):
        raise Invalid("invalid-json-number")

    try:
        return json.loads(text, object_pairs_hook=_object, parse_constant=invalid)
    except (ValueError, RecursionError, UnicodeError):
        raise Invalid("invalid-json") from None


def dump(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False)


def read_text(path, bound=MAX_BYTES):
    p = Path(path)
    require(p.is_file(), "file-unavailable")
    with p.open("rb") as f:
        data = f.read(bound + 1)
    require(len(data) <= bound, "file-size-limit")
    try:
        return data.decode("utf-8-sig")
    except UnicodeError:
        raise Invalid("invalid-encoding") from None


def stamp(raw):
    """Accept explicit offsets only. Keep subsecond order from source timestamps."""
    if type(raw) in (int, float):
        require(0 < raw < 4102444800, "invalid-time")
        return float(raw)
    require(
        isinstance(raw, str)
        and len(raw) < 60
        and re.fullmatch(
            r"\d{4}-\d\d-\d\d[Tt ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:[Zz]|[+-]\d\d:\d\d)", raw
        ),
        "invalid-time",
    )
    raw = re.sub(r"[Zz]$", "+00:00", raw)
    # Python 3.9 accepts only three or six fractional digits.
    raw = re.sub(r"\.(\d+)", lambda m: "." + m[1].ljust(6, "0")[:6], raw)
    try:
        ts = datetime.fromisoformat(raw).timestamp()
    except (OverflowError, OSError, ValueError):
        raise Invalid("invalid-time") from None
    require(0 < ts < 4102444800, "invalid-time")
    return ts


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def key(salt, *parts):
    return hmac.new(salt, dump(parts).encode(), hashlib.sha256).hexdigest()[:20]


def allowed(obj, fields, required=()):
    require(
        isinstance(obj, dict) and set(obj) <= set(fields) and set(required) <= set(obj),
        "invalid-config-fields",
    )


def context(obj):
    for field, choices in (
        ("environment", ("prod", "staging", "dev", "unknown")),
        ("criticality", ("critical", "high", "standard", "low", "unknown")),
        ("exposure", ("internet", "internal", "isolated", "unknown")),
    ):
        require(obj.get(field, "unknown") in choices, "invalid-context")
    if "owner" in obj:
        slug(obj["owner"])
    if "sensitive" in obj:
        require(isinstance(obj["sensitive"], bool), "invalid-context")


def check_source(s, scopes):
    require(isinstance(s, dict), "invalid-source")
    kind = s.get("kind")
    require(kind in KINDS and s.get("scope") in scopes, "invalid-source-kind-or-scope")
    base = {"id", "kind", "scope", "input"}
    common = base | {"stale_minutes", "realm", "limit"}
    slug(s.get("id"))
    if "realm" in s:
        slug(s["realm"])
    for k in ("stale_minutes", "limit"):
        if k in s:
            _, lo, hi = LIMITS[k]
            require(type(s[k]) is int and lo <= s[k] <= hi, "invalid-source-limit")
    if s.get("input") == "file":
        if kind == "github-audit":
            common.add("organization")
            if "organization" in s:
                string(
                    s["organization"],
                    re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}"),
                    "invalid-organization",
                )
        allowed(s, common | {"path"}, base | {"path"})
        string(s["path"], code="invalid-source-path")
        return
    require(s.get("input") == "cli" and kind in LIVE, "invalid-source-mode")
    if kind.startswith("aws-"):
        extra = {"account", "region", "profile"}
        if kind == "aws-guardduty":
            extra.add("detector")
        allowed(s, common | extra, base | (extra - {"profile"}))
        for k, regex in (
            ("account", r"[0-9]{12}"),
            ("region", r"[a-z]{2}(-[a-z0-9]+)+-\d+"),
            ("profile", r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}"),
            ("detector", r"[a-fA-F0-9]{32}"),
        ):
            if k in s:
                string(s[k], re.compile(regex), "invalid-aws-selector")
    elif kind == "gcp-audit":
        allowed(s, common | {"project"}, base | {"project"})
        string(s["project"], re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]"), "invalid-project")
    else:
        extra = {"tenant", "subscription"}
        allowed(s, common | extra, base | extra)
        for k in extra:
            string(s[k], GUID, "invalid-azure-selector")


def validate(cfg):
    fields = {"version", "monitor", "scopes", "sources"}
    allowed(cfg, fields | set(LIMITS) | {"changes", "kev", "thresholds", "alert_mode"}, fields)
    require(type(cfg["version"]) is int and cfg["version"] == VERSION, "invalid-version")
    slug(cfg["monitor"])
    require(cfg.get("alert_mode", "standard") in ("standard", "proactive"), "invalid-alert-mode")
    for k, (default, low, high) in LIMITS.items():
        v = cfg.setdefault(k, default)
        require(type(v) is int and low <= v <= high, "invalid-" + k)
    require(
        max(cfg["initial_minutes"], cfg["overlap_minutes"], cfg["interval_minutes"])
        <= cfg["max_catchup_minutes"],
        "invalid-window-limits",
    )
    thresholds = cfg.setdefault("thresholds", {})
    allowed(thresholds, THRESHOLDS)
    for k, (default, low, high) in THRESHOLDS.items():
        val = thresholds.setdefault(k, default)
        require(type(val) is int and low <= val <= high, "invalid-" + k)
    scopes = cfg["scopes"]
    require(isinstance(scopes, dict) and scopes, "missing-scopes")
    for name, scope in scopes.items():
        slug(name)
        allowed(
            scope,
            CONTEXT | {"assets", "expected_signin_cidrs", "workload_targets", "required_sources"},
        )
        context(scope)
        require(isinstance(scope.get("assets", {}), dict), "invalid-assets")
        for native, asset in scope.get("assets", {}).items():
            string(native, code="invalid-asset-key")
            allowed(asset, CONTEXT | {"alias", "deployment"}, {"alias"})
            if "deployment" in asset:
                spec = asset["deployment"]
                allowed(spec, {"source", "digests"}, {"source", "digests"})
                slug(spec["source"])
                require(
                    isinstance(spec["digests"], list) and 1 <= len(spec["digests"]) <= 64,
                    "invalid-baseline",
                )
                for digest in spec["digests"]:
                    string(digest, DIGEST, "invalid-baseline-digest")
            context(asset)
            slug(asset["alias"])
        required = scope.get("required_sources", [])
        require(isinstance(required, list) and len(required) <= 256, "invalid-required-sources")
        for source_id in required:
            slug(source_id)
        targets = scope.get("workload_targets", {})
        require(isinstance(targets, dict), "invalid-workload-policy")
        for actor, resources in targets.items():
            string(actor, code="invalid-workload-policy")
            require(
                isinstance(resources, list) and 0 < len(resources) <= 512, "invalid-workload-policy"
            )
            for resource in resources:
                string(resource, code="invalid-workload-policy")
        networks = scope.get("expected_signin_cidrs", [])
        require(isinstance(networks, list) and len(networks) <= 256, "invalid-networks")
        for cidr in networks:
            try:
                ipaddress.ip_network(string(cidr))
            except ValueError:
                raise Invalid("invalid-networks") from None
    sources = cfg["sources"]
    require(isinstance(sources, list) and 0 < len(sources) <= 256, "missing-sources")
    ids = set()
    for s in sources:
        check_source(s, scopes)
        require(s["id"] not in ids, "duplicate-source")
        ids.add(s["id"])
    for scope_name, scope in scopes.items():
        baselines = {
            a["deployment"]["source"] for a in scope.get("assets", {}).values() if "deployment" in a
        }
        for s in sources:
            if s["id"] in baselines:
                require(
                    s["scope"] == scope_name and s["kind"] == "deployment-inventory",
                    "invalid-inventory-source",
                )
            if s["kind"] == "deployment-inventory" and s["scope"] == scope_name:
                require(s["id"] in baselines, "missing-deployment-baseline")
    require(isinstance(cfg.get("changes", []), list), "invalid-changes")
    for change in cfg.get("changes", []):
        required = {"ticket", "scope", "actor", "resource", "category", "start", "end", "source"}
        allowed(change, required | {"artifact"}, required)
        slug(change["ticket"])
        require(
            change["category"] in CHANGEABLE
            and any(s["id"] == change["source"] and s["scope"] == change["scope"] for s in sources),
            "invalid-change-scope",
        )
        for k in ("actor", "resource"):
            require(string(change[k], code="invalid-change") != "*", "invalid-change")
        require(0 < stamp(change["end"]) - stamp(change["start"]) <= DAY, "invalid-change-window")
        if change["category"] == "deployment" or "artifact" in change:
            string(change.get("artifact"), re.compile(r"sha256:[0-9a-f]{64}"), "invalid-artifact")
    if "kev" in cfg:
        allowed(cfg["kev"], {"path", "checked_at"}, {"path"})
        string(cfg["kev"]["path"], code="invalid-kev-path")
        if "checked_at" in cfg["kev"]:
            stamp(cfg["kev"]["checked_at"])
    return cfg


def load_config(path):
    try:
        cfg = parse(read_text(path, 2 * 1024 * 1024))
        return validate(cfg)
    except (KeyError, TypeError, AttributeError):
        raise Invalid("invalid-config") from None
