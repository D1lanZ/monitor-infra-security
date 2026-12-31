"""Read one local export or try a built-in example. No collector, ledger, network or delivery."""

import argparse
import json
import os
import stat
import sys
from pathlib import Path

from adapters import ADAPTERS, GITHUB_ACTIONS, normalize
from policy import RELEASE, Invalid, parse, require, validate
from response import advice
from triage import Policy

MAX_FILE = 8 * 1024 * 1024
MAX_ROWS = 2000
SAMPLE = [
    {
        "id": "first",
        "time": "2026-12-01T11:48:15Z",
        "actor": "example-subject",
        "resource": "console",
        "category": "risky_signin",
        "outcome": "success",
        "confidence": "high",
    },
    {
        "id": "second",
        "time": "2026-12-01T11:54:12Z",
        "actor": "example-subject",
        "resource": "store",
        "category": "unusual_transfer",
        "outcome": "success",
        "confidence": "high",
    },
]
LIMITS = "One export only. Timing, completeness, asset context and approvals are unverified."
MESSAGES = {
    "missing-input": "Supply both the format and a local file, or neither for the sample.",
    "unknown-format": "Use --help to choose the event format.",
    "invalid-file": "Choose a readable, regular JSON or JSONL file. Links are unsupported.",
    "oversize": "Split the export into files of at most 8 MiB and 2,000 records.",
    "invalid-json": "Check UTF-8 JSON, or use a .jsonl or .ndjson file for one object per line.",
    "no-records": "The export is empty. Check the selected window and the exporter's permissions.",
    "no-valid-records": "Check the format, event identifiers and UTC timestamps. No usable records.",
    "multiple-scopes": "Split the file by account, tenant or identity realm before reviewing.",
    "ambiguous-export": "Supply a single provider result or one array of events.",
    "conflicting-id": "The same event ID has conflicting records. Reconcile them at the source.",
}


def options(parser):
    parser.add_argument("kind", nargs="?", metavar="FORMAT", help=", ".join(sorted(ADAPTERS)))
    parser.add_argument("file", nargs="?", type=Path, help="One approved JSON or JSONL export")
    parser.add_argument(
        "--json", action="store_true", help="Show all cases with evidence positions"
    )


def read_rows(path, gaps):
    """Use record numbers in JSON and original physical line numbers in JSONL."""
    try:
        require(stat.S_ISREG(path.lstat().st_mode), "invalid-file")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "invalid-file")
            raw = stream.read(MAX_FILE + 1)
        require(len(raw) <= MAX_FILE, "oversize")
        text = raw.decode("utf-8-sig")
    except OSError:
        raise Invalid("invalid-file") from None
    except UnicodeError:
        raise Invalid("invalid-json") from None
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        for number, line in enumerate(text.split("\n"), 1):
            if line.strip():
                try:
                    yield number, parse(line)
                except Invalid:
                    yield number, None
        return
    data = parse(text)
    if isinstance(data, dict):
        if any(data.get(k) for k in ("NextToken", "nextLink", "@odata.nextLink", "nextPageToken")):
            gaps.add("unread-page")
        if "complete" in data and data["complete"] is not True:
            gaps.add("incomplete-export")
        containers = [
            data[k]
            for k in ("records", "Records", "Events", "Findings", "value", "items", "entries")
            if isinstance(data.get(k), list)
        ]
        require(len(containers) <= 1, "ambiguous-export")
        data = containers[0] if containers else [data]
    require(isinstance(data, list), "invalid-json")
    yield from enumerate(data, 1)


def boundary(kind, row):
    """Reject visibly mixed inputs. Missing labels cannot prove source identity."""
    if kind in {"aws-cloudtrail", "aws-guardduty"}:
        row = row.get("detail", row)
        if "CloudTrailEvent" in row:
            row = parse(row["CloudTrailEvent"])
    fields = ("scope", "realm", "tenantId", "accountId", "subscriptionId", "cluster")
    extra = {
        "github-audit": ("org", "org_id"),
        "normalized": ("source", "tenant", "tenant_id", "account", "account_id", "org", "project"),
        "aws-cloudtrail": ("recipientAccountId",),
        "aws-guardduty": ("AccountId",),
        "aws-asff": ("AwsAccountId",),
        "entra-signins": ("resourceTenantId",),
        "entra-workloads": ("resourceTenantId", "TenantId", "AADTenantId"),
    }
    values = [row.get(k) for k in fields + extra.get(kind, ())]
    if kind == "gcp-audit":
        values.append(row.get("logName", "").partition("/logs/")[0])
    if kind.startswith("azure-"):
        resource = row.get("resourceId") or row.get("id") or ""
        if resource.lower().startswith("/subscriptions/"):
            values.append(resource.split("/")[2].lower())
    require(all(v is None or type(v) in (str, int) for v in values))
    return tuple(values)


def inspect(kind, rows, gaps):
    source = {
        "id": "local",
        "scope": "single",
        "input": "file",
        "path": "export.json",
        "kind": kind,
    }
    cfg = validate(
        {"version": 1, "monitor": "preview", "scopes": {"single": {}}, "sources": [source]}
    )
    salt = os.urandom(32)
    events, positions, scopes = {}, {}, set()
    bad = []
    count = repeats = 0
    for number, row in rows:
        count += 1
        require(count <= MAX_ROWS, "oversize")
        try:
            event = normalize(row, source, cfg, salt, gaps)
            scopes.add(boundary(kind, row))
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError):
            bad.append(number)
            gaps.add("invalid-records")
            continue
        require(len(scopes) == 1, "multiple-scopes")
        ref = event["ref"]
        if ref in events:
            require(event == events[ref], "conflicting-id")
            repeats += 1
            continue
        positions[ref] = number
        events[ref] = event
    require(count, "no-records")
    require(events, "no-valid-records")
    groups = Policy(cfg, salt, set()).build(events.values())
    results = []
    for group in groups.values():
        if group.get("related_to"):
            continue
        evidence = [
            {
                "row": positions[p["ref"]],
                "time": p["time"],
                "event": p["event"],
                "outcome": p["outcome"],
                **(
                    {"action": p["operation"]}
                    if kind == "github-audit" and p.get("operation") in GITHUB_ACTIONS
                    else {}
                ),
            }
            for p in group["proofs"]
        ]
        results.append(
            {
                "priority": group["priority"],
                "score": group["score"],
                "title": group["title"],
                "category": group["category"],
                "count": group["count"],
                "evidence": evidence,
                "confidence": group["confidence"],
                "session_match": group.get("session_match"),
                "weights": group["weights"],
                "advice": advice(group, {"local": kind}),
            }
        )
    results.sort(key=lambda x: (-x["score"], x["evidence"][0]["row"], x["category"]))
    return {
        "release": RELEASE,
        "format": kind,
        "records": count,
        "unique": len(events),
        "duplicates": repeats,
        "invalid_rows": bad,
        "gaps": sorted(gaps),
        "cases": results,
        "unclassified": sum(e["category"] == "other" for e in events.values()),
        "inactive": sum(bool(e["closed"]) for e in events.values()),
        "coverage_verified": False,
        "limits": LIMITS,
        "external_actions": 0,
    }


def summary(data):
    cases = data["cases"]
    n = len(cases)
    mode = "SAMPLE" if data["sample"] else "LOCAL FILE"
    total = data["records"]
    lines = [
        f"{mode}  /  {total} record{'s' if total != 1 else ''}  /  {n} case{'s' if n != 1 else ''}"
    ]
    if data["gaps"]:
        lines.append("Incomplete input · " + ", ".join(data["gaps"]))
    if data["invalid_rows"]:
        invalid = data["invalid_rows"]
        lines.append(
            f"Skipped {len(invalid)} · "
            + ", ".join(str(i) for i in invalid[:8])
            + (" …" if len(invalid) > 8 else "")
        )
    for field in ("duplicates", "unclassified", "inactive"):
        if data[field]:
            lines.append(field.capitalize() + " · " + str(data[field]))
    if not cases:
        lines.append("No case matched in the supplied records. Coverage is unverified.")
    for item in cases[:3]:
        lines += ["", f"{item['priority']}  {item['title']}  ({item['score']}/100)"]
        for p in item["evidence"]:
            event = p["event"].replace("signin", "sign-in").replace("_", " ").capitalize()
            lines.append(f"    #{p['row']}  {p['time']}  {p.get('action', event)} · {p['outcome']}")
        if item["session_match"] == "identity-only":
            lines.append("    Same identity. The session is unconfirmed.")
        elif item["session_match"] == "same-alias":
            lines.append("    Matching session aliases. Verify them in application logs.")
        elif item["session_match"] == "different-alias":
            lines.append("    Different sessions. Check each separately.")
        tip = item["advice"]["verify_now"].split(". ")[0].rstrip(".") + "."
        if item["evidence"][-1]["outcome"] in ("failed", "blocked", "unknown"):
            tip = "Check for a later success or a separate session before taking action."
        if item["category"] == "identity_sequence":
            tip = "Confirm the sign-in independently and verify the follow-up action."
            if item["evidence"][-1]["event"] in (
                "data_exfiltration",
                "unusual_transfer",
                "restricted_export",
            ):
                tip = "Verify the sign-in, destination and whether the transfer completed."
        lines.append("    Next · " + tip)
    if n > 3:
        lines.append(f"\n{n - 3} more. Use --json to see all cases.")
    lines.extend(["", "No alerts sent. No changes made."])
    if data["sample"]:
        lines.append("Try an authorized local export with FORMAT FILE. See --help.")
    else:
        lines.append(LIMITS)
    return "\n".join(lines)


def entry(args):
    sample = args.kind is None and args.file is None
    try:
        require(sample or (args.kind and args.file), "missing-input")
        kind = "normalized" if sample else args.kind
        require(kind in ADAPTERS, "unknown-format")
        gaps = set()
        rows = enumerate(SAMPLE, 1) if sample else read_rows(args.file, gaps)
        report = {"sample": sample, **inspect(kind, rows, gaps)}
        code = 2 if not sample and (report["cases"] or report["gaps"]) else 0
        return (report if args.json else summary(report)), code
    except (Invalid, RecursionError, OverflowError, UnicodeError) as error:
        reason = (
            str(error) if isinstance(error, Invalid) and str(error) in MESSAGES else "invalid-json"
        )
        message = MESSAGES[reason]
        return ({"error": reason, "action": message} if args.json else message), 3


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        epilog="Try python3 -I review.pyz or python3 -I review.pyz github-audit audit.json",
    )
    parser.add_argument("--version", action="version", version="monitor-infra-security " + RELEASE)
    options(parser)
    try:
        result, code = entry(parser.parse_args())
    except Exception:
        print("Preview failed. Check the file format locally before retrying.", file=sys.stderr)
        return 3
    print(result if isinstance(result, str) else json.dumps(result, indent=2, allow_nan=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
