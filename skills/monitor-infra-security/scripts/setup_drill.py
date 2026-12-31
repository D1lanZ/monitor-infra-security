"""Exercise the selected record formats, queue, replay and route preview in isolation."""

import tempfile
from pathlib import Path

from delivery import deliver
from engine import cycle
from ledger import connect
from policy import dump, require, utc, validate

DIGEST = "sha256:" + "a" * 64


def example(kind, at):
    """Minimal invented records. Never install these in the user's export folder."""
    return {
        "aws-cloudtrail": {
            "eventID": "trial-1",
            "eventTime": at,
            "eventName": "DescribeInstances",
            "userIdentity": {"type": "AssumedRole", "principalId": "trial-role"},
        },
        "aws-guardduty": {
            "Id": "trial-2",
            "Severity": 2,
            "UpdatedAt": at,
            "Service": {"Archived": False},
        },
        "aws-asff": {"Id": "trial-3", "Severity": {"Label": "LOW"}, "UpdatedAt": at},
        "azure-activity": {
            "eventDataId": "trial-4",
            "eventTimestamp": at,
            "operationName": {"value": "Microsoft.Resources/subscriptions/resourceGroups/read"},
            "status": {"value": "Succeeded"},
            "resourceId": "trial-group",
        },
        "azure-defender": {
            "id": "trial-5",
            "properties": {
                "timeGeneratedUtc": at,
                "severity": "Low",
                "status": "Active",
                "alertType": "Trial",
            },
        },
        "entra-signins": {
            "id": "trial-6",
            "createdDateTime": at,
            "userId": "trial-user",
            "appId": "trial-app",
            "riskLevelAggregated": "none",
            "status": {"errorCode": 0},
        },
        "entra-audit": {
            "id": "trial-7",
            "activityDateTime": at,
            "activityDisplayName": "Add member to role",
            "initiatedBy": {"user": {"id": "trial-user"}},
            "targetResources": [{"id": "trial-role"}],
            "result": "failure",
        },
        "entra-workloads": {
            "Id": "trial-8",
            "TimeGenerated": at,
            "ServicePrincipalId": "trial-principal",
            "ResourceIdentity": "trial-service",
            "ResultType": "0",
        },
        "gcp-audit": {
            "insertId": "trial-9",
            "timestamp": at,
            "protoPayload": {
                "methodName": "google.iam.admin.v1.GetRole",
                "resourceName": "trial-role",
            },
        },
        "github-audit": {
            "_document_id": "sample-login-14",
            "created_at": at,
            "org": "sample-org",
            "action": "org.add_member",
            "actor_id": 42,
        },
        "k8s-audit": {
            "auditID": "trial-10",
            "stageTimestamp": at,
            "stage": "ResponseComplete",
            "verb": "get",
            "objectRef": {"resource": "pods", "name": "trial-pod"},
            "responseStatus": {"code": 200},
        },
        "deployment-inventory": {"time": at, "resource": "trial/service", "digests": [DIGEST]},
        "normalized": {
            "id": "trial-11",
            "time": at,
            "category": "finding",
            "severity": "low",
            "outcome": "observed",
            "resource": "trial-service",
        },
    }[kind]


def exercise(cfg, alerts, now):
    # Reconstruct rather than copy: NO configured paths, cloud selectors, state, baselines,
    # route URLs, real customer records or external feeds may enter the practice cycle.
    with tempfile.TemporaryDirectory(prefix="infra-practice-") as tmp:
        root = Path(tmp)
        trial = {
            "version": 1,
            "monitor": "practice",
            "interval_minutes": cfg["interval_minutes"],
            "max_catchup_minutes": max(60, cfg["max_catchup_minutes"]),
            "scopes": {},
            "sources": [],
        }
        kinds = sorted({s["kind"] for s in cfg["sources"]})
        t = utc(now - 5)
        for i, kind in enumerate([*kinds, "normalized"]):
            sid = f"sample-{i}" if i < len(kinds) else "exercise"
            spec = {"owner": "exercise-ops", "environment": "prod", "required_sources": [sid]}
            if kind == "deployment-inventory":
                spec["assets"] = {
                    "trial/service": {
                        "alias": "trial-service",
                        "deployment": {"source": sid, "digests": [DIGEST]},
                    }
                }
            trial["scopes"][sid] = spec
            path = sid + ".json"
            trial["sources"].append(
                {"id": sid, "scope": sid, "kind": kind, "input": "file", "path": path}
            )
            row = example(kind, t)
            if sid == "exercise":
                row = {
                    "id": "practice-alarm",
                    "time": t,
                    "category": "ransomware",
                    "severity": "critical",
                    "confidence": "high",
                    "resource": "trial-service",
                    "outcome": "observed",
                }
            body = {
                "source": sid,
                "from": utc(now - 7200),
                "through": utc(now),
                "complete": True,
                "records": [row],
            }
            (root / path).write_text(dump(body), encoding="utf-8")
        validate(trial)
        state = root / "state"

        def run(first):
            db = connect(state, create=first)
            try:
                result = cycle(db, trial, root, now, live=False, demo=True)
                db.commit()
                return result
            finally:
                db.close()

        first = run(True)
        again = run(False)
        for r in (first, again):
            require(
                r["coverage_status"] == "checked-configured-windows"
                and all(
                    x["rows"] == 1 and x["invalid"] == 0 and x["observed"] for x in r["coverage"]
                ),
                "practice-input-failed",
            )
        ids = set(first["new_alert_ids"])
        sample = next((a for a in first["pending"] if a["scope"] == "exercise"), None)
        require(
            sample and sample["priority"] == "P1" and sample["id"] in ids, "practice-alert-failed"
        )
        require(
            not again["new_alert_ids"] and ids == {a["id"] for a in again["pending"]},
            "practice-replay-failed",
        )
        route = root / "practice-route.json"
        route.write_text(
            dump(
                {
                    "version": 1,
                    "monitor": "practice",
                    "purpose": "non-email-incident-intake",
                    "route": (alerts or {}).get("destination", "practice-inbox"),
                    "scopes": ["exercise"],
                    "endpoint": "https://intake.example.invalid/v1/alerts",
                }
            ),
            encoding="utf-8",
        )
        preview, code = deliver(state, route)
        body = next((i.get("preview") for i in preview["items"] if i["id"] == sample["id"]), None)
        require(
            code == 0
            and preview["mode"] == "preview"
            and body
            and body["alert_id"] == sample["id"]
            and body["priority"] == "P1"
            and body["route"] == preview["route"],
            "practice-preview-failed",
        )
        return {
            "status": "passed",
            "at": utc(now),
            "synthetic": True,
            "formats_checked": kinds,
            "test_priority": body["priority"],
            "test_title": body["title"],
            "test_action": body["verify_now"],
            "queue_persisted": True,
            "duplicates_on_replay": 0,
            "preview": "local" if (alerts or {}).get("mode") == "local" else "payload-only",
            "provider_access_tested": False,
            "destination_contacted": False,
            "sent": 0,
            "production_records_created": 0,
        }
