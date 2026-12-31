#!/usr/bin/env python3
"""Run two passes and an interrupted feed in a disposable workspace. No accounts or network."""

import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parents[1] / "monitor.py"


def main():
    print("LOCAL LAB   /   synthetic records only")
    with tempfile.TemporaryDirectory(prefix="review lab ") as scratch:
        root = Path(scratch) / "monitor"

        def cli(*arguments, answers=None, code=0):
            result = subprocess.run(
                [sys.executable, "-B", str(LAUNCHER), *map(str, arguments)],
                input=json.dumps(answers) if answers else "",
                capture_output=True,
                text=True,
                timeout=60,
                cwd=scratch,
                env={**os.environ, "MONITOR_WORKSPACE": str(root)},
            )
            if code != result.returncode:
                raise SystemExit("Unexpected local result. " + result.stderr[:300])
            return json.loads(result.stdout)

        answers = {
            "monitor": "training",
            "infrastructure": ["apps", "github"],
            "interval_minutes": 5,
            "alerts": {"mode": "local"},
        }
        start = cli("setup", "--answers", "-", "--save", answers=answers)
        print("1   Guided setup       " + start["practice"]["status"] + " in an isolated folder")
        now = datetime.now(timezone.utc)

        def ago(seconds):
            return (now - timedelta(seconds=seconds)).isoformat(timespec="seconds")

        def emit(source, records, complete=True):
            export = root / "exports" / (source + ".json")
            temporary = export.with_suffix(".next")
            body = {
                "source": source,
                "from": ago(7200),
                "through": ago(1),
                "complete": complete,
                "records": records,
            }
            temporary.write_text(json.dumps(body), encoding="utf-8")
            temporary.replace(export)

        # No sample has permission to send anything. The GitHub record models a branch rule change.
        emit(
            "github-audit",
            [
                {
                    "_document_id": "sample-release",
                    "org": "example-org",
                    "repo": "example-org/service",
                    "actor_id": 71,
                    "created_at": ago(100),
                    "action": "protected_branch.destroy",
                }
            ],
        )
        emit(
            "apps",
            [
                {
                    "id": "signal-1",
                    "time": ago(80),
                    "actor": "example-user",
                    "resource": "example-app",
                    "category": "risky_signin",
                    "confidence": "high",
                    "outcome": "success",
                },
                {
                    "id": "signal-2",
                    "time": ago(60),
                    "actor": "example-user",
                    "resource": "example-app",
                    "category": "restricted_export",
                    "confidence": "high",
                    "outcome": "success",
                },
            ],
        )
        pilot = cli("setup", "--pilot")
        if pilot["review_counts"] != {"P1": 1, "P2": 1} or len(pilot["pending"]) != 2:
            raise SystemExit("Pilot did not identify the expected two cases")
        print("2   Pilot              two incident alerts in the local queue")
        for a in pilot["pending"]:
            print("    " + a["priority"] + "  " + a["title"])
        command = ("watch", "--config", root / "policy.json", "--state-dir", root / "state")
        repeated = cli(*command, code=2)
        if repeated["new_alert_ids"] or repeated["pending"] != pilot["pending"]:
            raise SystemExit("The replay changed the alert queue")
        print("3   Same window        zero duplicate alerts, two receipts still pending")
        emit("github-audit", [], complete=False)
        missing = cli(*command, code=2)
        if missing["verified_source_count"] != 1 or missing["coverage_status"] != "incomplete":
            raise SystemExit("Missing source was not flagged")
        print("4   Interrupted feed   one of two windows verified, coverage issue raised")
        print("    A watch exit of 2 means the report needs attention.")
        print("    No receipt was invented. No hold or delivery was attempted.")
    print("Temporary lab removed.")


if __name__ == "__main__":
    main()
