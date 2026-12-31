"""Offline safety and behavior of the generated dashboard and synthetic drills."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard import render, write_report
from drills import SCENARIOS, simulate
from policy import Invalid

CLI = Path(__file__).resolve().with_name("monitor.py")


class ReviewTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.report, self.others = simulate("incident", True)

    def test_drills_have_no_external_side_effects(self):
        with (
            patch("collect.invoke", side_effect=AssertionError("Unexpected live source")),
            patch("delivery.post", side_effect=AssertionError("Unexpected send")),
        ):
            r, others = simulate("recovery", True)
        self.assertEqual(r["coverage_status"], "checked-configured-windows")
        self.assertFalse(r["pending"])
        self.assertEqual(r["delivery_status"]["receipts_retained"], 3)
        self.assertTrue(any(c["state"] == "verify-source-closure" for c in r["cases"]))
        self.assertTrue(any(c["state"] == "verify-recovery" for c in r["cases"]))
        drift = others["drift"]
        self.assertEqual(len(drift["pending"]), 3)
        self.assertEqual({i["id"] for i in r["cases"]}, {i["id"] for i in drift["cases"]})
        self.assertEqual(drift["coverage_status"], "incomplete")
        self.assertEqual({a["state"] for a in drift["inventory"]}, {"drift", "aligned", "missing"})
        self.assertEqual({a["state"] for a in r["inventory"]}, {"aligned"})
        self.assertEqual(others["incident"]["review_counts"], {"P1": 2, "P3": 1})
        self.assertTrue(
            all(x["demo"] and x["external_actions"] == 0 for x in [r, *others.values()])
        )

    def test_drill_exit_codes_and_html(self):
        for name, expected in [(x, 2 if x == "drift" else 0) for x in SCENARIOS]:
            proc = subprocess.run(
                [sys.executable, "-B", str(CLI), "demo", "--scenario", name, "--format", "html"],
                capture_output=True,
                cwd=self.dir,
            )
            self.assertEqual(proc.returncode, expected)
            self.assertFalse(proc.stderr)
            html = proc.stdout.decode()
            self.assertTrue(html.startswith("<!doctype html>"))
            info = json.loads(
                html.split('<script id="report" type="application/json">')[1].split("</script>")[0]
            )
            self.assertEqual(info["report"]["scenario"], name)
            self.assertEqual(len(info["drills"]), len(SCENARIOS) - 1)
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_protected_html_and_script_integrity(self):
        hostile = "</script><img src=x onerror=alert(5)>&\u2028"
        self.report["cases"][0]["title"] = hostile
        page = render(self.report)
        self.assertNotIn(hostile, page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("connect-src 'none'", page)
        self.assertNotIn("unsafe-eval", page)
        executable = page.split('<script id="app">')[1].split("</script>")[0]
        fp = base64.b64encode(hashlib.sha256(executable.encode()).digest()).decode()
        self.assertIn("script-src 'sha256-" + fp + "'", page)
        data = page.split('<script id="report" type="application/json">')[1].split("</script>")[0]
        self.assertEqual(json.loads(data)["report"]["cases"][0]["title"], hostile)
        self.assertNotIn("192.0.2.15", render(self.report, self.others))
        self.assertNotIn("store/worker", render(self.report, self.others))

    def test_never_mix_drills_with_real_evidence(self):
        with self.assertRaisesRegex(Invalid, "mixed-evidence"):
            render({**self.report, "demo": False}, self.others)
        with self.assertRaisesRegex(Invalid, "mixed-evidence"):
            render(self.report, {"bad": {**self.report, "demo": False}})

    def test_write_and_refresh_only_owned_snapshot(self):
        path = self.dir / "review.html"
        write_report(path, self.report)
        if os.name == "posix":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        write_report(path, self.others["drift"])
        before = path.read_bytes()
        self.assertIn(b'"scenario":"drift"', before)
        with self.assertRaisesRegex(Invalid, "unrelated-review-target"):
            write_report(path, {**self.report, "monitor": "elsewhere"})
        self.assertEqual(before, path.read_bytes())
        unexpected = self.dir / "unrelated.html"
        unexpected.write_text("other content")
        with self.assertRaisesRegex(Invalid, "unrelated-review-target"):
            write_report(unexpected, self.report)
        self.assertEqual(unexpected.read_text(), "other content")
        with self.assertRaisesRegex(Invalid, "invalid-review-path"):
            write_report(self.dir / "data.sqlite3", self.report)
        if os.name == "posix":
            alias = self.dir / "link.html"
            alias.symlink_to(path)
            with self.assertRaisesRegex(Invalid, "unsafe-review-target"):
                write_report(alias, self.report)
            os.link(path, self.dir / "hardlink.html")
            with self.assertRaisesRegex(Invalid, "unsafe-review-target"):
                write_report(path, self.report)
            self.assertEqual(before, path.read_bytes())

    def test_html_io_failure_preserves_committed_run_and_alerts(self):
        cli = [sys.executable, "-B", str(CLI)]
        target = self.dir / "existing.html"
        target.write_text("original")
        cfg = {
            "version": 1,
            "monitor": "dry-run",
            "scopes": {"east": {"owner": "ops"}},
            "sources": [
                {
                    "id": "audit",
                    "scope": "east",
                    "kind": "normalized",
                    "input": "file",
                    "path": "missing.json",
                }
            ],
        }
        (self.dir / "policy.json").write_text(json.dumps(cfg))
        run = subprocess.run(
            cli + ["run", "--state-dir", "db", "--config", "policy.json", "--html", str(target)],
            cwd=self.dir,
            capture_output=True,
        )
        self.assertEqual(run.returncode, 2)
        self.assertEqual(json.loads(run.stderr)["error"], "unrelated-review-target")
        self.assertEqual(target.read_text(), "original")
        pending = json.loads(
            subprocess.check_output(cli + ["pending", "--state-dir", "db"], cwd=self.dir)
        )["pending"]
        self.assertEqual(json.loads(run.stdout)["pending"], pending)
        self.assertEqual(pending[0]["category"], "coverage")
        self.assertEqual(pending[0]["gaps"], ["file-unavailable"])


if __name__ == "__main__":
    unittest.main()
