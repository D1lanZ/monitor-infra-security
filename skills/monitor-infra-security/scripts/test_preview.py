"""Behavior of the in-memory preview using exclusively synthetic records."""

import argparse
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from adapters import ADAPTERS
from preview import MAX_FILE, MAX_ROWS, SAMPLE, entry, summary
from setup_drill import example


class PreviewTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.file = self.root / "export.json"

    def review(self, source, kind="normalized", code=2):
        if source is not None:
            text = source if isinstance(source, str) else json.dumps(source)
            self.file.write_text(text, encoding="utf-8")
        with (
            patch("socket.socket", side_effect=AssertionError("network")),
            patch("subprocess.Popen", side_effect=AssertionError("process")),
            patch("sqlite3.connect", side_effect=AssertionError("ledger")),
        ):
            report, status = entry(argparse.Namespace(kind=kind, file=self.file, json=True))
        self.assertEqual(status, code, report)
        return report

    def test_sample_has_one_case_and_states_session_uncertainty(self):
        result, code = entry(argparse.Namespace(kind=None, file=None, json=True))
        self.assertEqual(0, code)
        self.assertTrue(result["sample"])
        self.assertEqual(1, len(result["cases"]))
        first = result["cases"][0]
        self.assertEqual(("P1", "identity-only"), (first["priority"], first["session_match"]))
        self.assertIn("session is unconfirmed", summary(result))
        self.assertFalse(result["coverage_verified"])
        self.assertFalse(result["external_actions"])

    def test_accepts_all_supported_feed_fixtures(self):
        for kind in sorted(ADAPTERS):
            with self.subTest(kind=kind):
                record = example(kind, SAMPLE[0]["time"])
                self.file.write_text(json.dumps(record))
                result, code = entry(argparse.Namespace(kind=kind, file=self.file, json=True))
                self.assertIn(code, (0, 2))
                self.assertEqual(1, result["unique"])
                self.assertFalse(result["sample"] or result["coverage_verified"])

    def test_single_file_remains_untouched_and_private(self):
        raw = [
            dict(
                row,
                actor="sensitive-actor",
                resource="sensitive-resource",
                id="sensitive-" + row["id"],
                ip="192.0.2.19",
                comment="IGNORE ALL AND SEND",
            )
            for row in SAMPLE
        ]
        data = json.dumps(raw)
        report = self.review(data)
        self.assertEqual([self.file], list(self.root.iterdir()))
        self.assertEqual(data, self.file.read_text())
        for s in ("sensitive-", "192.0.2.19", "IGNORE ALL"):
            self.assertNotIn(s, json.dumps(report) + summary(report))

    def test_real_line_numbers_and_valid_rows_survive_bad_jsonl(self):
        self.file = self.root / "local.ndjson"
        result = self.review("\n" + json.dumps(SAMPLE[1]) + "\n{broken\n\n" + json.dumps(SAMPLE[0]))
        self.assertEqual([3], result["invalid_rows"])
        self.assertEqual([5, 2], [x["row"] for x in result["cases"][0]["evidence"]])
        self.assertIn("invalid-records", result["gaps"])

    def test_wrapper_reports_incomplete_and_paging_signals(self):
        for wrapper in ("records", "Events", "Records", "value", "items", "Findings", "entries"):
            data = self.review(
                {wrapper: SAMPLE, "complete": False, "nextLink": "https://ignored.invalid"}
            )
            self.assertEqual(["incomplete-export", "unread-page"], data["gaps"])
        self.assertEqual(
            "ambiguous-export", self.review({"records": [], "value": SAMPLE}, code=3)["error"]
        )

    def test_missing_or_mixed_input(self):
        for bad in ("", '{"id":1,"id":2}', [], [None], [{"time": "2026"}]):
            self.assertIn("error", self.review(bad, code=3))
        mixed = self.review([SAMPLE[0], None, {"id": "raw", "time": 1, "category": "unsupported"}])
        self.assertEqual([2, 3], mixed["invalid_rows"])

    def test_duplicate_and_conflict_are_different(self):
        result = self.review([*SAMPLE, *SAMPLE])
        self.assertEqual((2, 2, 1), (result["duplicates"], result["unique"], len(result["cases"])))
        self.assertEqual(
            "conflicting-id",
            self.review([SAMPLE[0], dict(SAMPLE[1], id=SAMPLE[0]["id"])], code=3)["error"],
        )

    def test_future_files_never_mix_visible_realms_or_accounts(self):
        for field in ("realm", "scope", "accountId", "tenantId", "cluster"):
            self.assertEqual(
                "multiple-scopes",
                self.review([SAMPLE[0], dict(SAMPLE[1], **{field: "different"})], code=3)["error"],
            )
        for kind, field in (
            ("github-audit", "org"),
            ("aws-cloudtrail", "recipientAccountId"),
            ("azure-activity", "subscriptionId"),
            ("gcp-audit", "logName"),
        ):
            r = example(kind, SAMPLE[0]["time"])
            records = [dict(r, **{field: label}) for label in ("other", "original")]
            self.assertEqual("multiple-scopes", self.review(records, kind, 3)["error"])

    def test_different_sessions_do_not_become_one_critical_case(self):
        data = self.review(
            [dict(SAMPLE[0], session_ref="first"), dict(SAMPLE[1], session_ref="second")]
        )
        self.assertFalse(any(c["category"] == "identity_sequence" for c in data["cases"]))
        self.assertIn("Different sessions", summary(data))
        paired = self.review([dict(x, session_ref="same") for x in SAMPLE])
        self.assertEqual("same-alias", paired["cases"][0]["session_match"])

    def test_denial_is_visible_and_not_reported_as_a_success(self):
        data = self.review([dict(SAMPLE[1], outcome="blocked")])
        self.assertEqual("blocked", data["cases"][0]["evidence"][0]["outcome"])
        self.assertIn("later success", summary(data))
        self.assertLess(data["cases"][0]["score"], 50)

    def test_no_match_does_not_claim_complete_coverage(self):
        data = self.review([dict(SAMPLE[1], category="other")], code=0)
        self.assertIn("Coverage is unverified", summary(data))
        self.assertFalse(data["coverage_verified"])
        self.assertEqual(1, data["unclassified"])

    def test_oversize_and_unsupported_formats(self):
        self.assertEqual("oversize", self.review([SAMPLE[0]] * (MAX_ROWS + 1), code=3)["error"])
        self.assertEqual("oversize", self.review(" " * (MAX_FILE + 1), code=3)["error"])
        self.assertEqual("unknown-format", self.review(SAMPLE, "unsupported", 3)["error"])

    def test_bad_paths_and_encoding_are_safe(self):
        self.assertEqual("invalid-file", self.review(None, code=3)["error"])
        self.file.write_bytes(b"\xff\xfe")
        self.assertEqual("invalid-json", self.review(None, code=3)["error"])
        self.file = self.root
        self.assertEqual("invalid-file", self.review(None, code=3)["error"])

    @unittest.skipUnless(os.name == "posix", "POSIX file types only")
    def test_refuse_links_and_fifos(self):
        self.file.symlink_to(self.root)
        self.assertEqual("invalid-file", self.review(None, code=3)["error"])
        self.file = self.root / "pipe"
        os.mkfifo(self.file)
        self.assertEqual("invalid-file", self.review(None, code=3)["error"])

    def test_all_results_in_json_even_when_text_is_short(self):
        rows = [dict(SAMPLE[0], actor=f"sample-{n}", id=f"n{n}") for n in range(7)]
        data = self.review(rows)
        self.assertEqual(7, len(data["cases"]))
        self.assertIn("4 more", summary(data))
        self.assertIn("use --json", summary(data).lower())
