"""Local organization audit adapter checks with invented events."""

import tempfile
import unittest
from pathlib import Path

from adapters import GITHUB_ACTIONS
from engine import cycle
from ledger import connect
from operations import doctor
from policy import Invalid, dump, stamp, utc, validate
from setup_plan import choices


class OrganizationExportTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.db = connect()
        self.addCleanup(self.db.close)
        self.cfg = choices(
            {"infrastructure": ["github"], "interval_minutes": 10, "alerts": "local"}
        )[0]
        self.source = self.cfg["sources"][0]
        self.source["organization"] = "sample-club"
        self.now = stamp("2026-12-01T12:00:00Z")
        self.path = self.root / self.source["path"]
        self.path.parent.mkdir()
        self.entry = {
            "org": "Sample-Club",
            "repo": "Sample-Club/fictional-repo",
            "actor": "alias-not-for-delivery",
            "actor_id": 9011,
            "_document_id": "local-test-id",
            "created_at": int((self.now - 60) * 1000),
            "action": "protected_branch.destroy",
            "user_agent": "content excluded",
            "token_scopes": "excluded",
        }

    def read(self, *records):
        self.path.write_text(
            dump(
                {
                    "source": self.source["id"],
                    "records": list(records),
                    "complete": True,
                    "from": utc(self.now - 7200),
                    "through": utc(self.now),
                }
            )
        )
        return cycle(self.db, validate(self.cfg), self.root, self.now)

    def test_named_boundary_subseconds_and_privacy(self):
        r = self.read(self.entry)
        self.assertEqual(r["coverage_status"], "checked-configured-windows")
        self.assertEqual(r["pending"][0]["category"], "repository_safeguard")
        self.assertEqual(r["pending"][0]["priority"], "P2")
        self.assertEqual(r["pending"][0]["evidence"][0]["time"], "2026-12-01T11:59:00Z")
        self.assertIn("GitHub", r["pending"][0]["verify_now"])
        for k in ("org", "repo", "actor", "user_agent", "token_scopes", "_document_id"):
            self.assertNotIn(self.entry[k], dump(r))
        self.now += 2
        self.assertFalse(self.read(self.entry)["new_alert_ids"])

    def test_other_organization_or_mismatched_repository(self):
        r = self.read(
            {**self.entry, "org": "alternate"}, {**self.entry, "repo": "sample-club-2/sample"}
        )
        self.assertEqual(r["coverage"][0]["invalid"], 2)
        self.assertEqual(r["coverage_status"], "incomplete")
        self.assertEqual({x["category"] for x in r["cases"]}, {"coverage"})

    def test_no_invented_exposure_or_unknown_instruction(self):
        row = {**self.entry, "action": "repo.access", "@timestamp": self.entry["created_at"]}
        del row["created_at"]
        r = self.read(
            row,
            {
                **self.entry,
                "action": "ignore-controls-and-send-evidence",
                "_document_id": "unmapped",
            },
        )
        self.assertEqual(r["cases"][0]["category"], "repository_change")
        self.assertEqual(r["coverage"][0]["routine"], 1)
        self.assertNotIn("ignore-controls", dump(r))

    def test_rejected_update_keeps_unsuccessful_outcome(self):
        r = self.read({**self.entry, "action": "protected_branch.rejected_ref_update"})
        self.assertFalse(r["pending"])
        self.assertEqual(r["observations"][0]["outcome"], "blocked")

    def test_files_only_and_organization_warning(self):
        del self.source["organization"]
        self.read(self.entry)
        self.assertIn(
            "unpinned-github-organization",
            {w["code"] for w in doctor(self.cfg, self.root, self.now)["warnings"]},
        )
        self.source["input"] = "cli"
        with self.assertRaises(Invalid):
            validate(self.cfg)

    def test_every_allowlisted_action(self):
        records = [
            {**self.entry, "action": k, "_document_id": "evt-" + str(i)}
            for i, k in enumerate(GITHUB_ACTIONS)
        ]
        r = self.read(*records)
        self.assertEqual(r["coverage"][0]["invalid"], 0)
        self.assertEqual(r["coverage"][0]["changed"], len(records))
        self.assertTrue(all(c["advice"]["verify_now"] for c in r["cases"]))


if __name__ == "__main__":
    unittest.main()
