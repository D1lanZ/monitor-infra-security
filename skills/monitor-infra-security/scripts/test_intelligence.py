"""Tests use a synthetic public catalog response. No network or cloud reads."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import cycle
from intelligence import HOST, PATH, SOURCE, read_catalog, refresh
from ledger import connect
from operations import doctor
from policy import DAY, Invalid, dump, utc, validate
from test_monitor import NOW, event, source


class CatalogTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "kev.json"
        self.source = {
            "catalogVersion": "2026.11.30",
            "dateReleased": utc(NOW - 3600),
            "count": 1,
            "vulnerabilities": [{"cveID": "CVE-2099-1111", "notes": "untrusted text"}],
        }
        self.cfg = validate(
            {
                "version": 1,
                "monitor": "testing",
                "kev": {"path": "kev.json"},
                "scopes": {"main": {"owner": "ops"}},
                "sources": [source()],
            }
        )
        proxy = patch("intelligence.http.client.HTTPSConnection")
        clock = patch("intelligence.time.time", return_value=NOW)
        self.https = proxy.start()
        self.clock = clock.start()
        self.addCleanup(proxy.stop)
        self.addCleanup(clock.stop)
        self.receive = self.https.return_value.getresponse.return_value
        self.receive.status = 200
        self.receive.read.return_value = dump(self.source).encode()

    def test_fixed_url_without_private_parameters(self):
        with self.assertRaisesRegex(Invalid, "public-feed-disabled"):
            refresh(self.path, False)
        self.https.assert_not_called()
        self.assertEqual(refresh(self.path, True)["source"], SOURCE)
        self.assertEqual(self.https.call_args.args, (HOST,))
        call = self.https.return_value.request.call_args
        self.assertEqual(call.args, ("GET", PATH))
        self.assertNotIn("Authorization", call.kwargs["headers"])
        self.assertNotIn("untrusted", self.path.read_text())
        self.assertEqual(read_catalog(self.cfg, self.root, NOW)[1], "loaded")
        self.assertEqual(read_catalog(self.cfg, self.root, NOW - 1)[1], "unavailable")
        self.assertEqual(
            read_catalog(self.cfg, self.root, NOW + 2 * DAY + 1)[1], "stale-positive-matches-only"
        )

    def test_failure_never_overwrites_or_follows_redirects(self):
        refresh(self.path, True)
        before = self.path.read_bytes()
        self.receive.status = 302
        with self.assertRaisesRegex(Invalid, "catalog-source-unavailable"):
            refresh(self.path, True)
        self.assertEqual(self.https.return_value.request.call_count, 2)
        self.receive.status = 200
        self.receive.read.return_value = dump({**self.source, "count": 2}).encode()
        with self.assertRaisesRegex(Invalid, "invalid-catalog-count"):
            refresh(self.path, True)
        self.receive.read.return_value = dump(
            {**self.source, "dateReleased": utc(NOW - 7200)}
        ).encode()
        with self.assertRaisesRegex(Invalid, "catalog-regressed"):
            refresh(self.path, True)
        self.assertEqual(self.path.read_bytes(), before)
        self.path.write_text('{"ordinary":"file"}')
        with self.assertRaisesRegex(Invalid, "unrelated-catalog-target"):
            refresh(self.path, True)
        self.assertEqual(json.loads(self.path.read_text()), {"ordinary": "file"})

    def test_loss_preserves_existing_positive_and_flags_gap(self):
        refresh(self.path, True)
        db = connect()
        self.addCleanup(db.close)
        (self.root / "test.json").write_text(
            dump(
                {
                    "source": "test",
                    "complete": True,
                    "from": utc(NOW - 3600),
                    "through": utc(NOW),
                    "records": [
                        event(category="vulnerability", cve="CVE-2099-1111", affected=True)
                    ],
                }
            )
        )
        initial = cycle(db, self.cfg, self.root, NOW)
        self.assertEqual(initial["review_counts"], {"P2": 1})
        self.assertEqual(initial["kev_details"]["distinct_matching_cves"], 1)
        self.path.unlink()
        missing = cycle(db, self.cfg, self.root, NOW + 30)
        self.assertEqual(missing["kev"], "unavailable")
        self.assertEqual(missing["review_counts"], {"P2": 2})
        self.assertEqual(missing["coverage_status"], "incomplete")
        del self.cfg["kev"]
        removed = cycle(db, self.cfg, self.root, NOW + 45)
        self.assertEqual(removed["kev"], "removed")
        self.assertEqual(removed["review_counts"], {"P2": 2})
        self.https.return_value.request.assert_called_once()

    def test_preflight_checks_records_in_memory(self):
        del self.cfg["kev"]
        (self.root / "test.json").write_text(
            dump(
                {
                    "source": "test",
                    "complete": True,
                    "from": utc(NOW - 3600),
                    "through": utc(NOW),
                    "records": [event(category="deployment", artifact="invalid")],
                }
            )
        )
        r = doctor(self.cfg, self.root, NOW)
        self.assertIn("invalid-release-digest", {v["code"] for v in r["blockers"]})
        self.assertEqual(len(list(self.root.iterdir())), 1)
        self.https.assert_not_called()


if __name__ == "__main__":
    unittest.main()
