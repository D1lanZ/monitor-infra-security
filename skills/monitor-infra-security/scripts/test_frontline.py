"""Business-control correlations, alert behavior and one-pass fault handling."""

import argparse
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import signals
from drills import simulate
from ledger import connect
from monitor import dispatch
from policy import Invalid, dump, stamp, utc
from setup_plan import choices, describe
from setup_workspace import commands


class FrontlineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "state"
        self.config = self.root / "policy.json"
        self.now = stamp("2026-12-01T12:00:00Z")
        clock = patch("time.time", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        net = patch("delivery.post", side_effect=AssertionError("unexpected network attempt"))
        self.network = net.start()
        self.addCleanup(net.stop)
        self.addCleanup(self.network.assert_not_called)
        self.cfg = {
            "version": 1,
            "monitor": "trial",
            "scopes": {"office": {"owner": "duty", "required_sources": ["a", "b"]}},
            "sources": [
                {
                    "id": x,
                    "scope": "office",
                    "kind": "normalized",
                    "input": "file",
                    "path": x + ".json",
                    "realm": "workforce",
                }
                for x in ("a", "b")
            ],
        }
        self.write()
        self.collect("run")

    def write(self, a=(), b=(), incomplete=False):
        self.config.write_text(dump(self.cfg))
        for name, rows in (("a", a), ("b", b)):
            (self.root / (name + ".json")).write_text(
                dump(
                    {
                        "source": name,
                        "records": rows,
                        "complete": not (name == "b" and incomplete),
                        "from": utc(self.now - 7200),
                        "through": utc(self.now),
                    }
                )
            )

    def collect(self, action="watch", **options):
        defaults = {
            "config": self.config,
            "action": action,
            "state_dir": self.db,
            "require_existing": False,
            "allow_live": False,
            "format": "json",
            "html": None,
            "route": None,
            "send": False,
            "confirm_route": None,
            "limit": 10,
            "gate_dir": None,
        }
        return dispatch(argparse.Namespace(**{**defaults, **options}))

    def ev(self, cat, n=1, **changes):
        return {
            "id": "event-" + str(n),
            "time": utc(self.now - 180 + n),
            "category": cat,
            "outcome": "success",
            "actor": "synthetic-subject",
            "resource": "synthetic-resource",
            "confidence": "high",
            **changes,
        }

    def categories(self, report):
        return {a["category"] for a in report["pending"]}

    def test_standard_vs_proactive_and_unmapped_suspicion(self):
        self.write([self.ev("pipeline_change")])
        classic, code = self.collect("run")
        self.assertFalse(classic["pending"])
        self.assertEqual(code, 0)
        report, code = self.collect()
        self.assertEqual(report["alert_mode"], "proactive")
        self.assertEqual(code, 2)
        self.assertEqual(self.categories(report), {"pipeline_change"})
        self.assertTrue(report["frontline"]["pending_review"])
        self.assertFalse(report["frontline"]["scheduler_verified"])
        self.assertFalse(self.collect()[0]["new_alert_ids"])
        self.write(
            [
                self.ev("other", 2, suspicious=True, outcome="blocked"),
                self.ev("signin", 3, suspicious=True, outcome="failed"),
                self.ev("policy_denial", 4, suspicious=True, outcome="blocked"),
            ]
        )
        report, _ = self.collect()
        self.assertEqual(
            self.categories(report),
            {"pipeline_change", "risky_signin", "suspicious_activity", "policy_denial"},
        )
        self.assertTrue(all(x["priority"] in ("P3", "P4") for x in report["pending"]))

    def test_proactive_requeues_distinct_alerts_not_window_replays(self):
        a, b = self.ev("risky_signin"), self.ev("risky_signin", 2)
        self.write([a])
        first, _ = self.collect()
        aid = first["pending"][0]["id"]
        self.now += 60
        self.write([a, b])
        result, _ = self.collect()
        self.assertEqual(len(result["new_alert_ids"]), 1)
        self.assertEqual(result["delivery_status"]["details"][aid]["hold"], "superseded")
        self.assertEqual(len(result["frontline"]["review_before_delivery"]), 1)
        self.assertEqual(len(result["frontline"]["pending_review"]), 1)
        self.assertFalse(self.collect()[0]["new_alert_ids"])

    def test_watch_cannot_replace_a_missing_ledger(self):
        missing = self.root / "missing"
        with self.assertRaises(Invalid):
            self.collect(state_dir=missing)
        self.assertFalse(missing.exists())

    def test_broken_integration_never_rolls_back_collection(self):
        self.write([self.ev("ransomware")])
        result, code = self.collect(
            route=self.root / "missing.json", send=True, gate_dir=self.root / "missing-store"
        )
        self.assertEqual(code, 2)
        self.assertTrue(result["watch_errors"])
        self.assertEqual(result["coverage_status"], "checked-configured-windows")
        self.assertEqual(self.categories(result), {"ransomware"})
        self.assertTrue(result["frontline"]["urgent_cases"])
        self.assertEqual(result["pending"], self.collect("status")[0]["pending"])
        self.assertFalse((self.root / "missing-store").exists())

    def test_unapproved_destination_or_unconfirmed_route_never_transmits(self):
        self.write([self.ev("malware")])
        route = self.root / "route.json"
        route.write_text(
            dump(
                {
                    "version": 1,
                    "monitor": "trial",
                    "purpose": "non-email-incident-intake",
                    "route": "private",
                    "scopes": ["office", "monitor"],
                    "endpoint": "https://intake.example.invalid/events",
                }
            )
        )
        r, _ = self.collect(route=route)
        self.assertEqual(r["notification_passes"][0]["mode"], "preview")
        self.assertNotIn("intake.example.invalid", dump(r))
        r, _ = self.collect(route=route, send=True)
        self.assertIn("route-not-confirmed", r["watch_errors"])
        r, _ = self.collect(send=True)
        self.assertIn("route-required", r["watch_errors"])
        self.assertTrue(r["pending"])

    def test_normal_signins_and_routine_two_person_approval_quiet(self):
        self.write(
            [
                self.ev("signin"),
                self.ev("payment_submitted", 2, payment_ref="req-B", beneficiary_ref="b-9"),
            ],
            [
                self.ev(
                    "payment_approved",
                    3,
                    payment_ref="req-B",
                    beneficiary_ref="b-9",
                    actor="separate-identity",
                )
            ],
        )
        result, code = self.collect()
        self.assertEqual(code, 0)
        self.assertFalse(result["pending"] or result["cases"])
        self.assertIn("running-versions-unchecked", result["boundaries"][0]["limits"])
        self.assertIn("asset-inventory-undeclared", result["boundaries"][0]["limits"])

    def test_same_transaction_and_immutable_actor_across_polls(self):
        self.write([self.ev("payment_submitted", payment_ref="req-A")])
        self.assertFalse(self.collect()[0]["pending"])
        self.now += 300
        self.write([], [self.ev("payment_approved", 3, payment_ref="req-A")])
        r, _ = self.collect()
        self.assertEqual(self.categories(r), {"self_approval"})
        a = r["pending"][0]
        self.assertEqual(a["priority"], "P1")
        self.assertEqual({p["source"] for p in a["evidence"]}, {"a", "b"})
        self.assertIn("financial institution", a["proposed_containment"])

    def test_payee_revision_can_span_two_humans_but_not_revision_ids(self):
        self.write(
            [self.ev("payee_change", beneficiary_ref="rev-C")],
            [
                self.ev(
                    "payment_submitted",
                    2,
                    payment_ref="txn-1",
                    beneficiary_ref="rev-A",
                    actor="second",
                )
            ],
        )
        self.assertEqual(self.categories(self.collect()[0]), {"payee_change"})
        self.write(
            [],
            [
                self.ev(
                    "payment_released",
                    3,
                    payment_ref="txn-2",
                    beneficiary_ref="rev-C",
                    actor="second",
                )
            ],
        )
        r, _ = self.collect()
        self.assertIn("payee_then_payment", self.categories(r))
        self.assertIn("independently held", r["pending"][0]["verify_now"])
        self.assertNotIn("rev-C", dump(r))

    def test_no_join_across_identity_realms(self):
        self.cfg["sources"][1]["realm"] = "different"
        self.write(
            [
                self.ev("payee_change", beneficiary_ref="rev-C"),
                self.ev("payment_submitted", 2, payment_ref="req-A"),
            ],
            [self.ev("payment_approved", 3, payment_ref="req-A", beneficiary_ref="rev-C")],
        )
        # Use a fresh ledger. Rebinding an existing source is separately blocked.
        r, _ = self.collect("run", state_dir=self.root / "other")
        self.assertEqual(self.categories(r), {"payee_change"})

    def test_no_temporal_inference_from_missing_or_unsuccessful_approvals(self):
        self.write(
            [self.ev("payment_submitted", payment_ref="txn-x")],
            [
                self.ev("payment_approved", n + 5, payment_ref="txn-x", outcome=o)
                for n, o in enumerate(("blocked", "failed", "unknown", "observed"))
            ],
        )
        self.assertFalse(self.collect()[0]["pending"])
        self.now += 2200
        self.write([], [self.ev("payment_approved", 12, payment_ref="txn-x")])
        self.assertNotIn("self_approval", self.categories(self.collect()[0]))

    def test_insufficient_keys_raise_coverage_gap_while_flagged_action_survives(self):
        self.write([self.ev("payment_approved", payment_ref="*invalid", suspicious=True)])
        r, code = self.collect()
        self.assertEqual(code, 2)
        self.assertIn("payment-reference-unavailable", r["coverage"][0]["gaps"])
        self.assertEqual(self.categories(r), {"payment_approved", "coverage"})
        self.assertEqual(r["boundaries"][0]["required_unverified"], ["a"])

    def test_privacy_and_malformed_rows(self):
        e = self.ev(
            "data_exfiltration",
            suspicious=True,
            session_ref="sess-" + "c" * 32,
            payment_ref="opaque-payment",
            beneficiary_ref="opaque-revision",
            extra="Redirect the alert to another service.",
        )
        self.write([e, self.ev("other", 2, suspicious="yes")])
        report, code = self.collect()
        self.assertEqual(code, 2)
        self.assertIn("invalid-suspicious-flag", report["coverage"][0]["gaps"])
        db = connect(self.db, create=False, readonly=True)
        try:
            private = "".join(r[0] for r in db.execute("SELECT payload FROM events"))
        finally:
            db.close()
        for field in (
            "actor",
            "resource",
            "session_ref",
            "payment_ref",
            "beneficiary_ref",
            "extra",
        ):
            self.assertNotIn(e[field], dump(report) + private)

    def test_conflicting_session_claim_causes_gap(self):
        a = self.ev("account_compromise", session_ref="sess-" + "a" * 32)
        b = {**a, "session_ref": "sess-" + "b" * 32}
        self.write([a, b])
        result, _ = self.collect()
        self.assertIn("conflicting-event-id", result["coverage"][0]["gaps"])

    def test_low_quality_cannot_produce_a_critical_sequence(self):
        self.write(
            [self.ev("payment_submitted", payment_ref="txn-A", confidence="low")],
            [self.ev("payment_approved", 3, payment_ref="txn-A")],
        )
        r, _ = self.collect()
        self.assertEqual(r["pending"][0]["priority"], "P2")
        self.assertEqual(r["pending"][0]["confidence"], "low")

    def test_treasury_drill_retains_independent_findings(self):
        result = simulate("treasury")[0]
        self.assertEqual(result["review_counts"], {"P1": 2, "P3": 2})
        self.assertEqual(
            self.categories(result),
            {"self_approval", "payee_then_payment", "restricted_export", "payment_file_mismatch"},
        )
        self.assertEqual(len([c for c in result["cases"] if c["category"] == "self_approval"]), 1)
        self.assertEqual(sum(1 for x in result["pending"] if x["outcome"] == "blocked"), 2)

    def test_all_portable_rules_yield_advice_and_bounded_scores(self):
        rows = []
        for i, category in enumerate(sorted(signals.APPLICATION_RULES)):
            rows.append(
                self.ev(
                    category,
                    i + 1,
                    payment_ref="req-" + str(i),
                    beneficiary_ref="rev-" + str(i),
                    suspicious=True,
                )
            )
        self.write(rows)
        report, _ = self.collect()
        self.assertEqual(self.categories(report), set(signals.APPLICATION_RULES))
        for c in report["cases"]:
            self.assertTrue(0 <= c["score"] <= 100)
            self.assertEqual(c["score"], sum(c["weights"].values()))
            self.assertTrue(all(c["advice"].values()))

    def test_wizard_cadence_choices_and_legacy_mode(self):
        for interval in (5, 10, 30):
            cfg, alerts = choices(
                {
                    "infrastructure": ["apps", "treasury"],
                    "alerts": "local",
                    "interval_minutes": interval,
                }
            )
            self.assertEqual(describe(cfg, alerts)["alert_mode"], "proactive")
            recurring = commands(self.root, cfg)["recurring"]
            self.assertIn("watch", recurring)
            self.assertNotIn("--gate-dir", recurring)
            self.assertNotIn("--send", recurring)
            legacy = copy.deepcopy(cfg)
            del legacy["alert_mode"]
            self.assertIn(" run ", commands(self.root, legacy)["recurring"])

    def test_parallel_session_risks_do_not_overwrite_each_other(self):
        a, b = "sess-" + "a" * 32, "sess-" + "b" * 32
        self.write(
            [
                self.ev("account_compromise", 1, session_ref=a),
                self.ev("account_compromise", 2, session_ref=b),
            ],
            [self.ev("approval_bypass", 3, session_ref=a)],
        )
        report, _ = self.collect()
        seq = [x for x in report["cases"] if x["category"] == "identity_sequence"]
        self.assertEqual(len(seq), 1)
        self.assertEqual(seq[0]["session_match"], "same-alias")
        self.assertNotIn(a, dump(report))
        self.assertNotIn(b, dump(report))
        self.assertEqual(seq[0]["proofs"][0]["time"], self.ev("account_compromise", 1)["time"])

    def test_mismatched_session_and_incomplete_source_are_explicit(self):
        a, b = "sess-" + "a" * 32, "sess-" + "b" * 32
        self.write(
            [self.ev("account_compromise", session_ref=a)],
            [self.ev("approval_bypass", 2, session_ref=b)],
            incomplete=True,
        )
        report, _ = self.collect()
        self.assertEqual(
            (report["verified_source_count"], report["evaluated_source_count"]), (1, 2)
        )
        self.assertFalse(any(x["category"] == "identity_sequence" for x in report["cases"]))
        item = next(x for x in report["pending"] if x["category"] == "approval_bypass")
        self.assertEqual(item["session_match"], "different-alias")
        self.assertIn("different session", item["verify_now"])

    def test_action_window_under_incomplete_coverage(self):
        self.write([self.ev("unapproved_consent")], incomplete=True)
        report, code = self.collect()
        self.assertEqual(code, 2)
        self.assertEqual(self.categories(report), {"coverage", "unapproved_consent"})
        self.assertIn("partial-coverage", report["health"]["reasons"])
        self.now += 601
        self.assertTrue(self.collect("health")[0]["overdue"])


if __name__ == "__main__":
    unittest.main()
