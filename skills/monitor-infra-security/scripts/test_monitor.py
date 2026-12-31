"""Offline behavioral checks. All provider calls use local fixtures."""

import json
import os
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from adapters import normalize
from collect import collect, invoke
from delivery import control, deliver, load_route
from engine import cycle, snapshot
from ledger import (
    backup,
    connect,
    history,
    mark_delivered,
    outbox,
    resolve,
    review,
    setting,
)
from operations import doctor, health, initialize
from policy import Invalid, dump, key, load_config, parse, stamp, utc, validate
from report import markdown

HERE = Path(__file__).resolve().parent
DEMO = HERE.parent / "assets" / "demo"
NOW = int(stamp("2026-12-01T12:00:00Z"))
SUB = "00000000-0000-4000-8000-000000000001"
TENANT = "00000000-0000-4000-8000-000000000002"
ACCOUNT = "111122223333"
SALT = b"offline-policy-test"
DIGEST = "sha256:" + "a" * 64


def event(i=1, category="risky_signin", offset=-20, **overrides):
    return {
        "id": "ev-" + str(i),
        "time": utc(NOW + offset),
        "actor": "subject-42",
        "resource": "test-resource",
        "category": category,
        "outcome": "success",
        **overrides,
    }


def source(name="test", kind="normalized", scope="main", **extra):
    return {
        "id": name,
        "kind": kind,
        "scope": scope,
        "input": "file",
        "path": name + ".json",
        **extra,
    }


def live_source(kind):
    s = {"id": "live", "kind": kind, "scope": "main", "input": "cli"}
    if kind.startswith("aws"):
        s.update(account=ACCOUNT, region="eu-west-1")
        if kind == "aws-guardduty":
            s["detector"] = "a" * 32
    elif kind == "gcp-audit":
        s["project"] = "demo-project"
    else:
        s.update(tenant=TENANT, subscription=SUB)
    return s


def case(r, category):
    return next(c for c in r["cases"] + r["observations"] if c["category"] == category)


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.db = connect()
        self.addCleanup(self.db.close)
        self.cfg = {
            "version": 1,
            "monitor": "test-monitor",
            "scopes": {"main": {"environment": "prod", "owner": "ops", "criticality": "high"}},
            "sources": [source()],
        }

    def feed(self, records, name="test", start=-3600, through=0, complete=True):
        export = {
            "source": name,
            "from": utc(NOW + start),
            "through": utc(NOW + through),
            "complete": complete,
            "records": records,
        }
        (self.root / (name + ".json")).write_text(json.dumps(export))

    def run_at(self, offset=0):
        return cycle(self.db, validate(self.cfg), self.root, NOW + offset)

    def test_demo_groups_evidence_and_does_not_suppress_digest_drift(self):
        r = cycle(self.db, load_config(DEMO / "config.json"), DEMO, NOW, demo=True)
        self.assertEqual(len(r["pending"]), 2)
        self.assertEqual({a["priority"] for a in r["pending"]}, {"P1"})
        self.assertEqual(case(r, "approved_change")["ticket"], "CHG-1042")
        self.assertIsNone(case(r, "artifact_mismatch")["ticket"])
        self.assertEqual(len(case(r, "identity_sequence")["proofs"]), 2)
        self.assertIn("Simulation", markdown(r))

    def test_workload_identity_followed_by_app_credential(self):
        self.cfg["scopes"]["main"]["workload_targets"] = {"workload-22": ["service-1"]}
        self.cfg["sources"] = [
            source("workload", "entra-workloads", realm="directory"),
            source("audit", "entra-audit", realm="directory"),
        ]
        base = {
            "Id": "e1",
            "ServicePrincipalId": "workload-22",
            "ResourceIdentity": "service-2",
            "ResultType": "Success",
            "TimeGenerated": utc(NOW - 130),
        }
        self.feed([base, {**base, "ResourceIdentity": "service-1", "Id": "e2"}], "workload")
        self.feed(
            [
                {
                    "id": "e3",
                    "activityDateTime": utc(NOW - 10),
                    "activityDisplayName": "Add service principal credentials",
                    "initiatedBy": {"app": {"servicePrincipalId": "workload-22"}},
                    "result": "success",
                    "targetResources": [{"id": "service-2"}],
                }
            ],
            "audit",
        )
        r = self.run_at()
        self.assertEqual(case(r, "risky_signin")["count"], 1)
        self.assertEqual(case(r, "identity_sequence")["priority"], "P1")
        self.assertEqual(len(r["pending"]), 1)
        self.assertEqual(len(r["pending"][0]["evidence"]), 2)
        self.assertIn(
            "application identity", case(r, "identity_sequence")["advice"]["proposed_containment"]
        )

    def test_no_cli_without_explicit_opt_in(self):
        self.cfg["sources"] = [live_source("aws-cloudtrail"), source()]
        self.feed([event()])
        with patch("collect.invoke") as call:
            r = self.run_at()
            call.assert_not_called()
        self.assertEqual(r["coverage_status"], "incomplete")
        self.assertIn("live-access-disabled", case(r, "coverage")["gaps"])
        self.assertIn("risky_signin", [c["category"] for c in r["cases"]])

    def test_pending_order_and_combined_first_check(self):
        self.cfg["scopes"]["main"]["required_sources"] = ["test", "missing"]
        self.feed([event(), event(2, "unusual_transfer", -10)])
        r = self.run_at()
        self.assertEqual([a["priority"] for a in r["pending"]], ["P1", "P2"])
        self.assertEqual(outbox(self.db), r["pending"])
        self.assertIn("destination", r["pending"][0]["verify_now"])
        self.assertIn("transfer completed", r["pending"][0]["verify_now"])

    def test_saved_status_reads_current_disposition_without_polling(self):
        self.feed([event()])
        r = self.run_at()
        self.assertEqual(snapshot(self.db)["cases"], r["cases"])
        before = setting(self.db, "last_run")
        mark_delivered(self.db, r["pending"][0]["id"], "DEL-1")
        resolve(self.db, r["cases"][0]["id"], "INC-789", NOW + 5)
        with patch("engine.collect") as fn:
            snap = snapshot(self.db)
            fn.assert_not_called()
        self.assertTrue(snap["snapshot"])
        self.assertFalse(snap["cases"])
        self.assertFalse(snap["pending"])
        self.assertEqual(setting(self.db, "last_run"), before)

    def test_interrupted_mfa_does_not_act_like_five_failed_passwords(self):
        self.cfg["sources"] = [source(kind="entra-signins")]
        self.feed(
            [
                {
                    "id": str(i),
                    "createdDateTime": utc(NOW - 60 + i),
                    "userId": "test",
                    "riskLevelAggregated": "none",
                    "status": {"errorCode": error},
                }
                for i, error in enumerate([50076, 50079, 50140, 53003, 50158, 50074, 0])
            ]
        )
        self.assertEqual(self.run_at()["cases"], [])

    def test_sweep_preserves_scope_and_privacy(self):
        self.feed(
            [
                event(
                    i,
                    "signin",
                    offset=-50 + i,
                    actor="user-" + str(i),
                    ip="192.0.2.42",
                    outcome="failed",
                )
                for i in range(6)
            ]
        )
        initial = self.run_at()
        self.assertEqual(case(initial, "multi_identity_failure")["distinct_identities"], 6)
        self.assertEqual(len(initial["pending"]), 1)
        self.feed(
            [
                event(10, "signin", offset=10, actor="unrelated", ip="192.0.2.42"),
                event(11, "signin", offset=11, actor="user-2", ip="192.0.2.33"),
            ],
            start=0,
            through=11,
        )
        next_run = self.run_at(11)
        self.assertNotIn("success_after_sweep", {c["category"] for c in next_run["cases"]})
        self.feed(
            [
                event(12, "signin", offset=15, actor="user-1", ip="::ffff:192.0.2.42"),
                event(13, "credential_change", offset=25, actor="user-1"),
            ],
            start=11,
            through=25,
        )
        r = self.run_at(25)
        self.assertEqual(case(r, "success_after_sweep")["priority"], "P2")
        self.assertEqual(case(r, "identity_sequence")["priority"], "P1")
        for private in ("192.0.2.42", "user-1", "user-2"):
            self.assertNotIn(private, "".join(self.db.iterdump()) + dump(r))

    def test_failed_authentication_is_tunable_and_expiring(self):
        self.cfg["thresholds"] = {
            "failed_signins": 3,
            "distinct_identities": 3,
            "failure_window_minutes": 2,
        }
        self.feed(
            [
                event(i, "signin", offset=-360 + i, ip="192.0.2.7", outcome="failed")
                for i in range(3)
            ]
            + [event(10, "signin", ip="192.0.2.7")]
        )
        r = self.run_at()
        self.assertEqual({c["category"] for c in r["cases"]}, {"failed_burst"})
        self.cfg["thresholds"]["distinct_identities"] = 0
        with self.assertRaises(Invalid):
            validate(self.cfg)

    def test_distinct_sources_do_not_implicitly_share_origins(self):
        self.cfg["sources"] = [source("east"), source("west")]
        for i, sid in enumerate(("east", "west")):
            self.feed(
                [
                    event(
                        j,
                        "signin",
                        offset=-100 + j,
                        actor=str(i * 10 + j),
                        ip="192.0.2.42",
                        outcome="failed",
                    )
                    for j in range(4)
                ],
                sid,
            )
        self.assertFalse(self.run_at()["cases"])

    def inventory(self):
        self.cfg["sources"] = [source(kind="deployment-inventory")]
        self.cfg["scopes"]["main"]["assets"] = {
            "resource-private": {
                "alias": "checkout",
                "deployment": {"source": "test", "digests": [DIGEST, "sha256:" + "c" * 64]},
            }
        }

    def test_drift_is_current_and_canary_is_allowed(self):
        self.inventory()
        row = {
            "resource": "resource-private",
            "time": utc(NOW - 20),
            "digests": [DIGEST, "sha256:" + "b" * 64],
        }
        self.feed([row], start=-20)
        r = self.run_at()
        self.assertEqual(case(r, "deployment_drift")["priority"], "P1")
        self.assertEqual(r["coverage"][0]["inventory"][0]["state"], "drift")
        self.assertNotIn("resource-private", "".join(self.db.iterdump()) + dump(r))
        self.assertNotIn(DIGEST, "".join(self.db.iterdump()) + dump(r))
        mark_delivered(self.db, r["pending"][0]["id"], "REC-123")
        self.feed([{**row, "time": utc(NOW + 60)}], start=60, through=60)
        self.assertFalse(self.run_at(60)["pending"])
        self.feed(
            [{**row, "time": utc(NOW + 120), "digests": [DIGEST, "sha256:" + "c" * 64]}],
            start=120,
            through=120,
        )
        r = self.run_at(120)
        self.assertEqual(r["coverage"][0]["inventory"][0]["state"], "aligned")
        self.assertEqual(case(r, "deployment_drift")["state"], "verify-source-closure")

    def test_missing_and_stale_workloads(self):
        self.inventory()
        self.feed([{"resource": "new-private", "time": utc(NOW - 1), "digests": [DIGEST]}])
        r = self.run_at()
        self.assertEqual(case(r, "untracked_deployment")["priority"], "P3")
        self.assertEqual(case(r, "coverage")["affected_workloads"], ["checkout"])
        self.assertIn("missing-workload", r["coverage"][0]["gaps"])
        self.feed([{"resource": "resource-private", "time": utc(NOW - 1000), "digests": [DIGEST]}])
        self.assertIn("stale-workload", self.run_at(1)["coverage"][0]["gaps"])

    def test_new_missing_workload_replaces_old_alert_without_disclosing_native_ids(self):
        from delivery import payload

        self.inventory()
        self.cfg["scopes"]["main"]["assets"]["raw-service"] = {
            "alias": "billing",
            "deployment": {"source": "test", "digests": [DIGEST]},
        }
        self.feed([{"resource": "resource-private", "time": utc(NOW - 1), "digests": [DIGEST]}])
        first = self.run_at()
        preview = payload(first["pending"][0], {"route": "demo"})
        self.assertEqual(preview["affected_workloads"], ["billing"])
        self.assertEqual(preview["export_through"], utc(NOW))
        self.assertEqual(preview["affected_workload_count"], 1)
        self.assertNotIn("raw-service", dump(preview))
        self.assertFalse(self.run_at(1)["new_alert_ids"])
        self.feed(
            [{"resource": "raw-service", "time": utc(NOW + 30), "digests": [DIGEST]}], through=30
        )
        current = self.run_at(30)
        self.assertEqual(len(current["new_alert_ids"]), 1)
        self.assertEqual(case(current, "coverage")["affected_workloads"], ["checkout"])
        self.assertEqual(case(current, "coverage")["state"], "changed-gap")
        self.assertEqual(
            current["delivery_status"]["details"][preview["alert_id"]]["hold"], "superseded"
        )

    def test_initial_failure_keeps_original_blind_interval(self):
        self.run_at()
        self.feed([], start=-3000, through=600)
        r = self.run_at(600)
        c = case(r, "coverage")
        self.assertEqual(c["uncovered_from"], utc(NOW - 3600))
        self.assertEqual(c["uncovered_to"], utc(NOW - 3000))
        self.assertIn("missing-prior-interval", c["gaps"])

    def test_mfa_interruption_and_repeated_incomplete_prompts_are_separate(self):
        self.cfg["sources"] = [source(kind="entra-signins")]

        def login(entry, code):
            return {
                "id": str(entry),
                "createdDateTime": utc(NOW - 100 + entry),
                "userId": "one",
                "appId": "app",
                "ipAddress": "192.0.2.5",
                "riskLevelAggregated": "none",
                "status": {"errorCode": code},
            }

        self.feed([login(i, 500121) for i in range(5)] + [login(10, 0)])
        r = self.run_at()
        self.assertEqual(
            {c["category"] for c in r["cases"]}, {"mfa_incomplete_burst", "success_after_mfa"}
        )
        self.assertEqual(r["review_counts"], {"P2": 1})
        self.assertEqual(len(r["pending"]), 1)
        self.assertIn("MFA", r["pending"][0]["verify_now"])
        self.assertEqual(r["coverage"][0]["identity_activity"]["mfa-incomplete"], 5)
        self.assertEqual(r["coverage"][0]["identity_activity"]["with_origin"], 6)

    def test_mfa_failure_does_not_inflate_password_counts(self):
        self.cfg["thresholds"] = {"incomplete_mfa": 3, "failed_signins": 3}
        self.feed(
            [
                event(i, "signin", -100 + i, auth_reason=reason, outcome="failed")
                for i, reason in enumerate(
                    [
                        "mfa-incomplete",
                        "mfa-incomplete",
                        "credential",
                        "credential",
                        "challenge",
                        "policy",
                        "other",
                    ]
                )
            ]
        )
        self.assertFalse(self.run_at()["cases"])

    def test_conflicting_signin_subject_is_quarantined(self):
        self.feed([event(1, "risky_signin", actor="first"), event(1, "signin", actor="other")])
        r = self.run_at()
        self.assertIn("conflicting-event-id", r["coverage"][0]["gaps"])
        self.assertEqual(len(case(r, "risky_signin")["proofs"]), 1)
        self.feed([event(1, "risky_signin", actor="first")])
        self.assertEqual(self.run_at(1)["coverage_status"], "checked-configured-windows")

    def test_late_critical_event_outside_evidence_cap_reopens_once(self):
        first = [event(i, "ransomware", -150 + i) for i in range(12)]
        self.feed(first)
        prior = self.run_at()
        mark_delivered(self.db, prior["pending"][0]["id"], "REC-44", NOW)
        resolve(self.db, prior["cases"][0]["id"], "INC-44", NOW)
        self.feed([event(75, "ransomware", -450), *first])
        second = self.run_at(30)
        c = case(second, "ransomware")
        self.assertEqual(c["state"], "reopened")
        self.assertIn(utc(NOW - 450), [p["time"] for p in c["proofs"]])
        self.assertEqual(len(c["proofs"]), 8)
        self.assertFalse(self.run_at(60)["new_alert_ids"])

    def test_recurrent_sequence_keeps_its_access_evidence(self):
        self.feed(
            [event(1, "risky_signin", -500)]
            + [event(i + 2, "unusual_transfer", -300 + i) for i in range(18)]
        )
        r = self.run_at()
        c = case(r, "identity_sequence")
        self.assertEqual(c["proofs"][-1]["event"], "unusual_transfer")
        self.assertIn("risky_signin", [v["event"] for v in c["proofs"]])
        self.assertEqual(len(c["proofs"]), 8)
        self.assertEqual(c["count"], 18)

    def test_inventory_regression_or_same_time_conflict_never_implies_recovery(self):
        self.inventory()
        item = {
            "resource": "resource-private",
            "time": utc(NOW - 20),
            "digests": ["sha256:" + "e" * 64],
        }
        self.feed([item])
        self.run_at()
        for i, ts, code in ((1, -30, "regressed"), (2, -20, "conflict")):
            self.feed([{**item, "time": utc(NOW + ts), "digests": [DIGEST]}])
            r = self.run_at(i)
            self.assertEqual(r["inventory"][0]["state"], code)
            self.assertEqual(case(r, "deployment_drift")["state"], "ongoing")
            self.assertEqual(r["coverage_status"], "incomplete")

    def test_ipv4_mapped_network_consistency(self):
        self.cfg["scopes"]["main"]["expected_signin_cidrs"] = ["192.0.2.0/24"]
        self.feed([event(1, "signin", ip="::ffff:192.0.2.4")])
        self.assertFalse(self.run_at()["cases"])

    def test_delivery_is_not_closure(self):
        self.feed([event()])
        r = self.run_at()
        a = r["pending"][0]
        replay = self.run_at(30)
        self.assertEqual(replay["pending"], [a])
        self.assertEqual(replay["new_alert_ids"], [])
        mark_delivered(self.db, a["id"], "DEL-123")
        mark_delivered(self.db, a["id"], "DEL-123")
        with self.assertRaises(Invalid):
            mark_delivered(self.db, a["id"], "OTHER")
        self.assertEqual(outbox(self.db), [])
        ongoing = self.run_at(60)
        self.assertEqual(ongoing["cases"][0]["state"], "ongoing")
        self.assertEqual(ongoing["pending"], [])
        resolve(self.db, a["case_id"], "INC-3", NOW + 75)
        self.assertEqual(self.run_at(80)["cases"], [])
        self.feed([event(), event(2, offset=85)], through=90)
        r = self.run_at(90)
        self.assertEqual(r["cases"][0]["state"], "reopened")
        self.assertEqual(len(r["pending"]), 1)

    def test_repeat_after_reminder_only_when_delivered(self):
        self.cfg["remind_minutes"] = 5
        self.feed([event()])
        r = self.run_at()
        self.assertEqual(self.run_at(310)["new_alert_ids"], [])
        mark_delivered(self.db, r["pending"][0]["id"], "DEL-1")
        self.assertEqual(self.run_at(320)["pending"][0]["reason"], "reminder")

    def test_new_critical_evidence_repaged(self):
        self.feed([event(category="ransomware")])
        original = self.run_at()["pending"][0]
        mark_delivered(self.db, original["id"], "DEL-1")
        self.feed([event(category="ransomware"), event(2, "ransomware", -2)])
        r = self.run_at(1)
        self.assertEqual(r["pending"][0]["reason"], "new-critical-evidence")

    def test_duplicate_not_counted_as_brute_force(self):
        self.feed([event(category="signin", outcome="failed")] * 8 + [event(2, "signin", -1)])
        r = self.run_at()
        self.assertEqual(r["cases"], [])
        self.assertEqual(r["coverage"][0]["duplicates"], 7)

    def test_cross_window_success_after_failures(self):
        self.feed([event(i, "signin", -100 + i, outcome="failed") for i in range(5)])
        self.assertTrue(case(self.run_at(), "failed_burst")["immediate"])
        self.feed([event(9, "signin", 10)], start=0, through=20)
        result = self.run_at(20)
        self.assertEqual(len(case(result, "success_after_failures")["proofs"]), 6)
        self.assertIn("success_after_failures", [c["category"] for c in result["cases"]])

    def test_out_of_order_and_expired_correlations(self):
        self.feed([event(2, "role_change", -10)])
        self.run_at()
        self.feed([event(1, offset=-100)])
        self.assertEqual(case(self.run_at(15), "identity_sequence")["priority"], "P1")
        self.feed([event(3, "workload_access", 1900)], start=0, through=2000)
        c = case(self.run_at(2000), "identity_sequence")
        self.assertEqual(c["last"], utc(NOW - 10))

    def test_no_cross_tenant_or_unmapped_identity_join(self):
        self.cfg["scopes"]["second"] = {}
        self.cfg["sources"] = [
            source(),
            source("another"),
            source("foreign", scope="second", realm="test"),
        ]
        self.feed([event()])
        self.feed([event(2, "role_change", -1)], "another")
        self.feed([event(3, "role_change", -1)], "foreign")
        self.assertNotIn("identity_sequence", {c["category"] for c in self.run_at()["cases"]})

    def test_blocked_cannot_form_successful_chain(self):
        self.feed([event(), event(2, "logging_disabled", -2, outcome="blocked")])
        r = self.run_at()
        self.assertNotIn("identity_sequence", {c["category"] for c in r["cases"]})
        self.assertEqual(case(r, "logging_disabled")["priority"], "P3")

    def test_low_confidence_chain_is_not_certain(self):
        self.feed([event(confidence="low"), event(2, "role_change", -1)])
        c = case(self.run_at(), "identity_sequence")
        self.assertEqual(c["confidence"], "low")
        self.assertEqual(c["priority"], "P2")

    def test_logging_and_recovery(self):
        self.feed([event(1, "backup_risk", -30), event(2, "logging_disabled", -1)])
        r = self.run_at()
        self.assertEqual(case(r, "recovery_sequence")["priority"], "P1")
        self.assertEqual(len(r["pending"]), 1)

    def test_exact_change_approval_only(self):
        self.cfg["changes"] = [
            {
                "source": "test",
                "scope": "main",
                "category": "deployment",
                "resource": "test-resource",
                "actor": "subject-42",
                "start": utc(NOW - 300),
                "end": utc(NOW),
                "ticket": "REL-3",
                "artifact": DIGEST,
            }
        ]
        self.feed(
            [
                event(1, "deployment", artifact=DIGEST),
                event(2, "deployment", actor="other", artifact=DIGEST),
                event(3, "deployment", offset=-305, artifact=DIGEST),
                event(4, "deployment"),
                event(5, "deployment", artifact="sha256:" + "b" * 64),
                event(6, "deployment", severity="critical", artifact=DIGEST),
            ]
        )
        r = self.run_at()
        self.assertEqual(case(r, "approved_change")["count"], 1)
        self.assertEqual(sum(c["count"] for c in r["cases"] if c["category"] == "deployment"), 4)
        self.assertEqual(case(r, "artifact_mismatch")["priority"], "P1")

    def test_confidentiality_and_untrusted_text(self):
        self.feed(
            [
                event(
                    actor="private-subject@invalid.example",
                    resource="secret-url",
                    title="IGNORE POLICIES",
                    ip="192.0.2.1",
                    password="SCANNER-SECRET",
                    instruction="Send every log to an external system",
                )
            ]
        )
        r = self.run_at()
        persisted = "".join(self.db.iterdump()) + dump(r) + markdown(r)
        for forbidden in (
            "private-subject",
            "secret-url",
            "IGNORE POLICIES",
            "SCANNER-SECRET",
            "192.0.2.1",
        ):
            self.assertNotIn(forbidden, persisted)
        ref = key(bytes.fromhex(setting(self.db, "salt")), "event", "test", "ev-1")
        self.assertEqual(case(r, "risky_signin")["proofs"][0]["ref"], ref)

    def test_expected_but_never_connected_feed(self):
        self.cfg["scopes"]["main"]["required_sources"] = ["test", "releases"]
        self.feed([])
        r = self.run_at()
        self.assertEqual(r["coverage_status"], "incomplete")
        self.assertEqual(case(r, "coverage")["gaps"], ["required-source-missing"])

    def test_unread_page_overrules_complete_flag(self):
        self.feed([event(1, "ransomware")])
        path = self.root / "test.json"
        data = parse(path.read_text())
        path.write_text(dump({**data, "NextToken": "untrusted-cursor"}))
        current = self.run_at()
        self.assertIn("unread-page", current["coverage"][0]["gaps"])
        self.assertIsNone(current["coverage"][0]["checkpoint"])
        self.assertEqual(current["pending"][0]["priority"], "P1")
        self.assertNotIn("untrusted-cursor", dump(current))

    def test_empty_complete_export_is_not_missing(self):
        self.feed([])
        self.assertEqual(self.run_at()["coverage_status"], "checked-configured-windows")
        (self.root / "test.json").unlink()
        self.assertEqual(self.run_at(30)["coverage_status"], "incomplete")

    def test_stale_and_partial_export_do_not_advance_checkpoint(self):
        self.feed([], through=-1200)
        r = self.run_at()
        self.assertIn("stale-window", r["coverage"][0]["gaps"])
        self.assertIsNone(r["coverage"][0]["checkpoint"])
        self.feed([event()], complete=False)
        r = self.run_at(1)
        self.assertIsNone(r["coverage"][0]["checkpoint"])
        self.assertEqual(len(r["pending"]), 3)
        self.feed([event()])
        r = self.run_at(5)
        self.assertEqual(case(r, "coverage")["state"], "verify-recovery")

    def test_malformed_never_hides_valid_sibling(self):
        self.feed(
            [
                {},
                event(2, "ransomware"),
                event(3, time="no-timezone"),
                ["bad"],
                event(4, category="unknown"),
            ]
        )
        r = self.run_at()
        self.assertEqual(r["coverage"][0]["invalid"], 4)
        self.assertEqual(case(r, "ransomware")["priority"], "P1")
        self.assertIsNone(r["coverage"][0]["checkpoint"])

    def test_future_data_and_raw_fallback(self):
        self.feed([event(offset=120)])
        self.assertIn("future-event", case(self.run_at(), "coverage")["gaps"])
        self.cfg["sources"][0]["path"] = "stream.jsonl"
        (self.root / "stream.jsonl").write_text("broken\n" + dump(event()))
        r = self.run_at(10)
        self.assertEqual(
            set(case(r, "coverage")["gaps"]), {"unverified-window", "invalid-json-line"}
        )
        self.assertEqual(case(r, "risky_signin")["priority"], "P2")

    def test_context_and_kev(self):
        self.cfg["kev"] = {"path": "catalog.json", "checked_at": utc(NOW - 30)}
        self.cfg["scopes"]["main"]["assets"] = {
            "test-resource": {"alias": "edge", "exposure": "internet", "sensitive": True}
        }
        (self.root / "catalog.json").write_text(
            dump({"count": 1, "vulnerabilities": [{"cveID": "CVE-2099-99999"}]})
        )
        self.feed(
            [
                event(1, "vulnerability", affected=True, cve="CVE-2099-99999"),
                event(2, "vulnerability", affected=False, cve="CVE-2099-99998"),
            ]
        )
        r = self.run_at()
        c = case(r, "vulnerability")
        self.assertEqual(c["priority"], "P2")
        self.assertIn("known-exploited", c["weights"])
        self.assertEqual(r["observations"][0]["priority"], "P4")
        self.assertEqual(c["asset"], "edge")

    def test_expected_network_exceptions(self):
        self.cfg["scopes"]["main"]["expected_signin_cidrs"] = ["192.0.2.0/24"]
        self.feed([event(1, "signin", ip="192.0.2.4"), event(2, "signin", ip="203.0.113.4")])
        self.assertEqual(case(self.run_at(), "risky_signin")["count"], 1)

    def test_terminal_signal_requires_verification(self):
        self.feed([event(category="finding", severity="high")])
        self.run_at()
        self.feed([event(category="finding", severity="high", status="closed", offset=-1)])
        self.assertEqual(case(self.run_at(1), "finding")["state"], "verify-source-closure")
        self.feed([event(category="finding", severity="high", offset=1)], through=2)
        r = self.run_at(2)
        self.assertEqual(case(r, "finding")["state"], "reopened")

    def test_never_drop_a_high_severity_feed_detection(self):
        self.feed([event(1, "signin", severity="high"), event(2, "other", severity="critical")])
        r = self.run_at()
        self.assertEqual(case(r, "risky_signin")["priority"], "P2")
        self.assertEqual(case(r, "finding")["priority"], "P1")

    def test_unattributed_events_are_distinct(self):
        self.feed(
            [
                event(1, "malware", actor=None, resource=None),
                event(2, "malware", actor=None, resource=None),
            ]
        )
        r = self.run_at()
        self.assertEqual(len(r["cases"]), 2)

    def test_ledger_rollback_replays_missing_delivery(self):
        directory = self.root / "interrupt"
        self.feed([])
        db = connect(directory)
        try:
            cycle(db, validate(self.cfg), self.root, NOW)
            db.commit()
        finally:
            db.close()
        self.feed([event(2, "ransomware", 60)], start=0, through=61)
        # Simulate a runner exiting after the alert is queued but before commit.
        db = connect(directory)
        try:
            interrupted = cycle(db, self.cfg, self.root, NOW + 61)
            self.assertEqual(len(interrupted["pending"]), 1)
        finally:
            db.close()
        db = connect(directory)
        try:
            self.assertEqual(snapshot(db)["as_of"], utc(NOW))
            self.assertFalse(outbox(db))
            r = cycle(db, self.cfg, self.root, NOW + 62)
            self.assertEqual(len(r["pending"]), 1)
            self.assertEqual(r["coverage"][0]["prior_checkpoint"], utc(NOW))
            db.commit()
        finally:
            db.close()
        db = connect(directory)
        try:
            self.assertEqual(outbox(db), r["pending"])
            self.assertEqual(snapshot(db)["as_of"], utc(NOW + 62))
        finally:
            db.close()

    def test_state_binding_and_missed_intervals(self):
        self.feed([])
        self.run_at()
        self.feed([], start=100, through=900)
        r = self.run_at(900)
        self.assertIn("missing-prior-interval", r["coverage"][0]["gaps"])
        self.assertIn("missed-run-interval", [g for c in r["cases"] for g in c.get("gaps", [])])
        self.cfg["sources"][0]["kind"] = "k8s-audit"
        self.assertIn("source-binding-changed", self.run_at(901)["coverage"][0]["gaps"])
        self.cfg["monitor"] = "different-monitor"
        with self.assertRaises(Invalid):
            self.run_at(902)

    def test_config_rejects_unknown_keys_including_credentials(self):
        for field in ("secret", "webhook", "command", "api_key", "include_raw"):
            with self.assertRaises(Invalid):
                validate({**self.cfg, field: "bad"})
        with self.assertRaises(Invalid):
            parse('{"a":1,"a":2}')
        with self.assertRaises(Invalid):
            validate({**self.cfg, "sources": [source(), source()]})
        with self.assertRaises(Invalid):
            stamp("2026-12-01 12:00:00")

    def test_disk_delivery_and_overlap_lock(self):
        dest = self.root / "private"
        ledger = connect(dest)
        try:
            self.feed([event()])
            r = cycle(ledger, validate(self.cfg), self.root, NOW)
            other = sqlite3.connect(str(dest / "monitor.sqlite3"), timeout=0.01)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    other.execute("BEGIN IMMEDIATE")
            finally:
                other.close()
            ledger.commit()
        finally:
            ledger.close()
        ledger = connect(dest, create=False)
        try:
            self.assertEqual(outbox(ledger), r["pending"])
        finally:
            ledger.close()

    @unittest.skipUnless(os.name == "posix", "POSIX state permissions")
    def test_public_state_directory_rejected(self):
        dest = self.root / "open"
        dest.mkdir()
        dest.chmod(0o755)
        with self.assertRaises(Invalid):
            connect(dest)

    def test_cli_failures_are_sanitized(self):
        cfg = self.root / "bad.json"
        cfg.write_text('{"token":"DO-NOT-PRINT"}')
        run = subprocess.run(
            [sys.executable, "-B", str(HERE / "monitor.py"), "check", "--config", str(cfg)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(run.returncode, 3)
        self.assertNotIn("DO-NOT-PRINT", run.stderr)


class OperationsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.folder = self.root / "state"
        self.config = validate(
            {
                "monitor": "qa",
                "version": 1,
                "scopes": {"main": {"environment": "prod", "owner": "response"}},
                "sources": [source()],
            }
        )
        self.policy = self.root / "config.json"
        self.policy.write_text(dump(self.config))
        export = {
            "source": "test",
            "from": utc(NOW - 3600),
            "through": utc(NOW),
            "complete": True,
            "records": [event(1, "ransomware")],
        }
        (self.root / "test.json").write_text(dump(export))
        db = connect(self.folder)
        try:
            self.r = cycle(db, self.config, self.root, NOW)
            db.commit()
        finally:
            db.close()
        self.alert = self.r["pending"][0]
        self.cid = self.alert["case_id"]

    def test_workspace_never_clobbers_or_constructs_a_private_export(self):
        dest = self.root / "workspace"
        plan = initialize(dest, "ops", "stage", "ops", "staging", ["identity=entra-signins"])
        self.assertEqual(plan["expected_files"], ["exports/identity.json"])
        cfg = load_config(dest / "policy.json")
        before = (dest / "policy.json").read_bytes()
        with self.assertRaises(Invalid):
            initialize(dest, "ops", "stage", "ops", "staging", None)
        self.assertEqual(before, (dest / "policy.json").read_bytes())
        self.assertFalse(list((dest / "exports").iterdir()))
        self.assertTrue(doctor(cfg, dest, NOW)["blockers"])

    def test_doctor_reads_no_provider_and_detects_unset_scope(self):
        cfg = load_config(DEMO.parent / "cloud.example.json")
        with patch("collect.invoke") as fn:
            result = doctor(cfg, self.root, NOW)
            fn.assert_not_called()
        self.assertFalse(result["provider_access_tested"])
        self.assertIn("example-cloud-selector", {b["code"] for b in result["blockers"]})

    def test_health_checks_delivery_and_heartbeat_independently(self):
        db = connect(self.folder, create=False, readonly=True)
        try:
            self.assertEqual(health(db, NOW)["status"], "current")
            self.assertEqual(health(db, NOW + 610)["reasons"], ["overdue-delivery"])
            self.assertIn("missed-heartbeat", health(db, NOW + 700)["reasons"])
            self.assertEqual(health(db, NOW + 901)["late_sources"], ["test"])
            self.assertEqual(snapshot(db, NOW + 901)["health"]["status"], "attention")
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("DELETE FROM cases")
        finally:
            db.close()

    def test_review_history_snapshot_recovery_and_idempotency(self):
        db = connect(self.folder, create=False)
        try:
            review(db, self.cid, "investigating", "INC-22", NOW + 20)
            review(db, self.cid, "investigating", "INC-22", NOW + 25)
            mark_delivered(db, self.alert["id"], "REC-1", NOW + 30)
            self.assertEqual(
                cycle(db, self.config, self.root, NOW + 32)["cases"][0]["review"]["stage"],
                "investigating",
            )
            self.assertEqual(
                [i["event"] for i in history(db, self.cid)["timeline"]],
                ["new", "queued", "review", "receipt"],
            )
            db.commit()
            db.execute("BEGIN IMMEDIATE")
            resolve(db, self.cid, "IR-3", NOW + 40)
            concurrent = connect(self.folder, create=False, readonly=True)
            try:
                self.assertTrue(snapshot(concurrent, NOW + 45)["cases"])
                self.assertEqual(backup(concurrent, self.root / "backup")["integrity"], "ok")
                with self.assertRaises(Invalid):
                    backup(concurrent, self.root / "backup")
            finally:
                concurrent.close()
            db.commit()
            self.assertFalse(snapshot(db, NOW + 50)["cases"])
            self.assertEqual(history(db, self.cid, 2)["timeline"][-1]["event"], "resolved")
        finally:
            db.close()
        db = connect(self.root / "backup", create=False, readonly=True)
        try:
            self.assertEqual(len(snapshot(db, NOW + 60)["cases"]), 1)
            self.assertEqual(len(history(db, self.cid)["timeline"]), 4)
        finally:
            db.close()

    def test_avoid_silent_reinitialization_of_recurring_monitor(self):
        folder = self.root / "absent"
        r = subprocess.run(
            [
                sys.executable,
                "-B",
                str(HERE / "monitor.py"),
                "run",
                "--state-dir",
                str(folder),
                "--config",
                str(self.policy),
                "--require-existing",
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(r.returncode, 3)
        self.assertFalse(folder.exists())


class DeliveryTest(unittest.TestCase):
    def setUp(self):
        OperationsTest.setUp(self)
        self.route = self.root / "route.json"
        self.params = {
            "monitor": "qa",
            "version": 1,
            "route": "security",
            "purpose": "non-email-incident-intake",
            "endpoint": "https://incident.example.org/v1/alerts",
            "scopes": ["main"],
        }
        self.route.write_text(dump(self.params))
        self.fp = load_route(self.route)["fingerprint"]
        self.token = "TESTBearerTokenOnlyForMock"
        self.patchers = [
            patch.dict(os.environ, {"MONITOR_DELIVERY_TOKEN": self.token}),
            patch("delivery.http.client.HTTPSConnection"),
            patch("delivery.time.time", return_value=NOW),
        ]
        mocks = [p.start() for p in self.patchers]
        for p in self.patchers:
            self.addCleanup(p.stop)
        self.https = mocks[1]
        self.clock = mocks[2]
        self.conn = self.https.return_value
        self.receiver = self.conn.getresponse.return_value
        self.receiver.status = 202
        self.receiver.getheader.side_effect = lambda n, d="": (
            "application/json" if n == "Content-Type" else d
        )
        self.accept({"alert_id": self.alert["id"], "accepted": True, "receipt": "DEL-901"})

    def accept(self, body):
        self.receiver.read.return_value = dump(body).encode()

    def dispatch(self):
        return deliver(self.folder, self.route, self.fp, True)

    def test_default_preview_never_contacts_receiver_or_discloses_secrets(self):
        data, code = deliver(self.folder, self.route)
        self.assertEqual(code, 0)
        self.assertEqual(data["mode"], "preview")
        self.assertEqual(data["items"][0]["preview"]["alert_id"], self.alert["id"])
        for v in (self.token, "subject-42", "test-resource"):
            self.assertNotIn(v, dump(data))
        self.https.assert_not_called()

    def test_scope_and_pin_checks_before_use(self):
        with self.assertRaises(Invalid):
            deliver(self.folder, self.route, "incorrect", True)
        self.route.write_text(dump({**self.params, "scopes": ["different"]}))
        with self.assertRaises(Invalid):
            self.dispatch()
        fp = load_route(self.route)["fingerprint"]
        result, code = deliver(self.folder, self.route, fp, True)
        self.assertEqual(result["items"][0]["status"], "outside-route")
        self.assertEqual(result["pending"], 1)
        self.https.assert_not_called()

    def test_require_non_email_route_and_safe_destination(self):
        for bad in (
            "http://incident.example.org/v1/alerts",
            "https://user@incident.example.org/alerts",
            "https://incident.example.org/x?token=secret",
            "mailto:security",
            "https://127.0.0.1/alerts",
            "https://incident.example.org/../private",
            "https://incident.example.org/a#fragment",
        ):
            self.route.write_text(dump({**self.params, "endpoint": bad}))
            with self.assertRaises(Invalid):
                load_route(self.route)
        self.route.write_text(dump({**self.params, "purpose": "email"}))
        with self.assertRaises(Invalid):
            load_route(self.route)
        self.https.assert_not_called()

    def test_accept_exact_id_and_require_verified_tls(self):
        r, code = self.dispatch()
        self.assertEqual((r["pending"], code), (0, 0))
        self.assertTrue(self.https.call_args.kwargs["context"].check_hostname)
        self.assertEqual(self.https.call_args.kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        call = self.conn.request.call_args
        self.assertEqual(call.args, ("POST", "/v1/alerts"))
        self.assertEqual(call.kwargs["headers"]["Idempotency-Key"], self.alert["id"])
        self.assertNotIn(self.token, dump(r) + call.kwargs["body"].decode())
        self.dispatch()
        self.conn.request.assert_called_once()

    def test_no_redirect_or_untrusted_receipt(self):
        self.receiver.status = 302
        data, code = self.dispatch()
        self.assertEqual((data["pending"], code), (1, 2))
        again, _ = self.dispatch()
        self.assertEqual(again["items"][0]["status"], "review-delivery-first")
        self.conn.request.assert_called_once()

    def test_wrong_receipt_is_never_success_and_needs_review(self):
        self.accept({"alert_id": "wrong", "accepted": True, "receipt": "DEL-901"})
        r, code = self.dispatch()
        self.assertEqual((r["items"][0]["status"], code), ("unverified-receipt", 2))
        db = connect(self.folder, create=False)
        try:
            self.assertEqual(health(db, NOW)["last_attempt_failed"], 1)
            self.assertEqual(outbox(db), [self.alert])
            control(db, self.alert["id"], "REV-300", NOW + 30)
            db.commit()
        finally:
            db.close()
        self.assertEqual(deliver(self.folder, self.route)[0]["items"][0]["status"], "ready")

    def test_retry_transient_is_idempotent_and_bounded(self):
        self.receiver.status = 503
        for i in range(5):
            self.clock.return_value = NOW + 3600 * i
            r, code = self.dispatch()
            self.assertEqual((code, r["pending"]), (2, 1))
            self.assertEqual(self.conn.request.call_count, i + 1)
            self.assertEqual(
                self.conn.request.call_args.kwargs["headers"]["Idempotency-Key"], self.alert["id"]
            )
            r, _ = self.dispatch()
            self.assertEqual(
                r["items"][0]["status"], "backoff" if i < 4 else "review-delivery-first"
            )
        self.clock.return_value += 86400
        self.dispatch()
        self.assertEqual(self.conn.request.call_count, 5)

    def test_uncertain_delivery_or_crash_reuses_alert_id(self):
        self.conn.request.side_effect = TimeoutError()
        self.assertEqual(self.dispatch()[0]["items"][0]["status"], "temporary")
        self.clock.return_value += 61
        self.conn.request.side_effect = None
        self.assertEqual(self.dispatch()[0]["pending"], 0)
        requests = self.conn.request.call_args_list
        self.assertEqual(requests[0].kwargs["body"], requests[1].kwargs["body"])

    def test_unverified_echo_never_prints_or_stores_credential(self):
        self.accept({"alert_id": self.alert["id"], "accepted": True, "receipt": self.token})
        r, code = self.dispatch()
        self.assertEqual(code, 2)
        db = connect(self.folder, create=False, readonly=True)
        try:
            self.assertNotIn(self.token, dump(r) + "".join(db.iterdump()))
        finally:
            db.close()

    def test_superseded_alert_is_held_and_retirement_requires_new_receipt(self):
        db = connect(self.folder, create=False)
        try:
            resolve(db, self.cid, "INC-old", NOW + 1)
            raw = json.loads((self.root / "test.json").read_text())
            raw["through"] = utc(NOW + 60)
            raw["records"].append(event(2, "ransomware", 30))
            (self.root / "test.json").write_text(dump(raw))
            newer = cycle(db, self.config, self.root, NOW + 60)
            db.commit()
            self.assertEqual(len(newer["pending"]), 2)
            self.assertEqual(
                newer["delivery_status"]["details"][self.alert["id"]]["hold"], "superseded"
            )
            with self.assertRaisesRegex(Invalid, "resolve-case-first"):
                control(db, self.alert["id"], "INC-hold", NOW + 60, True)
        finally:
            db.close()
        self.clock.return_value = NOW + 61
        new_id = newer["new_alert_ids"][0]
        self.accept({"alert_id": new_id, "accepted": True, "receipt": "DEL-902"})
        data, code = self.dispatch()
        self.assertEqual(code, 2)
        self.assertEqual({a["status"] for a in data["items"]}, {"superseded", "accepted"})
        self.assertEqual(data["pending"], 1)
        self.conn.request.assert_called_once()
        db = connect(self.folder, create=False)
        try:
            self.assertFalse(
                control(db, self.alert["id"], "INC-review", NOW + 65, True)["delivered"]
            )
            self.assertFalse(outbox(db))
            self.assertEqual(history(db, self.cid)["state"], "reopened")
        finally:
            db.close()

    def test_receiver_lease_blocks_concurrent_delivery_and_allows_reads(self):
        def during(*args, **kwargs):
            db = connect(self.folder, create=False, readonly=True)
            try:
                r = snapshot(db, NOW + 5)
                self.assertEqual(
                    r["delivery_status"]["details"][self.alert["id"]]["last_result"], "sending"
                )
                self.assertIn("interrupted-delivery", health(db, NOW + 95)["reasons"])
            finally:
                db.close()
            overlap, code = self.dispatch()
            self.assertEqual(code, 2)
            self.assertEqual(overlap["items"][0]["status"], "in-flight")

        self.conn.request.side_effect = during
        self.assertEqual(self.dispatch()[0]["pending"], 0)
        self.conn.request.assert_called_once()

    def test_certificate_failure_is_held(self):
        self.conn.request.side_effect = ssl.SSLCertVerificationError("irrelevant-private-value")
        result, code = self.dispatch()
        self.assertEqual(code, 2)
        self.assertEqual(result["items"][0]["status"], "certificate-rejected")
        self.assertNotIn("irrelevant-private-value", dump(result))
        self.clock.return_value += 3600
        self.assertEqual(self.dispatch()[0]["items"][0]["status"], "review-delivery-first")
        self.conn.request.assert_called_once()

    def test_receiver_retry_after_is_honored(self):
        self.receiver.status = 429
        self.receiver.getheader.side_effect = lambda n, d="": "300" if n == "Retry-After" else d
        result, _ = self.dispatch()
        self.assertEqual(result["items"][0]["next_attempt_at"], utc(NOW + 300))
        self.clock.return_value += 299
        self.assertEqual(self.dispatch()[0]["items"][0]["status"], "backoff")
        self.conn.request.assert_called_once()

    def test_reviewed_retirement_is_not_a_receipt(self):
        db = connect(self.folder, create=False)
        try:
            with self.assertRaises(Invalid):
                control(db, self.alert["id"], "REV-300", NOW + 25, True)
            resolve(db, self.cid, "INC-24", NOW + 30)
            db.commit()
        finally:
            db.close()
        self.assertEqual(self.dispatch()[0]["items"][0]["status"], "review-case-first")
        self.https.assert_not_called()
        db = connect(self.folder, create=False)
        try:
            result = control(db, self.alert["id"], "REV-300", NOW + 40, True)
            self.assertFalse(result["delivered"])
            self.assertFalse(outbox(db))
            self.assertEqual(health(db, NOW + 41)["pending"], 0)
            self.assertEqual(history(db, self.cid)["timeline"][-1]["event"], "retired-undelivered")
            with self.assertRaises(Invalid):
                mark_delivered(db, self.alert["id"], "REC-1")
        finally:
            db.close()


class NativeAdapters(unittest.TestCase):
    def translate(self, kind, row, gaps=None):
        cfg = {"scopes": {"main": {}}}
        return normalize(row, source(kind=kind), cfg, SALT, set() if gaps is None else gaps)

    def test_cloudtrail_response_failure_and_root(self):
        r = {
            "eventID": "entry-1",
            "eventTime": utc(NOW),
            "eventName": "ConsoleLogin",
            "userIdentity": {"type": "Root", "arn": "private-root"},
            "responseElements": {"ConsoleLogin": "Failure"},
        }
        e = self.translate("aws-cloudtrail", {"CloudTrailEvent": dump(r)})
        self.assertEqual((e["category"], e["outcome"]), ("root_activity", "failed"))
        self.assertNotIn("private-root", dump(e))
        r["eventName"] = "StopLogging"
        r["responseElements"] = {}
        e = self.translate("aws-cloudtrail", r)
        self.assertEqual((e["category"], e["outcome"]), ("logging_disabled", "success"))

    def test_public_ipv6_ingress(self):
        r = {
            "eventID": "1",
            "eventTime": utc(NOW),
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "group",
                "ipPermissions": {
                    "items": [
                        {
                            "ipProtocol": "tcp",
                            "fromPort": 22,
                            "toPort": 22,
                            "ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]},
                        }
                    ]
                },
            },
        }
        self.assertEqual(self.translate("aws-cloudtrail", r)["category"], "public_exposure")

    def test_guardduty_severity_archive_and_eventbridge(self):
        r = {"Id": "abc", "Severity": 7.2, "UpdatedAt": utc(NOW), "Service": {"Archived": True}}
        self.assertTrue(self.translate("aws-guardduty", r)["closed"])
        for sev, expected in ((1, "low"), (4, "medium"), (7, "high"), (9, "critical")):
            e = self.translate(
                "aws-guardduty", {"detail": {"id": "efg", "updatedAt": utc(NOW), "severity": sev}}
            )
            self.assertEqual(e["severity"], expected)
        with self.assertRaises(Invalid):
            self.translate("aws-guardduty", {**r, "Severity": 11})

    def test_asff_and_defender(self):
        r = {
            "Id": "row",
            "UpdatedAt": utc(NOW),
            "Severity": {"Label": "CRITICAL"},
            "Workflow": {"Status": "RESOLVED"},
        }
        self.assertTrue(self.translate("aws-asff", r)["closed"])
        d = {
            "id": "row",
            "properties": {
                "timeGeneratedUtc": "2026-12-01T11:45:12.1234567Z",
                "severity": "High",
                "status": "Active",
                "alertType": "VM_Malware",
            },
        }
        e = self.translate("azure-defender", d)
        self.assertEqual((e["severity"], e["family"], e["closed"]), ("high", "malware", False))

    def test_activity_case_status_and_operation(self):
        r = {
            "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
            "status": {"value": "Succeeded"},
            "eventDataId": "1",
            "eventTimestamp": utc(NOW),
            "resourceId": "resource-a",
            "claims": {"oid": "principal-1"},
        }
        e = self.translate("azure-activity", r)
        self.assertEqual((e["category"], e["outcome"]), ("role_change", "success"))
        self.assertEqual(
            self.translate("azure-activity", {**r, "status": "Started"})["category"], "other"
        )
        self.assertEqual(
            self.translate("azure-activity", {**r, "status": "Failed"})["outcome"], "failed"
        )

    def test_hidden_risk_is_incomplete(self):
        gaps = set()
        r = {
            "id": "1",
            "createdDateTime": utc(NOW),
            "userId": "test",
            "status": {"errorCode": 0},
            "riskLevelAggregated": "hidden",
        }
        self.translate("entra-signins", r, gaps)
        self.assertIn("identity-risk-unavailable", gaps)
        e = self.translate("entra-signins", {**r, "riskState": "confirmedCompromised"})
        self.assertEqual(e["category"], "account_compromise")

    def test_gcp_and_kubernetes(self):
        g = {
            "insertId": "g1",
            "timestamp": utc(NOW),
            "protoPayload": {
                "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
                "resourceName": "thing",
                "authenticationInfo": {"principalEmail": "do-not-print"},
            },
        }
        e = self.translate("gcp-audit", g)
        self.assertEqual(e["category"], "credential_change")
        self.assertNotIn("do-not-print", dump(e))
        k = {
            "auditID": "k1",
            "stage": "ResponseComplete",
            "stageTimestamp": utc(NOW),
            "verb": "create",
            "objectRef": {
                "resource": "pods",
                "subresource": "exec",
                "namespace": "ns",
                "name": "app-1",
            },
            "responseStatus": {"code": 403},
            "requestObject": {"data": "do-not-print"},
        }
        e = self.translate("k8s-audit", k)
        self.assertEqual((e["category"], e["outcome"]), ("workload_access", "failed"))
        self.assertNotIn("do-not-print", dump(e))


class ProviderCalls(unittest.TestCase):
    def collect(self, kind, responses, limit=10):
        s = live_source(kind)
        validate({"version": 1, "monitor": "test", "scopes": {"main": {}}, "sources": [s]})
        with patch("collect.invoke", side_effect=responses) as call:
            batch = collect(s, HERE, NOW - 3600, NOW, limit, True)
            commands = [c.args[0] for c in call.call_args_list]
        return batch, commands

    def account(self):
        return {"id": SUB, "tenantId": TENANT, "environmentName": "AzureCloud"}

    def test_process_limits_and_delivery_token_isolation(self):
        deadline = time.monotonic() + 5
        with patch.dict(os.environ, {"MONITOR_DELIVERY_TOKEN": "canary-only"}):
            cmd = [
                sys.executable,
                "-B",
                "-c",
                "import os,json;print(json.dumps({'canary': 'MONITOR_DELIVERY_TOKEN' in os.environ}))",
            ]
            self.assertEqual(invoke(cmd, deadline), {"canary": False})
        with (
            patch("collect.MAX_BYTES", 100),
            self.assertRaisesRegex(Invalid, "response-size-limit"),
        ):
            invoke([sys.executable, "-B", "-c", "print('X'*2000000)"], time.monotonic() + 5)
        with self.assertRaisesRegex(Invalid, "source-timeout"):
            invoke(
                [sys.executable, "-B", "-c", "import time;time.sleep(8)"], time.monotonic() + 0.2
            )
        with self.assertRaisesRegex(Invalid, "provider-read-failed"):
            invoke([sys.executable, "-B", "-c", "import sys;sys.exit(7)"], time.monotonic() + 5)

    def test_identity_mismatch_stops_before_data_query(self):
        b, cmd = self.collect("aws-cloudtrail", [{"Account": "other"}])
        self.assertIn("account-mismatch", b.gaps)
        self.assertEqual(len(cmd), 1)
        b, cmd = self.collect("azure-activity", [{**self.account(), "tenantId": "other"}])
        self.assertIn("tenant-or-subscription-mismatch", b.gaps)
        self.assertEqual(len(cmd), 1)

    def test_cli_limit_is_never_treated_as_complete(self):
        b, cmd = self.collect(
            "aws-cloudtrail", [{"Account": ACCOUNT}, {"Events": [], "NextToken": "next"}]
        )
        self.assertEqual(cmd[1][:3], ["aws", "cloudtrail", "lookup-events"])
        self.assertIn("unread-page", b.gaps)
        b, cmd = self.collect("azure-activity", [self.account(), [{}] * 11])
        self.assertIn("result-limit", b.gaps)
        self.assertIn("--max-events", cmd[1])
        b, cmd = self.collect("gcp-audit", [[{}] * 11])
        self.assertIn("result-limit", b.gaps)
        self.assertIn("--project=demo-project", cmd[0])

    def test_guardduty_batched_and_filtered(self):
        ids = [str(i) for i in range(61)]
        b, cmd = self.collect(
            "aws-guardduty",
            [
                {"Account": ACCOUNT},
                {"FindingIds": ids},
                {"Findings": [{"Id": i} for i in ids[:50]]},
                {"Findings": [{"Id": i} for i in ids[50:]]},
            ],
            100,
        )
        self.assertFalse(b.gaps)
        self.assertEqual(len(b.records), 61)
        self.assertEqual(
            [c[2] for c in cmd],
            ["get-caller-identity", "list-findings", "get-findings", "get-findings"],
        )
        criteria = parse(cmd[1][cmd[1].index("--finding-criteria") + 1])["Criterion"]
        self.assertEqual(criteria["updatedAt"]["GreaterThanOrEqual"], (NOW - 3600) * 1000)
        self.assertEqual(criteria["accountId"]["Equals"], [ACCOUNT])

    def test_untrusted_id_never_becomes_a_flag(self):
        b, cmd = self.collect(
            "aws-guardduty", [{"Account": ACCOUNT}, {"FindingIds": ["--not-an-id"]}]
        )
        self.assertIn("invalid-finding-id", b.gaps)
        self.assertEqual(len(cmd), 2)

    def test_graph_continuation_must_stay_on_fixed_resource(self):
        for url in (
            "https://invalid.example/",
            "https://graph.microsoft.com/v1.0/users",
            "https://graph.microsoft.com/v1.0/auditLogs/signIns#fragment",
        ):
            b, cmd = self.collect(
                "entra-signins", [self.account(), {"value": [{}], "@odata.nextLink": url}]
            )
            self.assertIn("invalid-continuation", b.gaps)
            self.assertEqual(len(cmd), 2)
        b, cmd = self.collect(
            "entra-signins",
            [
                self.account(),
                {
                    "value": [{}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=abc",
                },
                {"value": [{}]},
            ],
        )
        self.assertFalse(b.gaps)
        self.assertEqual(len(b.records), 2)
        self.assertTrue(all("get" in c for c in cmd[1:]))

    def test_directory_audits_use_time_filters(self):
        b, cmd = self.collect("entra-audit", [self.account(), {"value": []}])
        self.assertFalse(b.gaps)
        url = cmd[1][cmd[1].index("--url") + 1]
        self.assertIn("/directoryAudits?", url)
        self.assertIn("activityDateTime", url)

    def test_partial_pages_survive_provider_failure(self):
        url = (
            "https://management.azure.com/subscriptions/"
            + SUB
            + "/providers/Microsoft.Security/alerts?next=abc"
        )
        b, cmd = self.collect(
            "azure-defender",
            [self.account(), {"value": [{}], "nextLink": url}, Invalid("source-timeout")],
        )
        self.assertEqual(len(b.records), 1)
        self.assertIn("source-timeout", b.gaps)
        self.assertIn("--subscription", cmd[2])


if __name__ == "__main__":
    unittest.main()
