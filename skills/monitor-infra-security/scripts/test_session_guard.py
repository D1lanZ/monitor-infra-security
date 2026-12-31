"""Synthetic contract tests for the optional application gate. No provider or network access."""

import argparse
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import session_guard
from delivery import load_route
from drills import ASSETS
from ledger import connect, mark_delivered, outbox, resolve
from monitor import dispatch
from policy import Invalid, dump, stamp, utc
from session_gate import FILE, GateUnavailable, SessionHoldMiddleware, held


@unittest.skipUnless(os.name == "posix", "Session holds require a private POSIX store")
class SessionGuardTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.state = self.root / "state"
        self.gate = self.root / "gate"
        self.config = self.root / "policy.json"
        self.plan = self.root / "single.json"
        self.route = self.root / "intake.json"
        self.now = stamp("2026-12-01T11:58:00Z")
        clock = patch("time.time", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        network = patch("delivery.post", side_effect=AssertionError("Unexpected delivery attempt"))
        self.no_network = network.start()
        self.addCleanup(network.stop)
        base = ASSETS / "demo" / "session"
        cfg = json.loads((base / "config.json").read_text())
        self.cfg = cfg
        self.config.write_text(dump(cfg))
        self.exports = {s["id"]: json.loads((base / s["path"]).read_text()) for s in cfg["sources"]}
        self.exports["saas-policy"]["records"] = []
        raw = json.loads((ASSETS / "session-approval.example.json").read_text())
        self.rule = {**raw, "independent_feeds": True, "integration_verified": True}
        self.plan.write_text(dump(self.rule))
        self.plan.chmod(0o600)
        self.context = {k: self.rule[k] for k in (*session_guard.TARGET, "session_class")}
        self.identity = self.exports["identity-risk"]["records"][0]
        self.action = self.exports["application-audit"]["records"][0]
        self.route.write_text(
            dump(
                {
                    "version": 1,
                    "monitor": "simulation",
                    "route": "local-mock",
                    "purpose": "non-email-incident-intake",
                    "endpoint": "https://intake.example.org/alerts",
                    "scopes": ["operations", "monitor"],
                }
            )
        )
        self.publish(empty=True)
        data, code = self.run_window("run")
        self.assertEqual(code, 0)
        self.assertEqual(data["pending"], [])
        self.guard("init")
        self.preview = self.guard("preview", policy=self.plan)
        self.gid = self.preview["approval_ref"]

    def guard(self, op, **kw):
        request = {
            "action": "guard",
            "operation": op,
            "state_dir": self.state,
            "gate_dir": self.gate,
            "policy": None,
            "id": None,
            "review": None,
            "confirm": None,
        }
        return dispatch(argparse.Namespace(**{**request, **kw}))[0]

    def publish(self, empty=False):
        for sid, src in self.exports.items():
            rows = [] if empty else src["records"]
            data = {**src, "from": utc(self.now - 7200), "through": utc(self.now), "records": rows}
            (self.root / (sid + ".json")).write_text(dump(data))

    def run_window(self, action="watch", **kw):
        args = {
            "action": action,
            "allow_live": False,
            "state_dir": self.state,
            "config": self.config,
            "require_existing": False,
            "html": None,
            "format": "json",
            "gate_dir": None,
            "send": False,
            "confirm_route": None,
            "route": None,
            "limit": 10,
        }
        return dispatch(argparse.Namespace(**{**args, **kw}))

    def enroll(self):
        result = self.guard("approve", policy=self.plan, confirm=self.preview["fingerprint"])
        self.assertEqual(result["mode"], "approved")
        self.assertFalse(self.blocked())
        self.now += 120

    def blocked(self, **override):
        return held(self.gate, **{**self.context, **override})

    def accepted(self, skip=None):
        db = connect(self.state, create=False)
        try:
            for msg in outbox(db):
                if msg["category"] != skip:
                    mark_delivered(db, msg["id"], "mock-" + msg["id"], self.now)
            db.commit()
        finally:
            db.close()

    def inspect(self, ack=True):
        self.publish()
        report, _ = self.run_window()
        if ack:
            self.accepted()
        return self.guard("evaluate"), report

    def apply(self):
        self.enroll()
        update, report = self.inspect()
        self.assertEqual(update["holds_created"], 1, update)
        self.assertTrue(self.blocked())
        return update, report

    def test_preapproval_and_receipt_are_required(self):
        self.enroll()
        update, report = self.inspect(ack=False)
        self.assertEqual(update["decisions"][0]["status"], "responder-receipt-required")
        self.assertFalse(self.blocked())
        self.assertEqual([m["category"] for m in report["pending"]], ["identity_sequence"])
        self.accepted()
        update = self.guard("evaluate")
        self.assertEqual(update["holds_created"], 1)
        self.assertTrue(self.blocked())
        self.assertEqual(self.guard("evaluate")["holds_created"], 0)
        self.assertFalse(update["decisions"][0]["application_enforcement_verified"])

    def test_wsgi_authentication_hold_release_and_expiry(self):
        from wsgiref.util import setup_testing_defaults

        trail = []

        def protected(env, start):
            trail.append("normal-access-check")
            status = (
                "200 OK" if env.get("app.subject") and env["app.permitted"] else "401 Unauthorized"
            )
            start(status, [("Content-Type", "text/plain")])
            return [b"application"]

        def missing(env, start):
            trail.append("escalate-to-duty")
            start("503 Service Unavailable", [("Cache-Control", "no-store")])
            return [b"check failed"]

        app = SessionHoldMiddleware(
            protected, self.gate, context=lambda env: env.get("app.subject"), on_unavailable=missing
        )

        def request(subject, expected, permitted=True):
            env = {}
            setup_testing_defaults(env)
            env.update(
                {
                    "app.subject": subject,
                    "app.permitted": permitted,
                    "HTTP_X_SESSION_REF": "sess-" + "c" * 32,
                    "HTTP_X_SESSION_CLASS": "emergency",
                }
            )
            result = []
            body = b"".join(
                app(env, lambda status, headers: result.append((status, dict(headers))))
            )
            self.assertEqual(int(result[0][0][:3]), expected)
            if expected == 403:
                self.assertEqual(result[0][1]["Cache-Control"], "no-store")
                self.assertNotIn(self.context["session_ref"].encode(), body)

        request(None, 401)
        request(self.context, 200)
        self.apply()
        calls = len(trail)
        request(self.context, 403)
        self.assertEqual(len(trail), calls)
        request({**self.context, "session_ref": "sess-" + "b" * 32}, 200)
        request({**self.context, "actor": "another"}, 401, False)
        request({**self.context, "session_class": "emergency"}, 200)
        request({"monitor": "missing-fields"}, 503)
        self.assertEqual(trail[-1], "escalate-to-duty")
        self.now += 106
        request(self.context, 200)
        request(self.context, 401, False)

    def test_short_future_approval_respects_start(self):
        self.rule.update(valid_from="2026-12-01T11:59:00Z", valid_until="2026-12-01T12:59:00Z")
        self.plan.write_text(dump(self.rule))
        self.preview = self.guard("preview", policy=self.plan)
        self.gid = self.preview["approval_ref"]
        self.apply()

    def test_exact_tuple_and_exempt_sessions(self):
        self.apply()
        for key, value in (
            ("actor", "subject-43"),
            ("resource", "customer-console-2"),
            ("realm", "different"),
            ("scope", "different"),
            ("session_ref", "sess-" + "b" * 32),
        ):
            with self.subTest(key=key):
                self.assertFalse(self.blocked(**{key: value}))
        for category in ("emergency", "privileged", "workload", "service", "shared", "recovery"):
            self.assertFalse(self.blocked(session_class=category))
        with self.assertRaises(GateUnavailable):
            self.blocked(session_class="unknown")
        with self.assertRaises(GateUnavailable):
            self.blocked(monitor="wrong-store")
        with self.assertRaises(GateUnavailable):
            self.blocked(session_ref="invalid")

    def test_automatic_expiry_without_a_runner(self):
        change, _ = self.apply()
        self.assertEqual(change["decisions"][0]["expires_at"], "2026-12-01T12:01:45Z")
        self.now += 104
        self.assertTrue(self.blocked())
        self.now += 1
        self.assertFalse(self.blocked())
        self.assertEqual(self.guard("status")["approvals"][0]["state"], "expired")
        self.assertEqual(self.guard("evaluate")["holds_created"], 0)
        with self.assertRaisesRegex(Invalid, "session-already-enrolled"):
            self.guard("preview", policy=self.plan)

    def test_release_early_and_retain_audit_and_notifications(self):
        update, report = self.apply()
        msg = self.guard("release", id=self.gid, review="IR-104")
        self.assertEqual(msg["status"], "released")
        self.assertFalse(self.blocked())
        self.assertEqual(
            "already-released", self.guard("release", id=self.gid, review="IR-105")["status"]
        )
        self.assertEqual(self.guard("evaluate")["holds_created"], 0)
        db = connect(self.state, create=False)
        try:
            resolve(db, report["pending"][0]["case_id"], "IR-110", self.now)
            db.commit()
        finally:
            db.close()
        notices = dispatch(argparse.Namespace(action="pending", state_dir=self.state))[0]
        self.assertFalse(notices["delivery_details"])
        self.assertEqual(
            {a["category"] for a in notices["pending"]}, {"session_hold", "session_release"}
        )
        self.assertNotIn(self.context["actor"], dump(notices))
        self.assertNotIn(self.context["session_ref"], dump(notices))

    def test_cancel_before_evidence_cannot_be_replayed(self):
        self.enroll()
        result = self.guard("release", id=self.gid, review="CANCEL-1")
        self.assertEqual(result["status"], "approval-cancelled")
        update, _ = self.inspect()
        self.assertEqual(update["holds_created"], 0)
        self.assertFalse(self.blocked())

    def test_preview_does_not_enroll(self):
        self.now += 120
        result, _ = self.inspect()
        self.assertEqual(result["holds_created"], 0)
        self.assertFalse(self.blocked())
        self.assertEqual(self.guard("status")["approvals"], [])

    def test_approval_is_pinned_and_nonrenewable(self):
        self.plan.write_text(dump({**self.rule, "hold_seconds": 121}))
        with self.assertRaisesRegex(Invalid, "approval-not-confirmed"):
            self.guard("approve", policy=self.plan, confirm=self.preview["fingerprint"])
        self.plan.write_text(dump(self.rule))
        self.enroll()
        with self.assertRaisesRegex(Invalid, "session-already-enrolled"):
            self.guard("approve", policy=self.plan, confirm=self.preview["fingerprint"])

    def test_invalid_or_broad_preauthorizations_rejected(self):
        for key, wrong in (
            ("hold_seconds", 301),
            ("hold_seconds", 0),
            ("hold_seconds", True),
            ("identity_source", "application-audit"),
            ("realm", "missing"),
            ("resource", "*"),
            ("integration_verified", False),
            ("independent_feeds", 1),
            ("actor", "*"),
            ("session_ref", "session-token"),
            ("session_class", "privileged"),
            ("session_class", "service"),
            ("session_class", "emergency"),
            ("action", "signin"),
            ("action", "payment_released"),
            ("valid_until", "2026-12-01T13:00:00Z"),
            ("valid_until", "2026-12-01T11:57:00Z"),
        ):
            with self.subTest(key=key, value=wrong):
                self.plan.write_text(dump({**self.rule, key: wrong}))
                with self.assertRaises(Invalid):
                    self.guard("preview", policy=self.plan)
        self.assertFalse(self.blocked())

    def test_insecure_or_linked_approval_path(self):
        self.plan.chmod(0o644)
        with self.assertRaisesRegex(Invalid, "private"):
            self.guard("preview", policy=self.plan)
        self.plan.chmod(0o600)
        link = self.root / "linked.json"
        link.symlink_to(self.plan)
        with self.assertRaisesRegex(Invalid, "private"):
            self.guard("preview", policy=link)

    def test_insecure_or_missing_gate_is_indeterminate(self):
        self.apply()
        file = self.gate / FILE
        file.chmod(0o644)
        with self.assertRaises(GateUnavailable):
            self.blocked()
        file.unlink()
        with self.assertRaises(GateUnavailable):
            self.blocked()
        self.assertFalse(file.exists())
        with self.assertRaisesRegex(Invalid, "gate-already-exists"):
            self.guard("init")

    def test_newer_or_different_policy_disarms_approval(self):
        self.enroll()
        self.config.write_text(dump({**self.cfg, "stale_minutes": 17}))
        result, _ = self.inspect()
        self.assertEqual(result["decisions"][0]["status"], "policy-changed")
        self.assertFalse(self.blocked())

    def test_incomplete_feed_preserves_alert_and_refuses_hold(self):
        self.enroll()
        self.exports["saas-policy"]["complete"] = False
        result, report = self.inspect()
        self.assertEqual(result["decisions"][0]["status"], "incomplete-coverage")
        self.assertIn("identity_sequence", {m["category"] for m in report["pending"]})
        self.assertFalse(self.blocked())

    def test_missing_or_stale_evidence_does_not_reactivate_retained_cases(self):
        self.enroll()
        self.inspect(ack=False)
        self.accepted()
        self.now += 61
        self.assertEqual(self.guard("evaluate")["decisions"][0]["status"], "fresh-window-required")
        self.publish(empty=True)
        self.run_window()
        result = self.guard("evaluate")
        self.assertEqual(result["decisions"][0]["status"], "awaiting-corroboration")
        self.assertFalse(self.blocked())

    def test_elapsed_hold_time_cannot_start_late(self):
        self.enroll()
        self.now += 106
        result, _ = self.inspect()
        self.assertEqual(result["decisions"][0]["status"], "too-late-for-hold")
        self.assertFalse(self.blocked())

    def test_preexisting_evidence_is_ineligible(self):
        self.enroll()
        self.identity["time"] = "2026-12-01T11:57:30Z"
        change, _ = self.inspect()
        self.assertEqual(change["holds_created"], 0)
        self.assertFalse(self.blocked())

    def test_wrong_session_never_characterized_as_a_matched_pair(self):
        self.enroll()
        self.action["session_ref"] = "sess-" + "c" * 32
        change, report = self.inspect()
        self.assertFalse(self.blocked())
        self.assertEqual(change["holds_created"], 0)
        self.assertNotIn("identity_sequence", {c["category"] for c in report["cases"]})

    def test_failed_or_incomplete_evidence(self):
        self.enroll()
        old = copy.deepcopy(self.exports)
        for n, (field, value) in enumerate(
            (
                ("confidence", "medium"),
                ("severity", "medium"),
                ("outcome", "blocked"),
                ("outcome", "observed"),
                ("outcome", "unknown"),
                ("outcome", "failed"),
                ("actor", "other"),
                ("resource", "missing"),
                ("session_ref", None),
                ("status", "closed"),
                ("category", "restricted_export"),
            )
        ):
            with self.subTest(field=field, value=value):
                self.exports = copy.deepcopy(old)
                changed = self.exports["application-audit"]["records"][0]
                changed.update(id="action-" + str(n))
                changed[field] = value
                result, _ = self.inspect()
                self.assertEqual(result["holds_created"], 0)
                self.assertFalse(self.blocked())

    def test_no_persistence_on_failed_notice(self):
        self.enroll()
        self.publish()
        self.run_window()
        self.accepted()
        with patch("session_guard.notice", side_effect=RuntimeError("simulated disk failure")):
            with self.assertRaises(RuntimeError):
                self.guard("evaluate")
        self.assertFalse(self.blocked())
        self.assertEqual(self.guard("status")["approvals"][0]["state"], "approved")

    def test_watch_orders_receipt_before_hold_and_sends_notice_with_mock(self):
        self.enroll()
        self.publish()
        posts = []

        def accept(route, body, token):
            self.assertEqual(token, "simulated-local-only")
            posts.append((body["category"], self.blocked()))
            return "accepted", "mock-" + body["alert_id"], 0

        with (
            patch.dict(os.environ, {"MONITOR_DELIVERY_TOKEN": "simulated-local-only"}),
            patch("delivery.post", side_effect=accept),
        ):
            report, code = self.run_window(
                send=True,
                route=self.route,
                gate_dir=self.gate,
                confirm_route=load_route(self.route)["fingerprint"],
            )
        self.assertEqual(code, 2)
        self.assertEqual(posts, [("identity_sequence", False), ("session_hold", True)])
        self.assertTrue(self.blocked())
        self.assertEqual(report["confirmed_deliveries"], 2)
        self.assertFalse(report["pending"])
        self.assertNotIn("simulated-local-only", dump(report))
        self.assertNotIn("intake.example.org", dump(report))
        self.assertTrue(report["queue_verified_after_actions"])
        self.assertFalse(report["watch_errors"])

    def test_emergency_context_never_auto_holds_ordinary_session(self):
        self.enroll()
        self.exports["saas-policy"]["records"].append(
            {
                "id": "rescue-notice",
                "time": "2026-12-01T11:57:59Z",
                "actor": self.context["actor"],
                "category": "emergency_access",
                "resource": "recovery-console",
                "outcome": "success",
            }
        )
        result, _ = self.inspect()
        self.assertEqual(result["decisions"][0]["status"], "emergency-context")
        self.assertFalse(self.blocked())

    def test_preview_or_changed_route_cannot_apply_even_with_prior_receipt(self):
        self.enroll()
        self.publish()
        self.run_window()
        self.accepted()
        for options in ({}, {"send": True, "confirm_route": "unreviewed"}):
            report, code = self.run_window(route=self.route, gate_dir=self.gate, **options)
            self.assertEqual(code, 2)
            self.assertEqual(report["session_response"]["mode"], "skipped")
            self.assertFalse(self.blocked())

    def test_responder_notice_failure_stays_pending(self):
        self.enroll()
        self.publish()
        with (
            patch.dict(os.environ, {"MONITOR_DELIVERY_TOKEN": "synthetic-local-token"}),
            patch(
                "delivery.post",
                side_effect=[("accepted", "sample-local-id", 0), ("temporary", None, 0)],
            ),
        ):
            report, code = self.run_window(
                send=True,
                route=self.route,
                gate_dir=self.gate,
                confirm_route=load_route(self.route)["fingerprint"],
            )
        self.assertEqual(code, 2)
        self.assertTrue(self.blocked())
        self.assertIn("delivery-incomplete", report["watch_errors"])
        self.assertEqual(report["confirmed_deliveries"], 1)
        self.assertEqual([a["category"] for a in report["pending"]], ["session_hold"])
        self.assertEqual(
            report["notification_passes"][0]["items"][0]["queue_to_receipt_seconds"], 0
        )
        self.assertFalse(report["notification_passes"][1]["items"][0].get("confirmed_at"))

    def test_response_history_remains_after_both_notices_accepted(self):
        self.apply()
        self.accepted()
        saved, _ = self.run_window("status")
        self.assertFalse(saved["pending"])
        self.assertEqual(saved["response_history"][0]["event"], "session_hold")
        self.guard("release", id=self.gid, review="IR-881")
        self.accepted()
        saved, _ = self.run_window("status")
        self.assertEqual(
            [e["event"] for e in saved["response_history"]], ["session_release", "session_hold"]
        )
        text, _ = self.run_window("status", format="markdown")
        self.assertIn("Application response history", text)
        self.assertNotIn("No remediation was applied", text)
        self.assertNotIn(self.context["session_ref"], text)

    def test_first_send_failure_leaves_access_unchanged(self):
        self.enroll()
        self.publish()
        with (
            patch.dict(os.environ, {"MONITOR_DELIVERY_TOKEN": "simulated-local-only"}),
            patch("delivery.post", return_value=("temporary", None, 0)),
        ):
            report, code = self.run_window(
                send=True,
                route=self.route,
                gate_dir=self.gate,
                confirm_route=load_route(self.route)["fingerprint"],
            )
        self.assertEqual(code, 2)
        self.assertFalse(self.blocked())
        self.assertEqual(report["confirmed_deliveries"], 0)
        self.assertEqual(len(report["pending"]), 1)
        self.assertIn("delivery-incomplete", report["watch_errors"])
        self.assertIn("session-response-needs-review", report["watch_errors"])


if __name__ == "__main__":
    unittest.main()
