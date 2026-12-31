"""Offline behavior of the first-run conversation, plan, isolated checks and pilot."""

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from monitor import dispatch
from operations import initialize
from policy import KINDS, Invalid, dump, load_config, utc
from setup_drill import exercise
from setup_plan import (
    CONNECTIONS,
    EXTRAS,
    INFRA,
    choices,
    destination,
    infrastructure,
    minutes,
)
from setup_workspace import publish, summary, workspace
from wizard import interactive

CLI = Path(__file__).resolve().with_name("monitor.py")
BASE = {"infrastructure": ["other"], "interval_minutes": 5, "alerts": {"mode": "local"}}


class SetupTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="setup trial ")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()
        self.root = self.folder / "private monitor"
        self.now = int(time.time())
        self.env = {
            **os.environ,
            "MONITOR_WORKSPACE": str(self.root),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def invoke(self, *args, stdin="", code=0, env=None):
        p = subprocess.run(
            [sys.executable, "-B", str(CLI), *map(str, args)],
            cwd=self.folder,
            env=env or self.env,
            input=stdin,
            text=True,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(p.returncode, code, (p.stdout[:250], p.stderr[:250]))
        if code == 3:
            self.assertEqual(p.stdout, "")
            return json.loads(p.stderr)
        self.assertFalse(p.stderr)
        return json.loads(p.stdout)

    def save(self, answer=None):
        cfg, alerts = choices(answer or BASE)
        publish(self.root, cfg, alerts, self.now)
        return cfg

    def supply(self, sid="other", records=None, complete=True, through=None):
        body = {
            "source": sid,
            "complete": complete,
            "from": utc(self.now - 7200),
            "through": utc(through or self.now),
            "records": records or [],
        }
        (self.root / "exports" / (sid + ".json")).write_text(dump(body), encoding="utf-8")

    def terminal(self, replies):
        script = iter(replies)
        asked = []

        def reply(prompt):
            asked.append(prompt)
            try:
                return next(script)
            except StopIteration:
                raise EOFError() from None

        stream = io.StringIO()
        with patch("builtins.input", side_effect=reply), contextlib.redirect_stdout(stream):
            message, code = interactive(self.root, dispatch)
        return stream.getvalue() + message, asked, code

    def test_no_arguments_yields_three_questions_without_writes(self):
        first = self.invoke()
        self.assertEqual(first["stage"], "first-use")
        self.assertEqual(
            [q["field"] for q in first["questions"]],
            ["infrastructure", "interval_minutes", "alerts"],
        )
        self.assertEqual(first, self.invoke("setup", "--status"))
        self.assertFalse(self.root.exists())

    def test_default_workspace_shared_not_in_skill(self):
        env = {
            k: v
            for k, v in self.env.items()
            if k not in ("MONITOR_WORKSPACE", "XDG_STATE_HOME", "LOCALAPPDATA")
        }
        env.update(HOME=str(self.folder), USERPROFILE=str(self.folder))
        first = self.invoke(env=env)
        self.assertIn(self.folder, Path(first["directory"]).parents)
        self.assertFalse(Path(first["directory"]).exists())
        with patch.dict(os.environ, {"MONITOR_WORKSPACE": "relative"}):
            with self.assertRaisesRegex(Invalid, "invalid-workspace"):
                workspace()
            self.assertEqual(workspace(self.root), self.root)
        with self.assertRaisesRegex(Invalid, "invalid-workspace"):
            workspace(CLI.parent / "private")

    def test_platform_aliases_and_interval_units(self):
        self.assertEqual(
            infrastructure("AWS + Azure, Microsoft Entra and K8s, 1, Google Cloud, CI/CD"),
            ["aws", "azure", "entra", "kubernetes", "gcp", "cicd"],
        )
        self.assertEqual(infrastructure("7,8,9"), ["endpoints", "network", "other"])
        for token, num in (
            ("5m", 5),
            ("1", 1),
            ("hourly", 60),
            ("2 hours", 120),
            ("every 15 minutes", 15),
            ("daily", 1440),
        ):
            self.assertEqual(minutes(token), num)
        for bad in ("0", "1441", "-1", "5.5", "1e2", "25h", "1 day later", ""):
            with self.assertRaises(Invalid):
                minutes(bad)
        for mode in CONNECTIONS:
            self.assertEqual(destination(mode.upper()), mode)
        for bad in ("email", "https://example.invalid/route", "person@invalid"):
            with self.assertRaises(Invalid):
                destination(bad)

    def test_interactive_defaults_and_resume(self):
        result, asked, code = self.terminal(
            ["aws, kubernetes", "", "", "yes", "F", "A", "H", "done"]
        )
        self.assertEqual(code, 0)
        cfg = load_config(self.root / "policy.json")
        self.assertEqual(set(cfg["scopes"]), {"aws", "kubernetes"})
        self.assertEqual(cfg["interval_minutes"], 5)
        self.assertIn("exports/k8s-audit.json", result)
        resumed, questions, _ = self.terminal(["done"])
        self.assertIn("Local inbox", resumed)
        self.assertEqual(len(questions), 1)
        self.assertTrue((self.root / "exports").is_dir())
        self.assertFalse((self.root / "state").exists())

    def test_back_repair_and_nonsecret_alias(self):
        _, _, code = self.terminal(
            [
                "?",
                "unlisted",
                "2",
                "0",
                "15m",
                "back",
                "hourly",
                "email",
                "teams",
                "https://example.invalid/secret",
                "release-ops",
                "yes",
                "done",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(load_config(self.root / "policy.json")["interval_minutes"], 60)
        self.assertEqual(
            json.loads((self.root / "setup.json").read_text())["alerts"],
            {"mode": "teams", "destination": "release-ops"},
        )
        self.assertTrue(
            all(
                "example.invalid/secret" not in p.read_text()
                for p in self.root.rglob("*")
                if p.is_file()
            )
        )

    def test_cancel_eof_and_decline_write_nothing(self):
        for replies in (
            [],
            ["aws", "cancel"],
            ["azure", "", "local", "no"],
            ["aws", "", "local", "customize", "cancel"],
        ):
            self.assertEqual(self.terminal(replies)[2], 0)
            self.assertFalse(self.root.exists())

    def test_every_platform_can_start_offline(self):
        cfg, alerts = choices({**BASE, "infrastructure": list(INFRA), "extra_feeds": list(EXTRAS)})
        self.assertEqual({s["kind"] for s in cfg["sources"]}, KINDS - {"deployment-inventory"})
        self.assertEqual(len({s["id"] for s in cfg["sources"]}), len(cfg["sources"]))
        self.assertTrue(
            all(s["id"] in cfg["scopes"][s["scope"]]["required_sources"] for s in cfg["sources"])
        )
        with (
            patch("collect.invoke", side_effect=AssertionError("provider invoked")),
            patch("delivery.post", side_effect=AssertionError("network invoked")),
        ):
            result = publish(self.root, cfg, alerts, self.now)
            checked, code = summary(self.root, self.now, check=True)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(checked["practice"]["test_priority"], "P1")
        self.assertEqual(code, 2)
        self.assertEqual(len(checked["preflight"]["blockers"]), len(cfg["sources"]))
        self.assertFalse(list((self.root / "exports").iterdir()))
        self.assertFalse((self.root / "state").exists())
        self.assertTrue(
            all(
                not json.loads(p.read_text())["complete"]
                for p in (self.root / "examples").iterdir()
            )
        )

    def test_full_practice_checks_inventory_and_tight_windows(self):
        cfg, alerts = choices(BASE)
        cfg["sources"] = [{"kind": k} for k in KINDS]
        cfg["max_catchup_minutes"] = 5
        result = exercise(cfg, alerts, self.now)
        self.assertEqual(result["formats_checked"], sorted(KINDS))
        self.assertEqual(result["duplicates_on_replay"], 0)
        self.assertTrue(result["queue_persisted"])
        self.assertFalse(
            result["sent"]
            or result["production_records_created"]
            or result["destination_contacted"]
        )

    def test_preview_answers_stdin_and_private_files(self):
        answer = {
            **BASE,
            "infrastructure": ["aws", "cicd"],
            "alerts": {"mode": "slack", "destination": "security-ops"},
            "interval_minutes": 1440,
        }
        data = self.invoke("setup", "--answers", "-", stdin=dump(answer))
        self.assertFalse(data["saved"])
        self.assertFalse(self.root.exists())
        local = self.folder / "answers.json"
        local.write_text(dump(answer), encoding="utf-8")
        saved = self.invoke("setup", "--answers", local, "--save")
        self.assertEqual(data["plan"], saved["plan"])
        cfg = load_config(self.root / "policy.json")
        self.assertEqual(cfg["interval_minutes"], cfg["initial_minutes"])
        self.assertEqual(saved["alert_check"]["status"], "host-required")
        self.assertFalse(saved["scheduled_by_setup"] or saved["sent_by_setup"])
        self.assertEqual(saved["practice"]["preview"], "payload-only")
        self.assertIn(
            "--require-existing", (self.root / "next-steps.md").read_text(encoding="utf-8")
        )
        if os.name == "posix":
            for p in [self.root, *self.root.rglob("*")]:
                self.assertEqual(stat.S_IMODE(p.stat().st_mode) & 0o077, 0)

    def test_existing_target_and_legacy_policy_never_replaced(self):
        initialize(self.root, "existing", "prod", "ops", "prod", None)
        old = (self.root / "policy.json").read_bytes()
        outcome = self.invoke("setup", "--status")
        self.assertTrue(outcome["existing_policy_only"])
        self.assertEqual(outcome["stage"], "existing-policy")
        self.assertEqual(
            self.invoke("setup", "--answers", "-", "--save", stdin=dump(BASE), code=3)["error"],
            "setup-target-exists",
        )
        self.assertEqual(self.invoke("setup", "--pilot", code=3)["error"], "use-existing-workspace")
        self.assertEqual(old, (self.root / "policy.json").read_bytes())
        self.assertFalse((self.root / "setup.json").exists())

    def test_incomplete_feed_prevents_pilot_without_creating_ledger(self):
        self.save()
        for through, complete in ((self.now - 3600, True), (self.now, False)):
            self.supply(complete=complete, through=through)
            self.assertEqual(self.invoke("setup", "--test", code=2)["stage"], "connect-inputs")
            result = self.invoke("setup", "--pilot", code=3)
            self.assertEqual(result["error"], "setup-inputs-incomplete")
            self.assertFalse(
                (self.root / "state").exists() or (self.root / "first-window.json").exists()
            )

    def test_first_pilot_followup_and_protection_against_recreation(self):
        self.save()
        self.supply(
            records=[
                {
                    "id": "local-event",
                    "category": "ransomware",
                    "time": utc(self.now - 10),
                    "severity": "critical",
                }
            ]
        )
        self.assertEqual(self.invoke("setup", "--test")["stage"], "pilot")
        report = self.invoke("setup", "--pilot")
        self.assertEqual(report["pending"][0]["priority"], "P1")
        self.assertFalse(report["demo"] or report["external_actions"])
        self.assertTrue((self.root / "review.html").is_file())
        saved = self.invoke("setup", "--status", code=2)
        self.assertEqual(saved["pilot"]["health"]["pending"], 1)
        self.assertIn(" watch ", saved["commands"]["recurring"])
        ledger = self.root / "state" / "monitor.sqlite3"
        prior = ledger.read_bytes()
        self.invoke("setup", "--test", code=2)
        self.assertEqual(ledger.read_bytes(), prior)
        self.assertEqual(self.invoke("setup", "--pilot", code=3)["error"], "pilot-already-started")
        self.assertEqual(ledger.read_bytes(), prior)
        shutil.move(str(self.root / "state"), str(self.folder / "protected"))
        (self.root / "review.html").unlink()
        self.assertEqual(self.invoke("setup", "--status", code=2)["stage"], "recover-state")
        self.assertEqual(self.invoke("setup", "--pilot", code=3)["error"], "pilot-already-started")
        self.assertFalse(ledger.exists())

    def test_interactive_pilot_displays_cases_when_queue_empty(self):
        self.save()
        # A standard-mode workspace may have a P3 case without a queued alert.
        policy = self.root / "policy.json"
        data = json.loads(policy.read_text())
        data["alert_mode"] = "standard"
        policy.write_text(dump(data))
        self.supply(
            records=[
                {
                    "id": "example-1",
                    "category": "pipeline_change",
                    "time": utc(self.now - 20),
                    "outcome": "success",
                }
            ]
        )
        result, _, code = self.terminal(["t", "p", "run", "review", "done"])
        self.assertEqual(code, 0)
        details = self.invoke("setup", "--status")["pilot"]
        self.assertEqual(details["health"]["pending"], 0)
        self.assertEqual(details["open_cases"], 1)
        self.assertEqual(details["review_counts"], {"P3": 1})
        self.assertIn(details["highlights"][0]["title"], result)
        self.assertIn(details["highlights"][0]["verify_now"], result)
        self.assertIn(str(self.root / "review.html"), result)

    def test_supervised_quiet_window_and_continuing_run(self):
        self.save()
        self.supply()
        attempt, _, _ = self.terminal(["test", "pilot", "", "done"])
        self.assertFalse((self.root / "state").exists())
        self.assertIn("--pilot", attempt)
        report = self.invoke("setup", "--pilot")
        self.assertEqual(report["coverage_status"], "checked-configured-windows")
        self.assertFalse(report["pending"])
        saved = self.invoke("setup", "--status")
        self.assertEqual(saved["stage"], "verify-host")
        self.assertIn("--require-existing", saved["commands"]["recurring"])
        second = self.invoke(
            "run",
            "--state-dir",
            self.root / "state",
            "--config",
            self.root / "policy.json",
            "--require-existing",
        )
        self.assertEqual(second["previous_run"], report["as_of"])
        self.assertFalse(second["pending"])

    def test_first_missing_export_differs_from_lost_feed(self):
        self.save()
        initial = self.invoke("setup", "--test", code=2)
        self.assertIn("examples/other.json", initial["next"])
        self.supply()
        self.invoke("setup", "--pilot")
        (self.root / "exports/other.json").unlink()
        lost = self.invoke("setup", "--test", code=2)
        self.assertIn("previously checked", lost["next"])
        self.assertEqual(lost["pilot"]["coverage"][0]["id"], "other")
        self.assertIsNotNone(lost["pilot"]["coverage"][0]["checkpoint"])

    def test_back_from_service_alias_returns_to_channel_only(self):
        output, _, code = self.terminal(["gcp", "10", "teams", "back", "local", "yes", "done"])
        self.assertEqual(code, 0)
        self.assertEqual(output.count("2 of 3"), 1)
        plan = summary(self.root, self.now)[0]["plan"]
        self.assertEqual((plan["alerts"], plan["interval_minutes"]), ({"mode": "local"}, 10))

    def test_observed_interval_is_not_schedule_or_delivery_proof(self):
        from engine import cycle
        from ledger import connect, mark_delivered

        cfg = self.save()
        self.supply(
            records=[
                {
                    "id": "practice",
                    "time": utc(self.now - 10),
                    "category": "ransomware",
                    "severity": "critical",
                }
            ]
        )
        db = connect(self.root / "state")
        try:
            first = cycle(db, cfg, self.root, self.now)
            db.commit()
            mark_delivered(db, first["pending"][0]["id"], "local-test-only", self.now + 1)
            db.execute("BEGIN IMMEDIATE")
            self.supply(through=self.now + 312)
            cycle(db, cfg, self.root, self.now + 312)
            db.commit()
        finally:
            db.close()
        data, code = summary(self.root, self.now + 312)
        proof = data["pilot"]["evidence"]
        self.assertEqual(code, 0)
        self.assertEqual(
            (proof["observed_seconds"], proof["target_seconds"], proof["difference_seconds"]),
            (312, 300, 12),
        )
        self.assertEqual(proof["receipts_on_file"], 1)
        self.assertFalse(proof["scheduler_verified"] or proof["destination_verified"])
        cfg["interval_minutes"] = 15
        (self.root / "policy.json").write_text(dump(cfg))
        data, code = summary(self.root, self.now + 312)
        self.assertEqual((data["stage"], code), ("check-cadence", 2))

    def test_direct_read_requires_explicit_pilot_permission(self):
        cloud = {"account": "111122223333", "region": "us-west-2"}
        answer = {**BASE, "infrastructure": ["aws"], "direct": {"aws-cloudtrail": cloud}}
        with (
            patch("collect.invoke", side_effect=AssertionError("provider invoked")),
            patch("delivery.post", side_effect=AssertionError("delivery invoked")),
        ):
            self.save(answer)
            checked, _ = summary(self.root, self.now, check=True)
        self.assertTrue(checked["plan"]["has_cli"])
        self.assertNotIn(cloud["account"], dump(checked))
        self.assertFalse(checked["preflight"]["provider_access_tested"])
        self.assertEqual(self.invoke("setup", "--pilot", code=3)["error"], "live-access-disabled")
        self.assertEqual(
            self.invoke("setup", "--test", "--allow-live", code=3)["error"], "pilot-required"
        )
        self.assertFalse((self.root / "state").exists())

    def test_interactive_custom_cloud_cli_stays_offline(self):
        replies = [
            "aws",
            "1h",
            "local",
            "customize",
            "app-watch",
            "platform-ops",
            "prod",
            "no",
            "no",
            "cli",
            "bad",
            "111122223333",
            "us-east-1",
            "",
            "yes",
            "done",
        ]
        with (
            patch("collect.invoke", side_effect=AssertionError("provider invoked")),
            patch("delivery.post", side_effect=AssertionError("delivery invoked")),
        ):
            result, _, _ = self.terminal(replies)
        source = load_config(self.root / "policy.json")["sources"][0]
        self.assertEqual((source["input"], source["region"]), ("cli", "us-east-1"))
        self.assertNotIn("111122223333", result)
        self.assertFalse((self.root / "state").exists())

    def test_validate_private_intake_without_contact(self):
        target = {"mode": "https", "destination": "intake"}
        with patch("delivery.post", side_effect=AssertionError("unexpected send")):
            self.save({**BASE, "alerts": target})
            self.supply()
            path = self.root / "route.json"
            route = json.loads((self.root / "route.template.json").read_text())

            def status():
                data, code = summary(self.root, self.now, check=True)
                self.assertNotIn(route["endpoint"], dump(data))
                return data["alert_check"]["status"], code

            self.assertEqual(status(), ("route-missing", 2))
            path.write_text(dump(route))
            self.assertEqual(status(), ("route-invalid", 2))
            route.update(endpoint="https://alerts.example.org/v1/cases")
            path.write_text(dump(route))
            self.assertEqual(status(), ("route-format-checked", 0))
            route.update(scopes=["other"])
            path.write_text(dump(route))
            self.assertEqual(status(), ("partial-route", 2))
            route.update(route="different")
            path.write_text(dump(route))
            self.assertEqual(status(), ("route-invalid", 2))

    def test_unsupported_fields_secret_values_or_wrong_types_rejected(self):
        for override in (
            {"infrastructure": []},
            {"infrastructure": ["aws", "aws"]},
            {"infrastructure": [{}]},
            {"interval_minutes": True},
            {"interval_minutes": 0},
            {"interval_minutes": 1441},
            {"interval_minutes": None},
            {"alerts": "email"},
            {"alerts": {"mode": "teams"}},
            {"alerts": {"mode": "local", "endpoint": "private-value"}},
            {"alerts": {"mode": "https", "destination": "https://example.invalid/private-value"}},
            {"alerts": {"mode": "host", "destination": "role@invalid"}},
            {"extra_feeds": ["aws-asff"]},
            {"direct": {"other": {}}},
            {"owner": "example/invalid"},
            {"credentials": "private-value"},
            {
                "infrastructure": ["aws"],
                "direct": {"aws-cloudtrail": {"region": "eu-west-1", "token": "private-value"}},
            },
        ):
            with self.assertRaises(Invalid):
                choices({**BASE, **override})
        response = self.invoke(
            "setup",
            "--answers",
            "-",
            "--save",
            code=3,
            stdin=dump({**BASE, "secret": "private-value"}),
        )
        self.assertNotIn("private-value", dump(response))
        self.assertFalse(self.root.exists())
        self.assertEqual(self.invoke("setup", "--save", code=3)["error"], "answers-required")
        self.assertEqual(
            self.invoke("setup", "--answers", "-", code=3, stdin='{"k":1,"k":2}')["error"],
            "invalid-json",
        )

    def test_practice_failure_prevents_publication(self):
        with patch("setup_workspace.exercise", side_effect=Invalid("practice-input-failed")):
            with self.assertRaises(Invalid):
                self.save()
        self.assertFalse(self.root.exists())
        with patch("setup_workspace.guide", side_effect=OSError("out of storage")):
            with self.assertRaises(OSError):
                self.save()
        self.assertFalse(self.root.exists())

    def test_changed_policy_requires_context_recheck(self):
        cfg = self.save()
        self.assertIsNotNone(summary(self.root, self.now)[0]["initial_practice_for_current_policy"])
        cfg["interval_minutes"] = 11
        (self.root / "policy.json").write_text(dump(cfg))
        info = summary(self.root, self.now)[0]
        self.assertIsNone(info["initial_practice_for_current_policy"])
        self.assertEqual(info["plan"]["interval_minutes"], 11)
        cfg["monitor"] = "different"
        (self.root / "policy.json").write_text(dump(cfg))
        with self.assertRaisesRegex(Invalid, "setup-profile-mismatch"):
            summary(self.root, self.now)

    def test_missing_download_reports_specific_error_without_side_effects(self):
        error = self.invoke("setup", "--answers", self.folder / "missing.json", "--save", code=3)
        self.assertEqual(error["error"], "setup-answers-missing")
        self.assertFalse(self.root.exists())

    def test_partial_write_does_not_leave_a_broken_profile(self):
        real = json.dump

        def throw(obj, stream, *args, **kwargs):
            if Path(stream.name).name == "setup.json":
                stream.write("{")
                raise OSError("no space")
            return real(obj, stream, *args, **kwargs)

        with patch("setup_workspace.json.dump", side_effect=throw):
            with self.assertRaises(OSError):
                self.save()
        self.assertFalse(self.root.exists())
        self.save()
        self.assertTrue(load_config(self.root / "policy.json"))

    def test_html_only_does_not_touch_default_workspace(self):
        dest = self.folder / "Welcome.html"
        self.invoke("setup", "--html", dest)
        data = json.loads(
            dest.read_text(encoding="utf-8")
            .split('<script id="report" type="application/json">')[1]
            .split("</script>")[0]
        )
        self.assertTrue(data["start_setup"] and data["report"]["demo"])
        self.assertEqual(len(data["setup"]["questions"]), 3)
        self.assertFalse(self.root.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX link test")
    def test_refuse_symlinked_destination(self):
        dest = self.folder / "target"
        dest.mkdir()
        self.root.symlink_to(dest, target_is_directory=True)
        self.assertEqual(self.invoke("setup", "--status", code=3)["error"], "invalid-workspace")
        self.assertFalse(list(dest.iterdir()))


if __name__ == "__main__":
    unittest.main()
