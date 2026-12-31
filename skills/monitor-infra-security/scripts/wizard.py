"""Conversational and unattended entry points for the same three-question guide."""

import argparse
import sys
import time
from pathlib import Path

from operations import ACTIONS
from policy import LIVE, Invalid, check_source, parse, read_text, require, slug
from setup_plan import (
    CONNECTIONS,
    EXTRAS,
    INFRA,
    QUESTIONS,
    choices,
    describe,
    destination,
    infrastructure,
    minutes,
)
from setup_workspace import POLICY, STATE, publish, reserve_pilot, summary, workspace


def options(parser):
    parser.add_argument(
        "--directory",
        type=Path,
        help="Private workspace. Defaults to MONITOR_WORKSPACE or the user's local application data directory.",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--status",
        action="store_true",
        help="Ask for missing choices or resume a configured workspace as JSON. No data collection.",
    )
    modes.add_argument(
        "--answers",
        metavar="FILE",
        help="Preview trusted JSON answers. Use - to read from standard input.",
    )
    modes.add_argument(
        "--test",
        action="store_true",
        help="Run the isolated practice incident and check local inputs without cloud calls or delivery.",
    )
    modes.add_argument(
        "--pilot",
        action="store_true",
        help="Run the first authorized monitoring window once and save its local review.",
    )
    modes.add_argument(
        "--html",
        type=Path,
        metavar="FILE",
        help="Write the offline setup planner and practice dashboard.",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Save reviewed --answers in a new workspace and run local tests.",
    )
    parser.add_argument(
        "--allow-live",
        action="store_true",
        help="Permit the configured read-only CLI sources for --pilot only.",
    )


class Back(Exception):
    pass


class Cancel(Exception):
    pass


def ask(prompt, parse_answer=lambda v: v, default=None, helptext=""):
    while True:
        answer = input(
            prompt + (" [" + str(default) + "]" if default is not None else "") + " > "
        ).strip()
        if answer.lower() in ("cancel", "quit", "exit"):
            raise Cancel()
        if answer.lower() == "back":
            raise Back()
        if answer.lower() in ("?", "help"):
            print(
                helptext
                or "Type a choice, back or cancel. Enter accepts a value shown in brackets."
            )
            continue
        if not answer and default is not None:
            answer = str(default)
        try:
            return parse_answer(answer)
        except Invalid as e:
            print(ACTIONS.get(str(e), helptext or "Check that value and try again."))


def alert_question():
    print("\n3 of 3   " + QUESTIONS[2]["ask"])
    for n, label in enumerate(CONNECTIONS.values(), 1):
        print(f"  {n}. {label}")
    print("Host channels need a separate approved connector. No message will be sent.")
    while True:
        mode = ask("Choose a destination", destination, "local")
        if mode == "local":
            return {"mode": mode}
        try:
            alias = ask(
                "Service or channel alias only, e.g. security-ops. No URL, key, address or token",
                slug,
            )
            return {"mode": mode, "destination": alias}
        except Back:
            continue


def infra_question():
    print("\n1 of 3   " + QUESTIONS[0]["ask"])
    for n, (name, detail, _) in enumerate(INFRA.values(), 1):
        print(f"  {n}. {name:<17} {detail}")
    return ask(
        "Choose one or more, e.g. 1,3 or aws, kubernetes",
        infrastructure,
        helptext="Separate the platforms by commas. Choose Other for a custom feed.",
    )


def interval_question():
    print("\n2 of 3   " + QUESTIONS[1]["ask"])
    print("A host must run the checks. Keep urgent provider alerts enabled between checks.")
    return ask("Minutes (1–1440), e.g. 5, 10, 30, hourly or daily", minutes, 5)


def enum(items):
    def select(value):
        key = value.lower()
        require(key in items, "unknown-option")
        return key

    return select


def direct_values(src):
    def read_field(field, prompt, default=None):
        def check(value):
            if field == "profile" and not value:
                return None
            # Check one field with harmless syntactic stand-ins for the others.
            values = {
                "account": "000000000000",
                "region": "us-east-1",
                "detector": "0" * 32,
                "project": "example-project-id",
                "tenant": "00000000-0000-4000-8000-000000000001",
                "subscription": "00000000-0000-4000-8000-000000000002",
            }
            from setup_plan import selector_keys

            values[field] = value
            trial = {k: values[k] for k in selector_keys(src["kind"]) if k in values}
            check_source(
                {
                    "kind": src["kind"],
                    "id": src["id"],
                    "scope": src["scope"],
                    "input": "cli",
                    **trial,
                },
                {src["scope"]: {}},
            )
            return value

        return ask(prompt, check, default)

    if src["kind"].startswith("aws-"):
        fields = {
            "account": read_field("account", "12-digit AWS account ID"),
            "region": read_field("region", "Region, e.g. us-east-1"),
        }
        profile = read_field("profile", "Local profile alias, or Enter for the current identity")
        if profile:
            fields["profile"] = profile
        if src["kind"] == "aws-guardduty":
            fields["detector"] = read_field("detector", "GuardDuty detector ID (32 hex characters)")
    elif src["kind"] == "gcp-audit":
        fields = {"project": read_field("project", "Google Cloud project ID")}
    else:
        if src["kind"].startswith("entra"):
            print("Entra reads cover the tenant. Confirm tenant-wide permission before a pilot.")
        fields = {
            "tenant": read_field("tenant", "Azure tenant GUID"),
            "subscription": read_field("subscription", "Azure subscription GUID"),
        }
    return fields


def customize(answer):
    changes = {**answer, "direct": {}, "extra_feeds": []}
    print(
        "\nOptional settings. Use service aliases only. Leave credentials in your approved local tools."
    )
    changes["monitor"] = ask("Monitor name", slug, answer.get("monitor", "infra-watch"))
    changes["owner"] = ask("Responsible role", slug, answer.get("owner", "security-ops"))
    changes["environment"] = ask(
        "Environment (prod, staging, dev, unknown)",
        enum(("prod", "staging", "dev", "unknown")),
        answer.get("environment", "unknown"),
    )
    for kind, (name, parent) in EXTRAS.items():
        if parent in changes["infrastructure"]:
            if ask(
                "Include " + name + "? (yes/no)",
                enum(("y", "yes", "n", "no")),
                "yes" if kind in answer.get("extra_feeds", []) else "no",
            ) in ("y", "yes"):
                changes["extra_feeds"].append(kind)
    cfg, _ = choices(changes)
    for s in cfg["sources"]:
        if s["kind"] in LIVE:
            print("\n" + s["id"] + " can use a local export or a read-only vendor CLI.")
            mode = ask("Input (file/cli)", enum(("file", "cli")), "file")
            if mode == "cli":
                print("Enter only public selectors locally. No login or API call runs here.")
                changes["direct"][s["id"]] = direct_values(s)
    choices(changes)
    return changes


def plan_text(plan):
    destination_text = plan["alerts_label"]
    if (plan["alerts"] or {}).get("destination"):
        destination_text += " / " + plan["alerts"]["destination"]
    print(f"\n{plan['monitor']}   ·   {plan['cadence']}   ·   {destination_text}")
    for s in plan["feeds"]:
        print("  " + s["id"] + "  →  " + (s.get("path") or s.get("binary") + " CLI"))
    if plan.get("alert_mode") == "proactive":
        print(
            "Proactive alerts include P1–P3 cases and explicit security flags. Session holds are off."
        )
    print("The host controls scheduling and any external notifications.")


def first_run(root):
    step = 0
    answers = {}
    prompts = [infra_question, interval_question, alert_question]
    print("\nInfrastructure security   /   Guided setup")
    print("Three choices, then a private practice test. Use back, ? or cancel at any prompt.")
    while True:
        try:
            if step < 3:
                key = QUESTIONS[step]["field"]
                answers[key] = prompts[step]()
                if step == 0:
                    answers.pop("extra_feeds", None)
                    answers.pop("direct", None)
                step += 1
                continue
            cfg, alerts = choices(answers)
            print("\nReview the plan")
            plan_text(describe(cfg, alerts))
            print(
                "  Owner role and environment:",
                next(iter(cfg["scopes"].values()))["owner"],
                "/",
                next(iter(cfg["scopes"].values()))["environment"],
            )
            print("  New private folder:", root)
            print("  Customize to select extra feeds, roles or direct cloud reads.")
            choice = ask(
                "Save and test? (yes, customize, back or cancel)",
                enum(("yes", "y", "customize", "c", "no", "n")),
                "no",
            )
            if choice in ("customize", "c"):
                try:
                    answers = customize(answers)
                except Back:
                    print("Back to the plan. Previous settings are preserved.")
                continue
            if choice not in ("yes", "y"):
                raise Cancel()
            return cfg, alerts
        except Back:
            step = max(0, step - 1)


def timing(proof):
    if proof["observed_seconds"] is None:
        return "One run on file. Compare the interval after a second run."
    target = proof["target_seconds"]
    return f"Last two runs {proof['observed_seconds']} seconds apart   ·   Target {target} seconds   ·   Difference {proof['difference_seconds']:+d} seconds"


def feedback(data):
    if "practice" in data:
        p = data["practice"]
        n = len(p["formats_checked"])
        print(f"\nPASS   Practice only · {n} input {'format' if n == 1 else 'formats'} checked")
        print("PASS   Synthetic " + p["test_priority"] + " alert queued and reopened")
        print("PASS   Replayed with no duplicate alerts · local preview only · nothing sent")
        print("       " + p["test_title"] + " (simulation)")
        print("\nInput checks")
        known = {s["id"] for s in data["pilot"].get("coverage", []) if s.get("checkpoint")}
        for item in data["preflight"]["sources"]:
            meaning = {
                "file-unavailable": "Previously checked export is missing"
                if item["id"] in known
                else "Waiting for an authorized export",
                "stale-window": "Export is too old",
                "incomplete-export": "Export is still incomplete",
                "export-source-mismatch": "Export belongs to a different source",
                "invalid-json": "Invalid JSON",
                "unverified-window": "Missing verified start and end times",
                "selector-only": "CLI found · access still untested",
                "cli-unavailable": "Vendor CLI not found",
                "records-checked": "Local records checked",
                "example-cloud-selector": "Replace the example cloud selector",
            }
            labels = item["issues"] or [item["status"]]
            print(
                "  "
                + item["id"]
                + "  ·  "
                + ", ".join(meaning.get(label, label.replace("-", " ")) for label in labels)
            )
        notes = {w["code"] for w in data["preflight"]["warnings"]}
        if "incomplete-context" in notes:
            print(
                "  Confirm each environment, asset criticality and network exposure in policy.json."
            )
        if "missing-owner" in notes:
            print("  Assign the responsible service role in policy.json.")
        if "expired-window" in notes:
            print("  Review expired change approvals in policy.json.")
        channel = data["alert_check"]
        print("\nAlert destination   " + data["plan"]["alerts_label"])
        if channel["status"] in ("route-invalid", "route-missing", "partial-route"):
            print("  Needs attention   ·   " + channel["status"].replace("-", " "))
        print("  " + channel["action"])
    if data["pilot"]["status"] == "collected":
        h = data["pilot"]["health"]
        last = data["pilot"]
        counts = " · ".join(f"{k} × {v}" for k, v in sorted(last["review_counts"].items()))
        print(f"\nLast window {h['last_collection']}   ·   Health {h['status']}")
        print(
            f"Open cases {last['open_cases']}   ·   Pending alerts {h['pending']}"
            + ("   ·   " + counts if counts else "")
        )
        print(timing(last["evidence"]))
        print(
            f"Receipts on file {last['evidence']['receipts_on_file']}   ·   Host and destination need independent verification"
        )
        if last["review_file"]:
            print("Saved review (check its timestamp):", last["review_file"])
        if last["highlights"]:
            first = last["highlights"][0]
            print(f"First to review   {first['priority']} · {first['title']} · {first['scope']}")
    print("\nNext step   " + data["next"])
    if data["stage"] in ("check-inputs", "connect-inputs"):
        print("Choose Feeds for instructions, then Test to check again.")
    if data["stage"] == "pilot":
        print("Choose Pilot when the scope and permissions are confirmed.")
    if data.get("guide"):
        print("Private guide:", data["guide"])


def explain(data, topic):
    if topic in ("feeds", "f"):
        print(
            "\nConfirm authorized scopes, owner and policy. Review each source in references/sources.md."
        )
        for s in data["plan"]["feeds"]:
            print(
                "  " + (s.get("path") or s["id"] + " / " + s["binary"]) + " — " + s["instruction"]
            )
        print(f"First event window · {data['plan']['first_window_minutes']} minutes of history.")
        if data.get("guide") and any(s["input"] == "file" for s in data["plan"]["feeds"]):
            print(
                "Use examples/ only for the expected format. Supply actual complete, source-bound exports with verified UTC bounds. Keep credentials in your own provider tools."
            )
    elif topic in ("alerts", "a"):
        print("\n" + data["alert_check"]["action"])
        if "practice" in data:
            print(
                "  Synthetic example only   ·   "
                + data["practice"]["test_priority"]
                + "   ·   "
                + data["practice"]["test_title"]
            )
            print("  " + data["practice"]["test_action"])
        if "evidence" in data["pilot"]:
            print("Receipts in this ledger:", data["pilot"]["evidence"]["receipts_on_file"])
            print(
                "Verify the original alert ID and service in the receiver. A ledger count cannot identify the destination."
            )
        print("No email. A preview cannot confirm receipt. See references/delivery.md.")
        for k in ("pending", "preview"):
            if k in data["commands"]:
                print(data["commands"][k])
    elif topic in ("host", "h"):
        print("\nPlanned cadence · " + data["plan"]["cadence"])
        if "evidence" in data["pilot"]:
            print(timing(data["pilot"]["evidence"]))
        print(
            "After reviewing the pilot, use a trusted host for one window at a time. Compare two successive run times and independently check health. Never rely on polling for immediate notice."
        )
        for k in ("recurring", "health"):
            if k in data["commands"]:
                print(data["commands"][k])
    else:
        last = data["pilot"]
        for src in last["coverage"]:
            print(
                f"  {src['id']}   ·   {src['rows']} {'record' if src['rows'] == 1 else 'records'}   ·   Verified through {src['checkpoint'] or 'unknown'}"
            )
        if not last["open_cases"]:
            print("No open cases in this ledger. Check source coverage separately.")
        for case in last["highlights"]:
            print(
                f"\n  {case['priority']}   {case['scope']} / {case['asset']}   ·   {case['title']}"
            )
            print("  " + case["verify_now"])
        if last["open_cases"] > len(last["highlights"]):
            print("  View the full report to check the remaining cases.")
        if last["review_file"]:
            print("\nSaved review (check its timestamp):", last["review_file"])
        else:
            print("Current local report:", data["commands"]["review"])


def pilot(root, now, live, dispatch):
    cfg = reserve_pilot(root, now, live)
    return dispatch(
        argparse.Namespace(
            action="run",
            config=root / POLICY,
            checked_config=cfg,
            state_dir=root / STATE,
            require_existing=False,
            allow_live=live,
            html=root / "review.html",
            format="json",
        )
    )


def interactive(root, dispatch):
    active = False
    try:
        if not root.exists():
            cfg, alerts = first_run(root)
            now = int(time.time())
            practice = publish(root, cfg, alerts, now)
            active = True
            data, code = summary(root, now, True, practice)
            print("\nSaved in", root)
        else:
            active = True
            data, code = summary(root, int(time.time()))
            print("\nResume setup ·", root)
            plan_text(data["plan"])
        feedback(data)
        while True:
            try:
                menu = "Feeds / Test / Alerts / Host"
                valid = ["feeds", "f", "test", "t", "alerts", "a", "host", "h", "done", "d"]
                if data["stage"] == "pilot":
                    menu += " / Pilot"
                    valid.extend(("pilot", "p"))
                if data["pilot"]["status"] == "collected":
                    menu += " / Review"
                    valid.extend(("review", "r"))
                choice = ask(
                    "\n" + menu + " / Done",
                    enum(valid),
                    "done",
                    "Choose the first letter of an option. Test checks local files and runs a simulation.",
                )
                if choice in ("done", "d"):
                    return "Resume anytime with " + data["commands"][
                        "resume"
                    ] + "\n", 0 if code == 0 or data["stage"] == "connect-inputs" else code
                if choice in ("test", "t"):
                    data, code = summary(root, int(time.time()), True)
                    feedback(data)
                    continue
                if choice in ("pilot", "p"):
                    live = data["plan"]["has_cli"]
                    print(
                        "This creates a real local ledger and report. Review scope with the owner first."
                    )
                    if live:
                        print("The pilot will query ALL configured read-only cloud CLI sources.")
                    print(data["commands"]["pilot"])
                    phrase = "allow live" if live else "run"
                    confirm = ask(
                        "To authorize one window, type " + phrase + " or press Enter to return"
                    )
                    if confirm.lower() == phrase:
                        _, run_code = pilot(root, int(time.time()), live, dispatch)
                        data, code = summary(root, int(time.time()))
                        code = max(code, run_code)
                        print(
                            "\nFirst window saved. Review the findings, coverage and pending alerts now."
                        )
                        feedback(data)
                        explain(data, "review")
                        if run_code:
                            print(
                                "The pilot needs attention. Check the report and any output errors before continuing."
                            )
                    continue
                explain(data, choice)
            except Back:
                feedback(data)
    except (EOFError, KeyboardInterrupt, Cancel):
        return (
            "\nSetup paused. Your saved workspace is available when you return.\n"
            if active
            else "\nSetup cancelled. No files saved.\n"
        ), 0


def entry(args, now, dispatch):
    require(not args.save or args.answers is not None, "answers-required")
    require(not args.allow_live or args.pilot, "pilot-required")
    if args.html:
        from dashboard import render, write_report
        from drills import simulate

        require(not args.directory, "invalid-setup-options")
        report, drills = simulate("incident", True)
        write_report(args.html, report, render(report, drills, start_setup=True))
        return {
            "planner": str(args.html),
            "mode": "offline",
            "configured": False,
            "sent_by_setup": 0,
        }, 0
    root = workspace(args.directory)
    if args.answers is not None:
        require(not root.exists(), "setup-target-exists")
        if args.answers == "-":
            raw = sys.stdin.read(65537)
            require(len(raw) <= 65536, "file-size-limit")
        else:
            path = Path(args.answers).expanduser()
            require(path.is_file(), "setup-answers-missing")
            raw = read_text(path, 65536)
        cfg, alerts = choices(parse(raw))
        if not args.save:
            return {
                "stage": "preview",
                "directory": str(root),
                "plan": describe(cfg, alerts),
                "saved": False,
                "next": "Review the plan, then add --save to create it and run the local tests.",
            }, 0
        practice = publish(root, cfg, alerts, now)
        output, _ = summary(root, now, True, practice)
        return {**output, "saved": True}, 0
    if args.pilot:
        return pilot(root, now, args.allow_live, dispatch)
    if args.status or args.test or not sys.stdin.isatty():
        return summary(root, now, args.test)
    return interactive(root, dispatch)
