"""Private, resumable workspace for guided setup. No host registration or delivery."""

import hashlib
import json
import os
import shlex
import sys
from pathlib import Path

from dashboard import marker
from delivery import load_route
from engine import snapshot
from ledger import connect
from operations import doctor
from policy import (
    RELEASE,
    Invalid,
    allowed,
    dump,
    load_config,
    parse,
    read_text,
    require,
    stamp,
    utc,
)
from setup_drill import example, exercise
from setup_plan import QUESTIONS, check_alerts, describe

POLICY = "policy.json"
PROFILE = "setup.json"
RESERVED = "first-window.json"
STATE = "state"
SCRIPT = Path(__file__).resolve().with_name("monitor.py")


def workspace(directory=None):
    given = directory or os.getenv("MONITOR_WORKSPACE")
    if given:
        path = Path(given).expanduser()
        require(path.is_absolute() or directory, "invalid-workspace")
    else:
        base = Path.home()
        if sys.platform == "darwin":
            base = base / "Library" / "Application Support"
        elif os.name == "nt":
            base = Path(os.getenv("LOCALAPPDATA") or base / "AppData" / "Local")
        else:
            base = Path(os.getenv("XDG_STATE_HOME") or base / ".local" / "state")
        require(base.is_absolute(), "invalid-workspace")
        path = base / "monitor-infra-security" / "default"
    require(not path.is_symlink(), "invalid-workspace")
    root = path.resolve()
    skill = SCRIPT.parents[1]
    require(
        skill != root
        and skill not in root.parents
        and not any(ord(c) < 32 or ord(c) == 127 for c in str(root)),
        "invalid-workspace",
    )
    return root


def signature(cfg):
    return hashlib.sha256(dump(cfg).encode("utf-8")).hexdigest()


def read_workspace(root):
    require(
        root.is_dir() and (root / POLICY).is_file() and not (root / POLICY).is_symlink(),
        "setup-target-exists",
    )
    cfg = load_config(root / POLICY)
    profile = root / PROFILE
    require(not profile.is_symlink(), "invalid-workspace")
    if not profile.exists():
        return cfg, None, None
    saved = parse(read_text(profile, 16384))
    keys = {"version", "monitor", "alerts", "checked_at", "policy_fingerprint"}
    allowed(saved, keys, keys)
    require(
        type(saved["version"]) is int
        and saved["version"] == 1
        and saved["monitor"] == cfg["monitor"],
        "setup-profile-mismatch",
    )
    when = (
        utc(stamp(saved["checked_at"])) if signature(cfg) == saved["policy_fingerprint"] else None
    )
    return cfg, check_alerts(saved["alerts"]), when


def commands(root, cfg):
    runner = [sys.executable, "-B", str(SCRIPT)]
    state = str(root / STATE)

    def line(*parts):
        argv = [*runner, *parts]
        if os.name == "nt":
            return "& " + " ".join("'" + a.replace("'", "''") + "'" for a in argv)
        return shlex.join(argv)

    def guided(*parts):
        return line("setup", "--directory", str(root), *parts)

    live = ["--allow-live"] if any(s["input"] == "cli" for s in cfg["sources"]) else []
    return {
        "resume": guided(),
        "test": guided("--test"),
        "pilot": guided("--pilot", *live),
        "recurring": line(
            "watch" if cfg.get("alert_mode") == "proactive" else "run",
            "--config",
            str(root / POLICY),
            "--state-dir",
            state,
            "--require-existing",
            *live,
            "--html",
            str(root / "review.html"),
        ),
        "health": line("health", "--state-dir", state),
        "pending": line("pending", "--state-dir", state),
        "review": line("status", "--state-dir", state, "--format", "markdown"),
        "preview": line("deliver", "--state-dir", state, "--route", str(root / "route.json")),
    }


def alert_check(root, cfg, alerts, inspect):
    if not alerts:
        return {
            "status": "existing-route-unknown",
            "action": "Keep the existing delivery process. Verify its scope and receipts independently.",
        }
    mode = alerts["mode"]
    if mode == "local":
        return {
            "status": "local-only",
            "action": "Open the local pending queue after each run. No one will be paged automatically.",
        }
    if mode != "https":
        return {
            "status": "host-required",
            "action": "Bind this service alias in a separately approved host connector. Verify scopes, alert-ID deduplication and a matching receipt before relying on it.",
        }
    action = "Copy route.template.json to route.json privately. Set the approved non-email intake endpoint and authorized scopes, then repeat the local test."
    if not inspect:
        return {
            "status": "route-unchecked",
            "action": "Run setup --test to validate the private route without contacting it.",
        }
    path = root / "route.json"
    if not path.exists():
        return {"status": "route-missing", "action": action}
    try:
        require(path.is_file() and not path.is_symlink(), "invalid-route-file")
        route = load_route(path)
        require(
            route["monitor"] == cfg["monitor"] and route["route"] == alerts["destination"],
            "route-mismatch",
        )
        require(
            not route["host"].endswith((".invalid", ".test", ".example", ".localhost")),
            "example-endpoint",
        )
        wanted = set(cfg["scopes"]) | {"monitor"}
        selected = set(route["scopes"])
        require(selected <= wanted, "unexpected-route-scope")
        return {
            "status": "partial-route" if wanted - selected else "route-format-checked",
            "unrouted_scopes": sorted(wanted - selected),
            "action": "Keep unrouted alerts local. Preview pending alerts after the pilot. Confirm the reviewed destination and receipt separately.",
            "destination_contacted": False,
        }
    except (Invalid, OSError, ValueError, TypeError):
        return {"status": "route-invalid", "action": action}


def guide(root, cfg, alerts):
    info = describe(cfg, alerts)
    cmds = commands(root, cfg)
    instruction = alert_check(root, cfg, alerts, True)["action"]
    if alerts["mode"] == "https":
        instruction += " Check the monitor, scope list and destination against the approval. Keep credentials separate."
    title = info["alerts_label"] + (
        " / " + alerts["destination"] if "destination" in alerts else ""
    )
    contents = [
        "# Finish setting up " + cfg["monitor"],
        "",
        "This plan reflects the initial settings. Resume setup to see current checks after policy edits. The practice incident stayed in a temporary workspace. No external test, delivery or scheduling took place.",
        "",
        "## 1. Connect the selected inputs",
        "",
        f"Confirm the owner, authorization boundary, environment and critical assets in `policy.json`. Check all required feeds. Use separate workspaces for independent customers and permissions. The first event window needs {cfg['initial_minutes']} minutes of history.",
        "",
    ]
    for item in info["feeds"]:
        target = item.get("path") or item.get("binary")
        contents.append(f"- **{item['id']}** uses `{target}`. {item['instruction']}")
    if any(s["input"] == "file" for s in cfg["sources"]):
        contents.extend(
            [
                "",
                "Use the incomplete examples in `examples/` only as format references. Have a trusted exporter write each file atomically into `exports/` with its exact source ID, actual UTC from and through times, and records. Set complete to true only after all pages and partitions have arrived. A quiet window still needs a verified envelope. Never put practice data into production feeds.",
            ]
        )
    if info["has_cli"]:
        contents.extend(
            [
                "",
                "Use the trusted local vendor CLI and a scoped read-only identity. Authenticate outside this skill. No login, key or token belongs in the setup answers. Confirm every selector in the policy, including tenant-wide reads where applicable.",
            ]
        )
    contents.extend(
        [
            "",
            "## 2. Check locally",
            "",
            "Run the test below. Fix one reported blocker at a time and repeat until input checks pass. The second command resumes the guide. Local checks cannot prove cloud visibility.",
            "",
            "```",
            cmds["test"],
            cmds["resume"],
            "```",
            "",
            "## 3. Run one supervised window",
            "",
            "Use this command once only with permission for the configured inputs. It writes real local state and a private review. The live flag, when present, permits every configured provider read. Escalate urgent cases and coverage gaps even on a partial result.",
            "",
            "```",
            cmds["pilot"],
            "```",
            "",
            "## 4. Verify alerts",
            "",
            f"Planned destination — **{title}**. {instruction}",
            "Review pending items, including holds. For any separately authorized non-email connector, compare a controlled test ID with a verified receipt in the approved system. Keep unconfirmed items pending. Do not trigger email.",
            "",
            "```",
            cmds["pending"],
            *([cmds["preview"]] if alerts["mode"] == "https" else []),
            "```",
            "",
            "## 5. Verify the host schedule",
            "",
            f"After a successful pilot, have an authorized host invoke the first command {info['cadence']}. Use a single writer, capture the result and check the second command independently. Both require the existing ledger. Check two successive collection times and the heartbeat deadline before claiming the schedule works.",
            "",
            "```",
            cmds["recurring"],
            cmds["health"],
            "```",
            "",
            "In proactive mode, the recurring watch queues P3 cases and flagged activity as well as urgent cases. Session holds are off. A new alert is not a receipt.",
            "",
            "Code 0 on a pilot or standard run can include critical incidents. Read the report on code 2 as well. Investigate any missing run, missing report or code 3 independently. Keep immediate provider notifications active because polling has a delay. A local queue cannot page anyone.",
            "",
        ]
    )
    return "\n".join(contents)


def write_json(path, data):
    # Leave an existing file alone and remove a new partial write on failure.
    handle = path.open("x", encoding="utf-8")
    try:
        with handle:
            if os.name == "posix":
                os.fchmod(handle.fileno(), 0o600)
            json.dump(data, handle, indent=2, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def publish(root, cfg, alerts, now):
    # Exclusive creation prevents two simultaneous first runs from replacing each other.
    require(not root.exists() and not root.is_symlink(), "setup-target-exists")
    practice = exercise(cfg, alerts, now)
    try:
        root.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        raise Invalid("setup-target-exists") from None
    created = []

    def make(name, body):
        path = root / name
        write_json(path, body)
        created.append(path)

    try:
        for part in ("exports", "examples"):
            (root / part).mkdir(mode=0o700)
            created.append(root / part)
        for src in cfg["sources"]:
            if src["input"] == "file":
                sid = src["id"]
                make(
                    "examples/" + sid + ".json",
                    {
                        "source": sid,
                        "from": "ACTUAL_UTC_START",
                        "through": "ACTUAL_UTC_END",
                        "complete": False,
                        "records": [example(src["kind"], "ACTUAL_UTC_EVENT_TIME")],
                    },
                )
        if alerts["mode"] == "https":
            make(
                "route.template.json",
                {
                    "version": 1,
                    "monitor": cfg["monitor"],
                    "purpose": "non-email-incident-intake",
                    "route": alerts["destination"],
                    "scopes": [*cfg["scopes"], "monitor"],
                    "endpoint": "https://intake.example.invalid/v1/alerts",
                },
            )
        with (root / "next-steps.md").open("x", encoding="utf-8") as handle:
            created.append(root / "next-steps.md")
            handle.write(guide(root, cfg, alerts))
        if os.name == "posix":
            (root / "next-steps.md").chmod(0o600)
        make(
            PROFILE,
            {
                "version": 1,
                "monitor": cfg["monitor"],
                "alerts": alerts,
                "policy_fingerprint": signature(cfg),
                "checked_at": utc(now),
            },
        )
        # Publish policy last. An incomplete setup is never treated as ready to start.
        make(POLICY, cfg)
    except BaseException:
        for path in reversed([root, *created]):
            try:
                path.rmdir() if path.is_dir() else path.unlink()
            except OSError:
                pass
        raise
    return practice


def run_evidence(saved, cfg):
    # Adjacent attempts can be manual retries or partial. Never certify the scheduler
    # from their spacing, or a particular destination from ledger-wide receipt counts.
    previous = saved.get("previous_run")
    elapsed = int(stamp(saved["as_of"]) - stamp(previous)) if previous else None
    goal = cfg["interval_minutes"] * 60
    return {
        "previous_collection": previous,
        "latest_collection": saved["as_of"],
        "target_seconds": goal,
        "observed_seconds": elapsed,
        "difference_seconds": elapsed - goal if elapsed is not None else None,
        "policy_interval_changed": saved.get("interval_minutes") != cfg["interval_minutes"],
        "receipts_on_file": saved["delivery_status"]["receipts_retained"],
        "scheduler_verified": False,
        "destination_verified": False,
        "interpretation": "Two run times can include retries or manual checks. Compare the host log and match alert IDs to receipts at the intended destination.",
    }


def progress(root, cfg, now):
    ledger = root / STATE / "monitor.sqlite3"
    if not ledger.exists():
        if (
            (root / RESERVED).exists()
            or (root / STATE).exists()
            or (root / "review.html").exists()
            or ledger.is_symlink()
        ):
            return {"status": "recover-state"}
        return {"status": "not-started"}
    db = connect(root / STATE, create=False, readonly=True)
    try:
        saved = snapshot(db, now)
        require(saved["monitor"] == cfg["monitor"], "setup-profile-mismatch")
        ids = {c["id"] for c in saved["cases"]}
        rows = [c for c in saved["cases"] if c.get("related_to") not in ids]
        highlights = [
            {k: r[k] for k in ("id", "scope", "asset", "state", "priority", "title")}
            | {"verify_now": r["advice"]["verify_now"]}
            for r in rows[:5]
        ]
        review = root / "review.html"
        available = False
        if review.is_file() and not review.is_symlink():
            with review.open("rb") as f:
                available = f.readline(200) == (marker(saved) + "\n").encode("ascii")
        return {
            "status": "collected",
            "health": saved["health"],
            "evidence": run_evidence(saved, cfg),
            "open_cases": len(rows),
            "review_counts": saved["review_counts"],
            "highlights": highlights,
            "review_file": str(review) if available else None,
            "coverage": [
                {k: s.get(k) for k in ("id", "rows", "checkpoint", "gaps")}
                for s in saved["coverage"]
            ],
        }
    finally:
        db.close()


def first_blocker(data):
    issues = data.get("preflight", {}).get("blockers", [])
    if issues:
        issue = issues[0]
        row = next((s for s in data["plan"]["feeds"] if s["id"] == issue.get("source")), {})
        src = (
            row.get("path")
            or row.get("binary")
            or issue.get("source")
            or issue.get("scope", "monitor")
        )
        if issue["code"] == "file-unavailable":
            known = any(
                s["id"] == row.get("id") and s.get("checkpoint")
                for s in data["pilot"].get("coverage", [])
            )
            if known:
                return f"{src} — A previously checked export is unavailable. Check its producer and recover the missing interval."
            if data.get("guide") and row.get("kind"):
                return f"Use examples/{row['id']}.json as a format reference. Supply a complete authorized export at {src} and repeat the local test."
        return (
            f"{src} — "
            + issue.get("action", "Review the missing feed or policy setting.")
            + " Then repeat the local test."
        )
    return None


def route_problem(data):
    return data["alert_check"]["status"] in ("route-missing", "route-invalid", "partial-route")


def next_action(data):
    pilot = data["pilot"]
    if pilot["status"] == "recover-state":
        return (
            "recover-state",
            "Existing run artifacts were found without a usable ledger. Recover the original state before another window.",
        )
    if pilot["status"] == "collected":
        h = pilot["health"]
        if h["pending"] or h["status"] != "current":
            return (
                "review",
                "Review the saved findings, health warnings and pending alerts now. Keep authorized monitoring active during investigation.",
            )
    if data["existing_policy_only"]:
        return (
            "existing-policy",
            "Keep the current policy and original state path. Check local inputs and use the existing run procedure.",
        )
    if pilot["status"] == "collected" and pilot["evidence"]["policy_interval_changed"]:
        return (
            "check-cadence",
            "The planned interval changed since the last run. Reconcile it with the host before relying on the heartbeat.",
        )
    if first_blocker(data):
        return "connect-inputs", first_blocker(data)
    if pilot["status"] == "collected":
        if data.get("preflight") and route_problem(data):
            return "check-route", data["alert_check"]["action"]
        note = "Review the open cases against approved changes. " if pilot["open_cases"] else ""
        return (
            "verify-host",
            note
            + "Check two successive run times, health and the chosen alert path. Scheduling and external delivery remain unverified.",
        )
    if "preflight" not in data:
        return (
            "check-inputs",
            "Connect the listed inputs and run the local test. Use the private next-steps.md for commands.",
        )
    if data["plan"]["has_cli"]:
        return (
            "pilot",
            "Review selectors and obtain read authorization for all configured CLI sources before one supervised window.",
        )
    return (
        "pilot",
        "Confirm authorized files, owner and coverage. Run one supervised window to create the private ledger.",
    )


def summary(root, now, check=False, saved_test=None):
    base = {
        "release": RELEASE,
        "directory": str(root),
        "scheduled_by_setup": False,
        "sent_by_setup": 0,
    }
    if not root.exists():
        require(not check, "setup-required")
        return {
            **base,
            "stage": "first-use",
            "configured": False,
            "questions": QUESTIONS,
            "next": QUESTIONS[0]["ask"],
        }, 0
    cfg, alerts, checked = read_workspace(root)
    data = {
        **base,
        "configured": True,
        "existing_policy_only": alerts is None,
        "plan": describe(cfg, alerts),
        "pilot": progress(root, cfg, now),
        "initial_practice_for_current_policy": checked,
        "alert_check": alert_check(root, cfg, alerts, check),
    }
    if alerts and (root / "next-steps.md").is_file() and not (root / "next-steps.md").is_symlink():
        data["guide"] = str(root / "next-steps.md")
    if check:
        data["practice"] = saved_test if saved_test else exercise(cfg, alerts, now)
        data["preflight"] = doctor(cfg, root, now)
    data["stage"], data["next"] = next_action(data)
    steps = commands(root, cfg)
    cmd_keys = ["resume", "test"]
    if data["stage"] == "pilot":
        cmd_keys.append("pilot")
    if data["pilot"]["status"] == "collected":
        cmd_keys += ["review", "pending", "health"]
        if alerts and alerts["mode"] == "https":
            cmd_keys.append("preview")
        if data["stage"] == "verify-host" or (
            data["stage"] == "review"
            and bool(alerts)
            and not first_blocker(data)
            and not data["pilot"]["evidence"]["policy_interval_changed"]
        ):
            cmd_keys.append("recurring")
    data["commands"] = {k: steps[k] for k in cmd_keys}
    attention = data["stage"] in ("recover-state", "review", "check-cadence") or (
        check and (bool(data["preflight"]["blockers"]) or route_problem(data))
    )
    return data, 2 if attention else 0


def reserve_pilot(root, now, live):
    cfg, alerts, _ = read_workspace(root)
    require(alerts, "use-existing-workspace")
    require(not any(s["input"] == "cli" for s in cfg["sources"]) or live, "live-access-disabled")
    require(progress(root, cfg, now)["status"] == "not-started", "pilot-already-started")
    require(
        not (root / RESERVED).is_symlink()
        and not (root / STATE).is_symlink()
        and not (root / "review.html").is_symlink(),
        "invalid-workspace",
    )
    require(not doctor(cfg, root, now)["blockers"], "setup-inputs-incomplete")
    exercise(cfg, alerts, now)
    try:
        write_json(
            root / RESERVED, {"version": 1, "monitor": cfg["monitor"], "reserved_at": utc(now)}
        )
        (root / STATE).mkdir(mode=0o700)
    except FileExistsError:
        raise Invalid("pilot-already-started") from None
    return cfg
