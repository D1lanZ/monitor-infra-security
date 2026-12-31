#!/usr/bin/env python3
"""Run a single monitoring window or manage its local delivery ledger."""

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

from dashboard import render, write_report
from delivery import control, deliver
from drills import SCENARIOS, simulate
from engine import cycle, snapshot
from intelligence import refresh
from ledger import (
    backup,
    connect,
    history,
    mark_delivered,
    outbox,
    queue_state,
    resolve,
    review,
    setting,
)
from operations import ACTIONS, doctor, health, initialize
from policy import (
    RELEASE,
    Invalid,
    dump,
    key,
    load_config,
    require,
    slug,
    string,
)
from report import markdown


def cli():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", action="version", version="monitor-infra-security " + RELEASE)
    sub = parser.add_subparsers(dest="action", required=True)
    for name, helptext in (
        (
            "setup",
            "Start or resume guided setup. With no terminal, show the questions or saved progress.",
        ),
        ("preview", "Review one export locally, or try a two-event sample. No setup or network."),
        ("demo", "Run a synthetic, in-memory drill without credentials"),
        ("init", "Create a private export workspace without overwriting existing files"),
        ("doctor", "Check local feed records, inventory and CLI availability without cloud access"),
        (
            "refresh-kev",
            "Refresh a private CISA KEV cache from a fixed public feed with explicit approval",
        ),
        ("check", "Validate trusted configuration without connecting"),
        ("run", "Run one window and queue local alerts"),
        (
            "watch",
            "Check one window proactively, with optional preapproved notification and application-session response",
        ),
        ("status", "Show saved coverage, open cases and outstanding alerts without polling"),
        ("health", "Check freshness, runner heartbeat and overdue delivery"),
        ("review", "Record an operator review stage and ticket, without suppressing alerts"),
        ("history", "Inspect the timeline of a case"),
        ("backup", "Create a verified private copy of the ledger in a new directory"),
        (
            "deliver",
            "Preview a scoped non-email incident route. Delivery requires explicit authorization and confirmation",
        ),
        ("reset-delivery", "Record a reviewed retry reset for one pending alert"),
        (
            "retire",
            "Retire a reviewed pending alert after resolution or a newer confirmed delivery",
        ),
        ("pending", "List queued alerts lacking a delivery receipt"),
        ("ack", "Record a verified host receipt for one alert"),
        ("resolve", "Record an operator-reviewed case resolution"),
        ("guard", "Manage optional, single-use application session holds"),
        ("reference", "Hash a provider event ID read from stdin for local lookup"),
    ):
        p = sub.add_parser(name, help=helptext, description=helptext, allow_abbrev=False)
        if name == "guard":
            from session_guard import options as guard_options

            guard_options(p)
        if name == "setup":
            from wizard import options

            options(p)
        if name == "preview":
            from preview import options as preview_options

            preview_options(p)
        if name == "refresh-kev":
            p.add_argument(
                "--cache",
                type=Path,
                required=True,
                help="Dedicated generated JSON cache, outside the skill directory",
            )
            p.add_argument(
                "--allow-public-feed",
                action="store_true",
                help="Permit one HTTPS GET to the fixed CISA KEV mirror",
            )
        if name == "demo":
            p.add_argument(
                "--scenario",
                choices=SCENARIOS,
                default="incident",
                help="Choose a synthetic monitoring window",
            )
        if name in ("watch", "deliver"):
            p.add_argument("--route", type=Path, required=name == "deliver")
            p.add_argument("--limit", type=int, default=10)
            p.add_argument(
                "--send",
                action="store_true",
                help="Transmit eligible pending alerts to an explicitly authorized non-email receiver",
            )
            p.add_argument(
                "--confirm-route",
                help="Previously approved fingerprint for this exact route and monitor",
            )
        if name == "init":
            p.add_argument("--monitor", required=True)
            p.add_argument("--scope", required=True)
            p.add_argument("--owner", required=True)
            p.add_argument(
                "--environment", choices=("prod", "dev", "staging", "unknown"), default="unknown"
            )
            p.add_argument(
                "--source",
                action="append",
                metavar="ID=KIND",
                help="Repeat for each local export. Defaults to two normalized feeds.",
            )
        if name in ("init", "backup"):
            p.add_argument("--directory", required=True, type=Path)
        if name == "history":
            p.add_argument("--id", required=True)
            p.add_argument("--limit", type=int, default=100)
        if name == "review":
            p.add_argument(
                "--stage", choices=("investigating", "contained", "monitoring"), required=True
            )
        if name in ("check", "doctor", "run", "watch"):
            p.add_argument("--config", required=True, type=Path)
        if name not in ("setup", "check", "doctor", "init", "demo", "preview", "refresh-kev"):
            p.add_argument("--state-dir", type=Path, required=True)
        if name in ("demo", "run", "status", "watch"):
            p.add_argument(
                "--format",
                choices=("json", "markdown", "html"),
                default="markdown" if name == "demo" else "json",
            )
            p.add_argument(
                "--html",
                type=Path,
                metavar="FILE",
                help="Save a private, read-only HTML snapshot alongside normal output",
            )
        if name == "watch":
            p.add_argument(
                "--gate-dir",
                type=Path,
                help="Evaluate separately enrolled session approvals in this private local gate",
            )
        if name in ("run", "watch"):
            p.add_argument(
                "--require-existing",
                action="store_true",
                help="Refuse to silently recreate state if a recurring job loses its ledger",
            )
            p.add_argument(
                "--allow-live",
                action="store_true",
                help="Permit only the configured read-only CLI queries",
            )
        if name in ("ack", "review", "resolve", "reset-delivery", "retire"):
            p.add_argument("--id", required=True)
            p.add_argument("--receipt" if name == "ack" else "--review", required=True)
        if name == "reference":
            p.add_argument("--source", required=True)
    return parser.parse_args(sys.argv[1:] or ["setup"])


def dispatch(args):
    name = args.action
    now = int(time.time())
    if name == "preview":
        from preview import entry

        result, code = entry(args)
        return (result + "\n" if isinstance(result, str) else result), code
    if name == "setup":
        from wizard import entry

        return entry(args, now, dispatch)
    if name == "refresh-kev":
        return refresh(args.cache, args.allow_public_feed), 0
    if name == "guard":
        from session_guard import execute

        return execute(args)
    if name == "deliver":
        return deliver(args.state_dir, args.route, args.confirm_route, args.send, args.limit)
    if name == "init":
        return initialize(
            args.directory, args.monitor, args.scope, args.owner, args.environment, args.source
        ), 0
    if name in ("check", "doctor", "run", "watch"):
        path = args.config.resolve()
        cfg = getattr(args, "checked_config", None) or load_config(path)
        if name == "watch":
            cfg["alert_mode"] = "proactive"
        if name == "doctor":
            data = doctor(cfg, path.parent, now)
            return data, 2 if data["blockers"] else 0
        if name == "check":
            return {
                "valid": True,
                "monitor": cfg["monitor"],
                "scopes": list(cfg["scopes"]),
                "sources": [
                    {"id": s["id"], "kind": s["kind"], "input": s["input"]} for s in cfg["sources"]
                ],
                "provider_access_tested": False,
            }, 0
    readonly = name in ("health", "status", "pending", "reference", "history", "backup")
    create = name == "run" and not args.require_existing
    db = (
        None
        if name == "demo"
        else connect(getattr(args, "state_dir", None), create=create, readonly=readonly)
    )
    try:
        code = 0
        if name in ("demo", "run", "status", "watch"):
            scenarios = None
            if name == "demo":
                data, scenarios = simulate(args.scenario, bool(args.html or args.format == "html"))
            elif name == "status":
                data = snapshot(db, now)
            else:
                data = cycle(db, cfg, path.parent, now, live=args.allow_live)
            if data["coverage_status"] == "incomplete" or data["health"]["status"] != "current":
                code = 2
            # A reporting failure must never roll back incident and queue state.
            if db is not None:
                db.commit()
            if name == "watch":
                from watch import finish

                code = max(code, finish(data, cfg, args))
            if args.html or args.format == "html":
                page = None
                try:
                    page = render(data, scenarios)
                    if args.html:
                        write_report(args.html, data, page)
                except Exception as exc:
                    reason = str(exc) if isinstance(exc, Invalid) else "review-output-failed"
                    print(
                        dump(
                            {
                                "error": reason,
                                "status": "report-incomplete",
                                "action": "Inspect the returned findings and pending alerts. Check the private HTML path and template before retrying.",
                            }
                        ),
                        file=sys.stderr,
                    )
                    code = 2
                if args.format == "html" and page is not None:
                    data = page
            if args.format == "markdown":
                data = markdown(data)
        elif name == "health":
            data = health(db, now)
            code = 2 if data["status"] != "current" else 0
        elif name == "backup":
            data = backup(db, args.directory)
        elif name in ("retire", "reset-delivery"):
            data = control(db, args.id, args.review, now, name == "retire")
        elif name == "review":
            data = review(db, args.id, args.stage, args.review, now)
        elif name == "history":
            require(1 <= args.limit <= 1000, "invalid-history-limit")
            data = history(db, args.id, args.limit)
        elif name == "pending":
            items = outbox(db)
            data = {
                "monitor": setting(db, "monitor"),
                "pending": items,
                "delivery_details": queue_state(db, items, now),
            }
        elif name == "reference":
            salt = bytes.fromhex(setting(db, "salt"))
            sid = slug(args.source)
            native = string(sys.stdin.readline(4098).rstrip("\r\n"))
            data = {"source": sid, "ref": key(salt, "event", sid, native)}
        elif name == "ack":
            data = mark_delivered(db, args.id, args.receipt)
        else:
            data = resolve(db, args.id, args.review, now)
        if db is not None:
            db.commit()
        return data, code
    finally:
        if db is not None:
            db.close()


def main():
    os.umask(0o077)
    args = cli()
    try:
        payload, code = dispatch(args)
        print(
            payload if isinstance(payload, str) else json.dumps(payload, indent=2, allow_nan=False),
            end="" if isinstance(payload, str) else "\n",
        )
        return code
    except Invalid as exc:
        error = str(exc)
    except sqlite3.OperationalError as exc:
        error = "ledger-busy" if "locked" in str(exc).lower() else "ledger-unavailable"
    except sqlite3.DatabaseError:
        error = "invalid-ledger"
    except OSError:
        error = "local-io-error"
    except Exception:
        # Unexpected failure must be visible to the host without returning private input or CLI output.
        error = "monitor-failed"
    print(
        dump(
            {
                "error": error,
                "status": "failed",
                "action": ACTIONS.get(
                    error, "Check the host and last successful window. Do not assume coverage."
                ),
            }
        ),
        file=sys.stderr,
    )
    return 3


if __name__ == "__main__":
    sys.exit(main())
