"""Reproducible file-only drills. All events, reviews and receipts are synthetic."""

from pathlib import Path

from engine import cycle
from ledger import connect, mark_delivered, review
from policy import load_config, require, stamp

ASSETS = Path(__file__).resolve().parents[1] / "assets"
SCENARIOS = ("incident", "drift", "recovery", "session", "treasury")


def simulate(name, all_drills=False):
    require(name in SCENARIOS, "invalid-drill")
    examples = {}
    now = stamp("2026-12-01T12:00:00Z")

    def run(db, cfg, root, at, stage):
        require(all(s["input"] == "file" for s in cfg["sources"]), "invalid-demo")
        for s in cfg["sources"]:
            p = (root / s["path"]).resolve()
            require(root.resolve() in p.parents, "invalid-demo")
        require("kev" not in cfg, "invalid-demo")
        result = cycle(db, cfg, root, at, demo=True)
        result["scenario"] = stage
        examples[stage] = result

    if name == "incident" or all_drills:
        db = connect()
        try:
            run(db, load_config(ASSETS / "demo" / "config.json"), ASSETS / "demo", now, "incident")
        finally:
            db.close()
    if name in ("drift", "recovery") or all_drills:
        db = connect()
        try:
            cfg = load_config(ASSETS / "inventory.example.json")
            cfg["monitor"] = "simulation"
            run(db, cfg, ASSETS / "demo" / "drift", now, "drift")
            if name == "recovery" or all_drills:
                for i, alert in enumerate(examples["drift"]["pending"]):
                    mark_delivered(db, alert["id"], "DRILL-" + str(i + 1), now + 60)
                    review(db, alert["case_id"], "investigating", "DRILL-28", now + 120)
                run(db, cfg, ASSETS / "demo" / "recovery", now + 300, "recovery")
        finally:
            db.close()
    for label in ("treasury", "session"):
        if name == label or all_drills:
            root = ASSETS / "demo" / label
            db = connect()
            try:
                run(db, load_config(root / "config.json"), root, now, label)
            finally:
                db.close()
    return examples[name], {k: v for k, v in examples.items() if k != name}
