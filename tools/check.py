#!/usr/bin/env python3
"""Exercise this checkout, the preview installer and a freshly packaged skill offline."""

import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from install import NAME, SOURCE, tracked_files
from package import build
from package_review import build as build_review

ROOT = SOURCE.parents[1]


def check(condition, message):
    if not condition:
        raise SystemExit(message)


def run(base, *args, code=0, workdir=None):
    cmd = [sys.executable, "-B", *map(str, args)]
    result = subprocess.run(
        cmd,
        capture_output=True,
        cwd=workdir or ROOT,
        timeout=120,
        env={
            **os.environ,
            "MONITOR_WORKSPACE": str(base / "empty-lab"),
            "PYTHONDONTWRITEBYTECODE": "1",
        },
    )
    if result.returncode != code:
        raise SystemExit("An offline check failed. " + result.stderr.decode(errors="replace")[:900])
    return result.stdout


def main():
    members = tracked_files()
    check(
        (SOURCE / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes(),
        "License files differ.",
    )
    print("Running the portable test suite...", flush=True)
    subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(SOURCE / "scripts"), "-q"],
        cwd=ROOT,
        check=True,
        timeout=300,
    )
    with tempfile.TemporaryDirectory(prefix="skill verification ") as directory:
        base = Path(directory)
        reviewer = base / "review.pyz"
        build_review(reviewer)
        sample = json.loads(run(base, "-I", reviewer, "--json", workdir=base))
        local = json.loads(run(base, ROOT / "monitor.py", "preview", "--json"))
        check(sample == local and sample["sample"], "Preview behavior differs between packages.")
        check(sample["cases"][0]["session_match"] == "identity-only", "Sample lost a boundary.")
        audit = ROOT / "examples" / "audit.json"
        branch = json.loads(
            run(base, "-I", reviewer, "github-audit", audit, "--json", code=2, workdir=base)
        )
        check(
            [(item["priority"], item["evidence"][0]["row"]) for item in branch["cases"]]
            == [("P2", 2), ("P4", 1)],
            "The documented branch example changed.",
        )
        example = SOURCE / "assets" / "demo" / "cloud.json"
        preview = json.loads(
            run(base, "-I", reviewer, "aws-cloudtrail", example, "--json", code=2, workdir=base)
        )
        check(
            not preview["sample"]
            and not preview["external_actions"]
            and not preview["coverage_verified"]
            and preview["cases"][0]["evidence"][0]["outcome"] == "failed",
            "Local file review changed the recorded outcome.",
        )
        archive = base / (NAME + ".zip")
        build(archive)
        with zipfile.ZipFile(archive) as z:
            check(
                all(
                    z.read(NAME + "/" + f.as_posix()) == (SOURCE / f).read_bytes() for f in members
                ),
                "Archive content mismatch.",
            )
            z.extractall(base)
        launcher = base / NAME / "scripts" / "monitor.py"
        start = json.loads(run(base, ROOT / "monitor.py", "setup", "--status"))
        check(
            start["stage"] == "first-use" and len(start["questions"]) == 3, "First-run flow failed."
        )
        check(not (base / "empty-lab").exists(), "Preview created a workspace.")
        for scenario, expected in (
            ("incident", 2),
            ("drift", 3),
            ("recovery", 0),
            ("treasury", 4),
            ("session", 3),
        ):
            raw = run(
                base,
                launcher,
                "demo",
                "--scenario",
                scenario,
                "--format",
                "json",
                workdir=base,
                code=2 if scenario == "drift" else 0,
            )
            report = json.loads(raw)
            check(
                report["demo"]
                and report["external_actions"] == 0
                and len(report["pending"]) == expected,
                scenario,
            )
        head = run(base, launcher, "demo", "--format", "html", workdir=base)
        check(b"connect-src 'none'" in head and b"@@REPORT@@" not in head, "Invalid demo.")
        host = base / "host"
        host.mkdir()
        new = host / NAME
        install = [ROOT / "tools" / "install.py", "--into", host]
        run(base, *install)
        check(not new.exists(), "Installer wrote during preview.")
        run(base, *install, "--apply")
        run(base, *install, "--apply", code=1)
        check(
            all((new / f).read_bytes() == (SOURCE / f).read_bytes() for f in members),
            "Install mismatch.",
        )
    print(
        f"Verified {len(members)} skill files, five drills, first use and isolated install. No live checks."
    )


if __name__ == "__main__":
    main()
