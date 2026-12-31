#!/usr/bin/env python3
"""Copy the bundled skill to an explicitly chosen host skills directory. No upgrades."""

import argparse
import hashlib
import os
import shutil
import tempfile
from pathlib import Path

NAME = "monitor-infra-security"
SOURCE = Path(__file__).resolve().parents[1] / "skills" / NAME


def tracked_files():
    assets = []
    for p in sorted(SOURCE.rglob("*")):
        if p.is_symlink():
            raise SystemExit("Refusing a linked source")
        if not p.is_file() or "__pycache__" in p.parts or p.name == ".DS_Store":
            continue
        rel = p.relative_to(SOURCE)
        if not (
            str(rel) in ("LICENSE", "SKILL.md")
            or rel.parts[0] in ("assets", "agents", "scripts", "references")
            and rel.suffix in (".json", ".md", ".py", ".html", ".yaml")
        ):
            raise SystemExit("Unexpected file in the source skill. Use a clean extraction.")
        assets.append(rel)
    if not all(Path(p) in assets for p in ("SKILL.md", "LICENSE", "scripts/monitor.py")):
        raise SystemExit("Incomplete skill")
    expected = Path(__file__).with_name("skill-files.txt").read_text(encoding="utf-8").splitlines()
    if sorted(p.as_posix() for p in assets) != sorted(expected):
        raise SystemExit("The skill file list changed. Review it before packaging or installing.")
    return sorted(assets, key=lambda p: p.as_posix())


def digest(path):
    return hashlib.sha256(path.read_bytes()).digest()


def install(base, apply):
    base = base.expanduser().absolute()
    dest = base / NAME
    files = tracked_files()
    if not base.is_dir() or base.is_symlink():
        raise SystemExit("Choose an existing trusted skills directory.")
    if dest.exists() or dest.is_symlink():
        raise SystemExit("Target already exists. This installer never upgrades or merges.")
    if SOURCE.resolve() in base.resolve().parents or base.resolve() == SOURCE.resolve():
        raise SystemExit("Choose a directory outside the source skill.")
    if not apply:
        print(f"Preview only. Copy {len(files)} files into {dest}")
        return
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=base, prefix=".install-") as tmp:
        prepared = Path(tmp) / NAME
        for rel in files:
            target = prepared / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SOURCE / rel, target)
            if digest(SOURCE / rel) != digest(target):
                raise SystemExit("Copy verification failed")
        # Reserve a new directory atomically. Never replace a concurrent installation.
        dest.mkdir(mode=0o700)
        try:
            for item in sorted(prepared.iterdir(), key=lambda p: p.name == "SKILL.md"):
                item.rename(dest / item.name)
        except OSError as error:
            raise SystemExit(
                "Copy incomplete. Inspect the reserved directory before retrying."
            ) from error
    print(
        f"Copied and checked {len(files)} files. Open a fresh host session to discover the skill."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--into", type=Path, required=True, help="Existing host skills directory")
    parser.add_argument("--apply", action="store_true", help="Perform the reviewed local copy")
    opts = parser.parse_args()
    install(opts.into, opts.apply)
