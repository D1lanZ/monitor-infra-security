#!/usr/bin/env python3
"""Build the standalone, offline reviewer. Include only the modules needed to triage one file."""

import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from install import SOURCE, tracked_files

MODULES = ("adapters", "policy", "preview", "response", "signals", "triage")
MAIN = b"from preview import main\n\nraise SystemExit(main())\n"


def build(target):
    if SOURCE.resolve() in target.resolve().parents:
        raise SystemExit("Choose a destination outside the skill.")
    tracked_files()
    files = {m + ".py": (SOURCE / "scripts" / (m + ".py")).read_bytes() for m in MODULES}
    files.update({"LICENSE": (SOURCE / "LICENSE").read_bytes(), "__main__.py": MAIN})
    with ZipFile(target, "x") as archive:
        for name, content in sorted(files.items()):
            item = ZipInfo(name, date_time=(2026, 12, 31, 0, 0, 0))
            item.compress_type = ZIP_DEFLATED
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            archive.writestr(item, content)
    with ZipFile(target) as archive:
        if archive.testzip() or {n: archive.read(n) for n in archive.namelist()} != files:
            raise SystemExit("Review archive failed verification")
    print(hashlib.sha256(target.read_bytes()).hexdigest() + "  " + target.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
