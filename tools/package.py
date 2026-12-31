#!/usr/bin/env python3
"""Create a reproducible, source-only ZIP of the portable skill in a new file."""

import argparse
import hashlib
import zipfile
from pathlib import Path

from install import NAME, SOURCE, tracked_files


def build(target):
    members = tracked_files()
    if SOURCE.resolve() in target.resolve().parents:
        raise SystemExit("Choose an archive outside the skill directory")
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for rel in members:
            entry = zipfile.ZipInfo(NAME + "/" + rel.as_posix(), date_time=(2026, 12, 31, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 3
            entry.external_attr = (0o100755 if rel.name == "monitor.py" else 0o100644) << 16
            archive.writestr(entry, (SOURCE / rel).read_bytes())
    with zipfile.ZipFile(target) as archive:
        if archive.testzip() is not None or len(archive.namelist()) != len(members):
            raise SystemExit("Archive verification failed")
    print(hashlib.sha256(target.read_bytes()).hexdigest() + "  " + target.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
