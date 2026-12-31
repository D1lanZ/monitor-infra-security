#!/usr/bin/env python3
"""Run this checkout's portable skill from the repository root."""

import runpy
import sys
from pathlib import Path

if __name__ == "__main__":
    scripts = Path(__file__).resolve().parent / "skills" / "monitor-infra-security" / "scripts"
    sys.path.insert(0, str(scripts))
    runpy.run_path(str(scripts / "monitor.py"), run_name="__main__")
