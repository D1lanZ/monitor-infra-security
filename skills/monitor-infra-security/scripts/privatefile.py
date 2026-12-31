"""Write generated data to private files in a trusted directory, without clobbering other files."""

import os
import stat
import tempfile
from pathlib import Path

from policy import Invalid, require


def target_state(dest, check_existing):
    try:
        info = dest.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unsafe-review-target")
    if os.name == "posix":
        require(info.st_uid == os.geteuid(), "unsafe-review-target")
    check_existing(dest)
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)


def publish(dest, contents, check_existing):
    """Write a complete new file or replace a verified generated file in a dedicated directory."""
    dest = Path(dest)
    original = target_state(dest, check_existing)
    fd, tmp = tempfile.mkstemp(prefix=".security-review-", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(contents.encode("utf-8"))
            file.flush()
            os.fsync(file.fileno())
        require(original == target_state(dest, check_existing), "review-target-changed")
        if original is None:
            try:
                os.link(tmp, dest)
            except FileExistsError:
                raise Invalid("review-target-changed") from None
        else:
            os.replace(tmp, dest)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
