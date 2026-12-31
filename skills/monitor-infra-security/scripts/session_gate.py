"""Copyable, read-only server integration. Never accepts a cookie, token or request header.

Call held() after normal authentication using only server-owned session attributes.
A False result adds no restriction. It never grants permission. Handle GateUnavailable
as an incident under the application's approved failure policy.
"""

import hashlib
import json
import os
import re
import sqlite3
import stat
import time
from pathlib import Path

ALIAS = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")
SESSION = re.compile(r"sess-[a-f0-9]{32}")
FILE = "session-gate.sqlite3"
SCHEMA = "infra-session-v1"
STANDARD = "standard-human"
EXEMPT = {"emergency", "privileged", "service", "workload", "shared", "recovery"}


class GateUnavailable(RuntimeError):
    """An indeterminate decision. Do not silently substitute an authorization."""


def target_id(monitor, scope, realm, actor, resource, session_ref):
    parts = [monitor, scope, realm, actor, resource]
    if not all(isinstance(x, str) and ALIAS.fullmatch(x) for x in parts):
        raise GateUnavailable("unverified-session-context")
    if not isinstance(session_ref, str) or not SESSION.fullmatch(session_ref):
        raise GateUnavailable("unverified-session-context")
    data = json.dumps([SCHEMA, *parts, session_ref], separators=(",", ":")).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def private_store(directory):
    """The application and supervisor must see the same private, local POSIX store."""
    path = Path(directory)
    file = path / FILE
    if os.name != "posix":
        raise GateUnavailable("unsupported-gate-platform")
    for entry, folder in ((path, True), (file, False)):
        st = entry.lstat()
        good = stat.S_ISDIR(st.st_mode) if folder else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        if not good or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise GateUnavailable("gate-permissions")
    return file.resolve()


def held(directory, *, monitor, scope, realm, actor, resource, session_ref, session_class):
    """Return True only during the approved interval for this exact authenticated session."""
    if isinstance(session_class, str) and session_class in EXEMPT:
        return False
    if session_class != STANDARD:
        raise GateUnavailable("unverified-session-class")
    target = target_id(monitor, scope, realm, actor, resource, session_ref)
    try:
        file = private_store(directory)
        db = sqlite3.connect(
            file.as_uri() + "?mode=ro", uri=True, timeout=0.15, isolation_level=None
        )
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            if db.execute("SELECT version,monitor FROM metadata").fetchall() != [(SCHEMA, monitor)]:
                raise GateUnavailable("gate-monitor-mismatch")
            row = db.execute(
                "SELECT activated,expires,valid_until,issued,valid_from FROM grants "
                "WHERE target=? AND activated IS NOT NULL AND released IS NULL",
                (target,),
            ).fetchone()
        finally:
            db.close()
        if row is None:
            return False
        start, end, until, issued, approved_from = row
        if not (
            max(issued, approved_from) <= start < end <= until
            and end - start <= 300
            and 0 < until - approved_from <= 3600
        ):
            raise GateUnavailable("invalid-hold-interval")
        now = time.time()
        if now < start:
            raise GateUnavailable("gate-clock-uncertain")
        return now < end
    except (sqlite3.Error, OSError, TypeError, ValueError):
        raise GateUnavailable("gate-unavailable") from None


class SessionHoldMiddleware:
    """Optional WSGI layer after authentication. The application owns both callbacks.

    context(environ) returns server-authenticated keyword arguments for held(), or
    None for an unauthenticated request that still goes through ordinary checks.
    on_unavailable(environ,start_response) must implement the site's reviewed
    incident path. No header, URL or cookie is interpreted here.
    """

    def __init__(self, app, directory, *, context, on_unavailable):
        if not all(callable(x) for x in (app, context, on_unavailable)):
            raise TypeError("application and explicit callbacks required")
        self.app = app
        self.directory = directory
        self.context = context
        self.on_unavailable = on_unavailable

    def __call__(self, environ, start_response):
        try:
            subject = self.context(environ)
            if subject is not None and held(self.directory, **subject):
                body = b"Access temporarily restricted. Contact your support desk."
                start_response(
                    "403 Forbidden",
                    [
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("Cache-Control", "no-store"),
                        ("Content-Length", str(len(body))),
                    ],
                )
                return [body]
        except (GateUnavailable, TypeError, KeyError, ValueError):
            return self.on_unavailable(environ, start_response)
        return self.app(environ, start_response)
