"""Read CISA KEV locally. A separate, explicit refresh reads one fixed public source."""

import http.client
import re
import ssl
import time
from pathlib import Path

from policy import (
    CVE,
    DAY,
    Invalid,
    dump,
    parse,
    read_text,
    require,
    stamp,
    string,
    utc,
)
from privatefile import publish

HOST = "raw.githubusercontent.com"
PATH = "/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
SOURCE = "https://" + HOST + PATH
CACHE = "monitor-infra-security/kev-1"
SIZE = 16 * 1024 * 1024


def ids_in(data):
    require(
        isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list), "invalid-catalog"
    )
    entries = data["vulnerabilities"]
    require(
        type(data.get("count")) is int and 0 < len(entries) == data["count"] <= 100000,
        "invalid-catalog-count",
    )
    require(all(isinstance(v, dict) for v in entries), "invalid-catalog-entry")
    ids = {string(v.get("cveID"), CVE, "invalid-catalog-entry") for v in entries}
    require(len(ids) == len(entries), "duplicate-catalog-entry")
    return ids


def metadata(data):
    require(
        isinstance(data, dict) and data.get("format") == CACHE and data.get("source") == SOURCE,
        "unrelated-catalog-target",
    )
    ids = ids_in(data)
    checked = stamp(data.get("checked_at"))
    released = stamp(data.get("dateReleased"))
    require(released <= checked + 60, "future-catalog-release")
    version = string(
        data.get("catalogVersion"), re.compile(r"[0-9][0-9.]{4,30}"), "invalid-catalog-version"
    )
    return ids, checked, released, version


def read_catalog(cfg, root, now):
    if "kev" not in cfg:
        return set(), "not-configured", {}
    try:
        meta = cfg["kev"]
        data = parse(read_text(root / meta["path"], SIZE))
        info = {}
        if "checked_at" in meta:
            ids = ids_in(data)
            checked = stamp(meta["checked_at"])
            if "format" in data:
                ids, verified, _, _ = metadata(data)
                require(checked <= verified, "invalid-retrieval-time")
        else:
            ids, checked, released, version = metadata(data)
            info.update(version=version, released=utc(released))
        age = now - checked
        require(age >= 0, "catalog-clock-skew")
        info.update(checked_at=utc(checked), entries=len(ids))
        return ids, "stale-positive-matches-only" if age > 2 * DAY else "loaded", info
    except (OSError, TypeError, KeyError, ValueError, AttributeError):
        return set(), "unavailable", {}


def fetch():
    conn = None
    try:
        conn = http.client.HTTPSConnection(HOST, timeout=12, context=ssl.create_default_context())
        conn.request(
            "GET", PATH, headers={"Accept": "application/json, text/plain", "Connection": "close"}
        )
        response = conn.getresponse()
        require(response.status == 200, "catalog-source-unavailable")
        body = response.read(SIZE + 1)
        require(len(body) <= SIZE, "catalog-size-limit")
        return parse(body)
    except (OSError, http.client.HTTPException):
        raise Invalid("catalog-source-unavailable") from None
    finally:
        if conn is not None:
            conn.close()


def refresh(cache, allow_public_feed):
    require(allow_public_feed, "public-feed-disabled")
    dest = Path(cache)
    require(dest.suffix.lower() == ".json" and dest.parent.is_dir(), "invalid-catalog-path")
    raw = fetch()
    checked = int(time.time())
    ids = ids_in(raw)
    output = {
        "format": CACHE,
        "source": SOURCE,
        "checked_at": utc(checked),
        "catalogVersion": raw.get("catalogVersion"),
        "dateReleased": raw.get("dateReleased"),
        "count": len(ids),
        "vulnerabilities": [{"cveID": v} for v in sorted(ids)],
    }
    _, _, released, version = metadata(output)

    def verify_existing(path):
        _, last, previous, _ = metadata(parse(read_text(path, SIZE)))
        require(checked >= last and released >= previous, "catalog-regressed")

    publish(dest, dump(output) + "\n", verify_existing)
    return {
        "status": "refreshed",
        "source": SOURCE,
        "checked_at": utc(checked),
        "released": utc(released),
        "version": version,
        "entries": len(ids),
        "private_inputs_used": False,
    }
