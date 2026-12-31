"""Bounded, read-only provider queries and local export ingestion. No shell commands from input."""

import os
import re
import subprocess
import threading
import time
from urllib.parse import urlencode, urlsplit

from policy import (
    MAX_BYTES,
    Invalid,
    dump,
    parse,
    read_text,
    require,
    stamp,
    string,
    utc,
)


class Batch:
    def __init__(self, start, through, limit):
        self.start = start
        self.through = through
        self.limit = limit
        self.records = []
        self.gaps = set()

    def add(self, rows):
        require(isinstance(rows, list), "invalid-page")
        room = self.limit - len(self.records)
        self.records.extend(rows[:room])
        if len(rows) > room:
            self.gaps.add("result-limit")


def file_batch(batch, source, root):
    path = root / source["path"]
    raw = read_text(path)
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        batch.gaps.add("unverified-window")
        for line in raw.splitlines():
            if line.strip():
                try:
                    batch.add([parse(line)])
                except Invalid:
                    batch.gaps.add("invalid-json-line")
                if "result-limit" in batch.gaps:
                    break
        return
    data = parse(raw)
    if isinstance(data, dict) and "records" in data:
        require(data.get("source") == source["id"], "export-source-mismatch")
        batch.add(data["records"])
        if any(data.get(k) for k in ("NextToken", "nextLink", "@odata.nextLink", "nextPageToken")):
            batch.gaps.add("unread-page")
        batch.start, batch.through = stamp(data.get("from")), stamp(data.get("through"))
        require(batch.start <= batch.through, "reversed-window")
        if data.get("complete") is not True:
            batch.gaps.add("incomplete-export")
    else:
        batch.gaps.add("unverified-window")
        if isinstance(data, dict):
            if any(
                data.get(k) for k in ("NextToken", "nextLink", "@odata.nextLink", "nextPageToken")
            ):
                batch.gaps.add("unread-page")
            for k in ("Records", "Events", "Findings", "value", "items", "entries"):
                if isinstance(data.get(k), list):
                    data = data[k]
                    break
        batch.add(data if isinstance(data, list) else [data])


def invoke(argv, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "source-timeout")
    env = dict(
        os.environ,
        AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",
        AWS_MAX_ATTEMPTS="3",
        AWS_RETRY_MODE="standard",
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
        AZURE_EXTENSION_USE_DYNAMIC_INSTALL="no",
        AZURE_CORE_COLLECT_TELEMETRY="no",
        CLOUDSDK_CORE_DISABLE_PROMPTS="1",
        CLOUDSDK_CORE_DISABLE_USAGE_REPORTING="true",
    )
    env.pop("MONITOR_DELIVERY_TOKEN", None)
    # Keep provider stdout in a bounded in-memory buffer. Only the process we started
    # may be stopped. Never spool raw events or diagnostic text to a temporary file.
    limit_at = min(time.monotonic() + 60, deadline)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            shell=False,
        )
    except FileNotFoundError:
        raise Invalid("cli-unavailable") from None
    output = []

    def read_bounded():
        try:
            with proc.stdout as pipe:
                output.append(pipe.read(MAX_BYTES + 1))
        except OSError:
            pass

    reader = threading.Thread(target=read_bounded, daemon=True)
    try:
        reader.start()
        reader.join(max(0, limit_at - time.monotonic()))
        require(not reader.is_alive(), "source-timeout")
        require(output, "provider-read-failed")
        require(len(output[0]) <= MAX_BYTES, "response-size-limit")
        try:
            result = proc.wait(timeout=max(0, limit_at - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise Invalid("source-timeout") from None
        require(result == 0, "provider-read-failed")
        return parse(output[0])
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if reader.is_alive():
            reader.join(0.2)


def aws(batch, s, call):
    flags = ["--region", s["region"], "--output", "json", "--no-cli-pager"]
    if "profile" in s:
        flags.extend(["--profile", s["profile"]])

    def read(*args):
        return call(["aws", *args, *flags])

    require(read("sts", "get-caller-identity")["Account"] == s["account"], "account-mismatch")
    if s["kind"] == "aws-cloudtrail":
        page = read(
            "cloudtrail",
            "lookup-events",
            "--start-time",
            utc(batch.start),
            "--end-time",
            utc(batch.through),
            "--max-items",
            str(batch.limit),
        )
        batch.add(page["Events"])
    else:
        criteria = {
            "Criterion": {
                "updatedAt": {
                    "GreaterThanOrEqual": int(batch.start * 1000),
                    "LessThanOrEqual": int(batch.through * 1000),
                },
                "accountId": {"Equals": [s["account"]]},
            }
        }
        page = read(
            "guardduty",
            "list-findings",
            "--detector-id",
            s["detector"],
            "--finding-criteria",
            dump(criteria),
            "--max-items",
            str(batch.limit),
        )
        ids = page["FindingIds"]
        require(isinstance(ids, list) and len(ids) <= batch.limit, "invalid-provider-page")
        # Never turn provider-controlled strings into option names, paths or shell code.
        for fid in ids:
            string(fid, re.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,299}"), "invalid-finding-id")
        for start in range(0, len(ids), 50):
            group = ids[start : start + 50]
            rows = read(
                "guardduty", "get-findings", "--detector-id", s["detector"], "--finding-ids", *group
            )["Findings"]
            batch.add(rows)
            if set(group) != {r.get("Id") for r in rows}:
                batch.gaps.add("missing-finding")
    if page.get("NextToken"):
        batch.gaps.add("unread-page")


def azure(batch, s, call):
    sub = s["subscription"]

    def read(*args):
        return call(["az", *args, "--subscription", sub, "--only-show-errors", "--output", "json"])

    account = read("account", "show")
    require(
        account["id"].lower() == sub.lower() and account["tenantId"].lower() == s["tenant"].lower(),
        "tenant-or-subscription-mismatch",
    )
    if s["kind"] == "azure-activity":
        rows = read(
            "monitor",
            "activity-log",
            "list",
            "--start-time",
            utc(batch.start),
            "--end-time",
            utc(batch.through),
            "--max-events",
            str(batch.limit + 1),
        )
        batch.add(rows)
        return
    require(account.get("environmentName") == "AzureCloud", "unsupported-azure-environment")
    if s["kind"] in ("entra-signins", "entra-audit"):
        path, field = (
            ("signIns", "createdDateTime")
            if s["kind"] == "entra-signins"
            else ("directoryAudits", "activityDateTime")
        )
        endpoint = "https://graph.microsoft.com/v1.0/auditLogs/" + path
        query = {
            "$filter": f"{field} ge {utc(batch.start)} and {field} le {utc(batch.through)}",
            "$top": min(1000, batch.limit),
        }
        nxt = "@odata.nextLink"
    else:
        endpoint = (
            "https://management.azure.com/subscriptions/"
            + sub
            + "/providers/Microsoft.Security/alerts"
        )
        query = {"api-version": "2022-01-01"}
        nxt = "nextLink"
    url = endpoint + "?" + urlencode(query)
    seen = set()
    while url:
        # Restrict every continuation to the same cloud, subscription and resource.
        parsed = urlsplit(url)
        require(
            url.isascii()
            and not any(ord(c) <= 32 for c in url)
            and not parsed.fragment
            and "\\" not in url
            and url.split("?", 1)[0].lower() == endpoint.lower()
            and url not in seen
            and len(seen) < 100
            and len(url) <= 16384,
            "invalid-continuation",
        )
        seen.add(url)
        page = read("rest", "--method", "get", "--url", url)
        batch.add(page["value"])
        url = page.get(nxt)
        if url and len(batch.records) >= batch.limit:
            batch.gaps.add("unread-page")
            break


def gcp(batch, s, call):
    query = (
        'protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog" '
        f'AND timestamp >= "{utc(batch.start)}" AND timestamp <= "{utc(batch.through)}"'
    )
    rows = call(
        [
            "gcloud",
            "logging",
            "read",
            query,
            "--project=" + s["project"],
            "--limit=" + str(batch.limit + 1),
            "--order=desc",
            "--format=json",
            "--quiet",
        ]
    )
    batch.add(rows)


def collect(s, root, start, end, limit, live):
    batch = Batch(start, end, limit)
    deadline = time.monotonic() + 120

    def call(argv):
        return invoke(argv, deadline)

    try:
        if s["input"] == "file":
            file_batch(batch, s, root)
        else:
            require(live, "live-access-disabled")
            reader = (
                aws if s["kind"].startswith("aws-") else gcp if s["kind"] == "gcp-audit" else azure
            )
            reader(batch, s, call)
    except Invalid as exc:
        batch.gaps.add(str(exc))
    except OSError:
        batch.gaps.add("source-io-failed")
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, OverflowError):
        batch.gaps.add("invalid-source-response")
    return batch
