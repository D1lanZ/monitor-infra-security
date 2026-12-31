"""Private, offline HTML review. Only escaped report data enters the template."""

import base64
import hashlib
import json
from pathlib import Path

from policy import require, slug
from privatefile import publish

TEMPLATE = Path(__file__).resolve().parents[1] / "assets" / "review.html"


def marker(report):
    return (
        "<!doctype html><!-- monitor-infra-security snapshot v2 " + slug(report["monitor"]) + " -->"
    )


def render(report, scenarios=None, start_setup=False):
    from setup_plan import catalog

    require(not start_setup or report.get("demo"), "mixed-evidence")
    raw = TEMPLATE.read_text(encoding="utf-8")
    require(raw.count("@@REPORT@@") == 1 and raw.count("@@HASH@@") == 1, "invalid-review-template")
    if start_setup:
        raw = raw.replace(
            "<title>Infrastructure security • Review</title>",
            "<title>Guided setup · Infrastructure security</title>",
        )
        raw = raw.replace(
            '<h1 id="title">Incident review</h1>', '<h1 id="title">Set up monitoring</h1>'
        )
        raw = raw.replace(
            "<noscript>This snapshot uses local JavaScript. Open the Markdown or JSON report if scripting is disabled.</noscript>",
            """<noscript><section class="surface inside reading"><h2>Start in chat or a terminal</h2>
          <p>This viewer has disabled the interactive form. Open this file in a browser with local scripts enabled, or invoke the installed monitor-infra-security skill and ask for guided setup.</p>
          <ol class="instructions"><li>Choose the systems you have permission to monitor, such as AWS, Azure or Kubernetes.</li>
          <li>Pick a frequency between 1 and 1,440 minutes. Five minutes is a suggested start.</li>
          <li>Choose a private local inbox or an approved non-email channel. Keep credentials and URLs private.</li></ol>
          <p>For the terminal guide, open the extracted skill directory with Python 3.9 or later and run</p>
          <pre>python3 -B scripts/monitor.py setup</pre>
          <p>Review the plan and save it to run a local practice incident. Verify real inputs, alert delivery and the schedule separately.</p></section></noscript>""",
        )
    elif report.get("demo") and report.get("scenario") == "incident" and scenarios:
        raw = raw.replace(
            "<noscript>This snapshot uses local JavaScript. Open the Markdown or JSON report if scripting is disabled.</noscript>",
            """<noscript><section class="surface inside reading"><h2>Try a decision</h2>
            <p>In this synthetic example, a risky sign-in at 11:48:15 UTC and a transfer at 11:54:12 UTC share an identity. Do they prove the same session was involved?</p>
            <details><summary>Reveal the answer</summary><p>The session is unverified. Confirm the sign-in independently and check where the transfer went and whether it completed.</p></details>
            <p>Open the downloaded HTML file in a browser with local JavaScript enabled to try all five drills. The demo needs no credentials or network access.</p></section></noscript>""",
        )
    # Hash the one fixed executable script. The JSON block never contains literal HTML delimiters.
    js = raw.split('<script id="app">', 1)[1].split("</script>", 1)[0]
    digest = base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode("ascii")
    require(
        not scenarios or (report.get("demo") and all(r.get("demo") for r in scenarios.values())),
        "mixed-evidence",
    )
    data = json.dumps(
        {
            "report": report,
            "drills": scenarios or {},
            "setup": catalog() if report.get("demo") else None,
            "start_setup": start_setup,
        },
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    )
    data = data.replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e")
    return marker(report) + "\n" + raw.replace("@@HASH@@", digest).replace("@@REPORT@@", data)


def write_report(dest, report, html=None):
    """Publish atomically to a new file or our own prior snapshot for this monitor."""
    dest = Path(dest)
    require(dest.suffix.lower() == ".html" and dest.parent.is_dir(), "invalid-review-path")
    header = marker(report)

    def existing(path):
        with path.open("rb") as f:
            require(f.readline(200) == (header + "\n").encode("ascii"), "unrelated-review-target")

    publish(dest, html if html is not None else render(report), existing)
