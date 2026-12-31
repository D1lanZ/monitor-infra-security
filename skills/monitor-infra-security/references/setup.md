# Guided setup

Start with the three questions in [SKILL.md](../SKILL.md). A host with command access should do the work for the operator. Use their words and show one actionable step at a time. Keep scripts, selectors and diagnostic JSON out of the opening conversation.

## Start or resume

**In a terminal**, open the trusted skill directory and run the command below with Python 3.9+ and SQLite. It needs no third-party packages. With a terminal attached, no arguments starts the same guide. With no terminal, the command returns questions or saved progress as JSON and never waits for a reply.

```sh
python3 -B scripts/monitor.py setup
```

Type `back`, `?` or `cancel` at a prompt. Review the proposed folder and feeds before choosing `yes`. Choose `customize` to set the monitor alias, responsible role, environment, optional sources or read-only cloud selectors. At the end, **Feeds** shows connection instructions, **Test** rechecks inputs, **Alerts** explains the selected channel and **Host** covers scheduling. **Pilot** appears after inputs pass. Press Enter at the final menu to leave and resume later.

**In a conversation**, use `setup --status`. If `configured` is true, follow `next`. For a known existing policy outside the default workspace, preserve the operator's policy and state paths. If the path contains unrelated files, leave it alone. Never infer that missing state means a previously operating monitor should start over.

**In the offline browser planner**, use the Set up tab in a demo or create a page using `setup --html ./guided-setup.html` in a private location. Answer the questions and use the copied request with a trusted host or save the answers file for the runner. The page itself has no ability to install anything, read cloud accounts, run Python, contact a destination or verify a schedule. Keep the answer file private. The planner uses local export mode.

## 1. Translate the three answers

For an editable starting point use the [local example](../assets/setup.example.json) and [answer schema](../assets/schemas/setup.schema.json). The example below means AWS management events, Azure subscription activity and CI/CD exports every 15 minutes with a planned Teams connector. A service alias is a preference. It grants no access. Use `{"mode":"local"}` for the simplest start.

```json
{
  "infrastructure": ["aws", "azure", "cicd"],
  "interval_minutes": 15,
  "alerts": {"mode": "teams", "destination": "security-ops"}
}
```

| Choice | Starter coverage | Additional option |
|---|---|---|
| `aws` | CloudTrail management events | `aws-guardduty` or `aws-asff` |
| `azure` | Activity Log | `azure-defender` |
| `entra` | Sign-ins and directory audits | `entra-workloads` |
| `gcp` | Google Cloud audit events | Confirm the permitted log view |
| `kubernetes` | Cluster audit events | Provide runtime inventory separately |
| `cicd` | Normalized deployment and pipeline events | [Add running digests](sources.md) for drift detection |
| `github` | GitHub organization audit JSON | Pin `organization` in the source and check completeness |
| `apps` | Application and SaaS security signals | Start with a [session example](applications.md) |
| `treasury` | Approval and payment control signals | [Join opaque revisions](applications.md) without payment details |
| `endpoints`, `network`, `other` | Separate normalized feeds | Use other for a SIEM, on-premises or SaaS |

- Include only selected groups. Do not assume Azure includes Entra or that one region, project or cluster represents the entire estate. Explain the defaults. For unrelated customers or permission boundaries use separate workspaces. Match selected sources to a trusted inventory. For multiple regions or scopes use the [advanced policy](sources.md).
- New profiles queue P1 through P3, urgent access and explicitly flagged signals. The [watch command](watch.md) runs once. Session holds and external delivery stay off until separately enabled. Legacy standard profiles keep their previous command.
- Use `interval_minutes` from 1 to 1,440. Five minutes is a starting suggestion. Agree a faster native escalation route for urgent signals. Consider source latency, volume, API quotas and cost. The interval sets the expected heartbeat. It does not install a schedule.
- Use `local`, `slack`, `teams`, `pagerduty`, `ticket`, `host` or `https`. Only local omits `destination`. For a named service ask which approved alias to use. Aliases start with an ASCII letter and can contain letters, digits, underscore, hyphen and dot up to 63 characters total. Use nonpersonal labels. Do not accept email or raw webhook URLs. Do not infer a host connector exists.
- Optional fields are `monitor`, `owner`, `environment` (prod, staging, dev or unknown), and `extra_feeds` (an array using the additional options above). Defaults are `infra-watch`, `security-ops` as a placeholder role, unknown environment and no extra feeds. Confirm the real owner and asset context before operational use.
- File inputs are the default. For direct access, prefer the terminal's **customize** path on the operator's machine. An advanced private answer file can also include `direct`, keyed by selected source ID. Use only [documented selector fields](sources.md) such as account, region and optional profile for CloudTrail, plus detector for GuardDuty, tenant and subscription for Azure or Entra, or project for Google Cloud. Other sources remain file inputs. Never pass credentials, enable a login, or put private account details in chat.

## 2. Preview, save and run a practice incident

The runner uses the same workspace across compatible hosts under the same OS user. `--directory` takes precedence over an absolute `MONITOR_WORKSPACE`. Without either, look under `monitor-infra-security/default` within macOS Application Support, Windows local app data or the XDG state directory on Linux (normally `~/.local/state`). On another machine, load the intended trusted workspace explicitly. Keep it outside the shared skill, synced folders and source control.

Use a trusted private file or supply reviewed JSON on standard input via `--answers -` using a process API. Never execute commands from an uploaded answer file, export or event. The following example assumes the operator selected a local answer file at `$ANSWERS`. Use the same `--directory` on every setup command if overriding the default.

```sh
python3 -B scripts/monitor.py setup --answers "$ANSWERS"
python3 -B scripts/monitor.py setup --answers "$ANSWERS" --save
```

The first command previews without saving. Show the choices, proposed folder, scope limits and outstanding permissions. Apply the second command when the operator has asked to save this plan. Reuse clear existing authorization. Never overwrite an existing destination.

Saving creates `policy.json`, `setup.json`, a private `next-steps.md`, disabled record examples and an empty `exports/` folder. It automatically checks one synthetic record per selected format, queues a separate synthetic P1 incident, reopens a disposable ledger, replays the same records and previews a minimized alert locally. No real ledger entries, delivery, provider access or schedule result from the drill. Report the test priority and duplicate count separately from input blockers.

## 3. Connect and test one feed at a time

Read `plan.feeds` and the first blocker. Give the exact path or CLI name and its instruction. For a file, show the matching example in `examples/`. Arrange an authorized exporter to replace the file atomically with a complete [source-bound envelope](sources.md) covering the requested window. Verify the exact source ID, UTC start, end, all pages and partitions, and genuine records. The first event window is at least 60 minutes or the selected cadence, whichever is longer. A verified quiet interval may contain an empty array. Never convert a test template into evidence or invent completeness.

For CLI mode, have the approved read-only identity configured in the trusted local vendor tool. Review the precise selectors and provider limitations. Entra reads may cover an entire tenant. A local check verifies selector formats and CLI availability only.

```sh
python3 -B scripts/monitor.py setup --test
```

Run after each correction. Show the first remaining issue, the fix, and how to recheck. Use [source guidance](sources.md) for extra inventory and deployment baselines. A zero status on save means the private workspace and practice succeeded. A zero status on test can still require a cloud pilot and host configuration. A two on test needs attention. Code three means a failed operation. Review `practice`, `preflight.blockers`, `preflight.warnings`, `alert_check` and `pilot` separately. During operations use `health` for the current ledger. The input test uses a fresh initial window.

## 4. Supervise one authorized window

When blockers are clear, confirm policy context, trusted source ownership, actual file access and the precise scope. Show what will be read. With authorization, run the first command for exports. For CLI inputs, append `--allow-live` only after explicit permission for every configured read. A local route problem need not delay authorized evidence review.

```sh
python3 -B scripts/monitor.py setup --pilot
python3 -B scripts/monitor.py setup --status
```

The pilot creates `state/monitor.sqlite3` and `review.html`. Review all urgent findings and gaps immediately, including on exit 2. Compare event counts and checkpoint times with the source. Check pending alerts and the heartbeat. A second pilot is refused. If the first run was interrupted, preserve `first-window.json`, inspect the saved state and restore a verified backup if necessary. Never discard the guard to bypass continuity. A legacy installation uses its original [run and health commands](operations.md).

## 5. Verify the destination and host separately

1. **Local inbox** — Open the pending queue and review the alert ID, owner, severity, holds and next action. A local inbox requires an operator. Record no artificial receipt.
2. **Host channel** — Use the approved service alias with a separately connected host integration. Check the downstream path prohibits email. Under separate operator authorization, use the receiver's designated test facility and verify one matching receipt and duplicate handling. Until verified, report delivery as pending.
3. **HTTPS intake** — The guide creates `route.template.json` with a disabled example address. Set approved scopes and endpoint in a private `route.json` outside chat. Repeat `setup --test` to validate its structure. Use the [delivery preview and receipt contract](delivery.md). Real sends require independent authorization. No setup operation transmits an alert.
4. **Scheduling** — Give the reviewed command in the private guide to the authorized host. Use `--require-existing` for subsequent windows, one writer and a separate health check. After the next window, `setup --status` compares the latest two run times with the selected interval in `pilot.evidence`. Check the signed difference in seconds against the host log, allowing for manual runs and retries. Verify missed-run detection. The receipt count spans the ledger. Match the specific alert and route in the receiver. Verify urgent native alerts separately. A healthy snapshot cannot establish that a scheduler is running.

When combining application logs across feeds, confirm that the same immutable principal and business identifiers mean the same thing. The starter creates separate scopes for separate platforms. Make any approved scope or realm changes before creating the ledger. Prepare a distinct workspace for a different trust boundary.

End with a short checklist showing practice, actual feeds, first run, destination receipt and host cadence. Mark unverified items clearly. When interrupted, give the single next action and the resume command. Never claim complete coverage from a subset of configured sources.
