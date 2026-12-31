# Operating the skill

For first use, start [Guided setup](setup.md). The commands below also support existing installations and advanced policies.

## Install and test

Copy the entire `monitor-infra-security` directory into the host's trusted skill directory. Keep `SKILL.md` directly inside it. The [Agent Skills format](https://agentskills.io/specification) consists of instructions and optional resources. The small OpenAI interface file supplies display metadata only.

| Host | Personal location or invocation |
|---|---|
| Codex | `$CODEX_HOME/skills/monitor-infra-security` or `~/.codex/skills/monitor-infra-security`. Invoke `$monitor-infra-security`. |
| Claude Code | `~/.claude/skills/monitor-infra-security`. Invoke `/monitor-infra-security` in a fresh session. [Claude Code skills](https://code.claude.com/docs/en/skills) |
| Cursor | Use a supported skill directory such as `~/.cursor/skills/monitor-infra-security` or the project's `.cursor/skills/monitor-infra-security`. [Cursor skills](https://cursor.com/docs/context/skills) |
| Other hosts | Use the host's skill import or explicitly load `SKILL.md` and run the helper from this directory. A text-only host needs a separate trusted runner or supplied report. |

Use Python 3.9 or later with SQLite. Choose a currently supported release in production. The executable uses only the Python standard library. The optional provider CLIs are needed only for direct reads. There is no resident agent, server, listener, scheduler or model dependency. Commands below use a POSIX shell from the extracted skill folder. Use equivalent absolute paths and quoting in other hosts.

Set `PRIVATE_ROOT` to an existing, private, writable directory outside the skill. Protect it with owner-only permissions and encrypted storage. Do not publish, sync or commit reports, approvals, exports or the ledger. Run from a reviewed installation with a trusted interpreter, PATH, credential profiles and vendor binaries.

```sh
python3 -B scripts/monitor.py --version
python3 -B scripts/monitor.py demo --html "${PRIVATE_ROOT:?}/drill.html"
python3 -B -m unittest discover -s scripts -q
```

Open the generated HTML in a browser. The page has no remote resources. **Review** groups related cases and exposes the response, evidence and scoring. **Coverage** shows checkpoints and inventory. **Delivery** shows unresolved handoffs. **Set up** asks the three setup questions and produces a reviewed answer file or a host request. The page is a point-in-time report. Use the monitor's trusted copy to create another.

| CLI demo scenario | Expected result |
|---|---|
| `incident`, the default | Three independent cases, two linked signals, one approved observation and two pending P1 alerts. No external action. |
| `session` | A reported compromise followed by a transfer, plus forwarding and consent signals. A separate login is unaffected. No hold is attempted. |
| `treasury` | Two independent P1 payment control cases, two unsuccessful attempts and a legitimate two-person workflow. |
| `drift` | A mismatched workload, missing inventory and sign-in activity across accounts. Exit 2 is intentional. |
| `recovery` | A second simulated window five minutes later. Three simulated receipts. The baseline is restored and cases still require verification. |

Select a drill in the page or use `demo --scenario drift --format json`. In a multi-drill review, choose an answer and follow **See evidence** to the relevant case. Use **Hide questions** for independent review. All dummy ledgers are discarded. Identifiers change between simulations.

## Review one file

For a quick synthetic example, run `python3 -B scripts/monitor.py preview`. To read a single authorized file, choose a [source kind](sources.md) with `preview --help`. Example commands assume the skill directory and an approved file path.

```sh
python3 -B scripts/monitor.py preview --help
python3 -B scripts/monitor.py preview aws-cloudtrail assets/demo/cloud.json
python3 -B scripts/monitor.py preview github-audit "$AUDIT_FILE" --json
```

The included cloud example reports a failed permission change and returns 2. Use one regular UTF-8 JSON, JSONL or NDJSON file from a single source and identity realm. The limit is 8 MiB and 2,000 records. Separate organizations, tenants and clusters first. The reviewer rejects visible scope conflicts but cannot prove the provenance of unlabeled records.

Preview runs in memory with no provider commands, ledger, credentials, delivery or hold decisions. Text shows up to three cases and their original record positions. JSON includes all cases with up to eight evidence references per case. Exit 2 indicates cases or input gaps. Exit 3 rejects the input or reports failure. Exit 0 covers the sample or a file with no identified case or gap. A quiet result does not verify coverage. Protect terminal output and apply the ordinary [triage checks](triage.md).

This path uses default thresholds and unknown asset context. It cannot check deployment baselines, correlate across files, confirm earlier alerts or establish a complete time window. Use a configured review for those tasks.

## Manual alternative for an advanced scope

Use an owner-controlled configuration and a separate durable ledger for each trust boundary. Start with a new directory or adapt the [export policy](../assets/policy.example.json), [workload policy](../assets/inventory.example.json) or [cloud selectors](../assets/cloud.example.json). Never run the example cloud selectors against real accounts.

```sh
ROOT="${PRIVATE_ROOT:?}/service-watch"
python3 -B scripts/monitor.py init --directory "$ROOT" \
  --monitor service-watch --scope commerce --owner security-ops \
  --environment staging --source security-feed=normalized --source releases=normalized
POLICY="$ROOT/policy.json"
STATE="$ROOT/state"
python3 -B scripts/monitor.py check --config "$POLICY"
python3 -B scripts/monitor.py doctor --config "$POLICY"
```

`init` refuses existing destinations. It creates a policy and an empty exports directory. The first `doctor` should flag missing exports. Supply the approved files in [the source format](sources.md) and complete the policy before proceeding. Set exposure, sensitivity, criticality, service aliases, required feeds, expected workload targets and independent approvals. Set a shared realm only for equivalent principal IDs.

`check` validates policy structure, selector formats, ranges and relationships. `doctor` additionally runs local input and first-window checks in disposable memory and reports blockers and warnings. For live selectors it checks the local CLI and placeholders only. Neither command authenticates to a provider, tests notifications or changes the production ledger. Review blockers before a first deployment. During an existing incident, do not let a problem in one feed prevent review of other authorized evidence.

## First run and recurring invocation

```sh
python3 -B scripts/monitor.py run --config "$POLICY" --state-dir "$STATE" \
  --html "$ROOT/review.html"
```

The first run creates a ledger. POSIX requires owner-only access to its directory and database, normally 0700 and 0600. Use equivalent private ACLs elsewhere. Never place active SQLite state on a shared network filesystem. Keep one writer. Configure short-lived credentials outside the skill. Add `--allow-live` only when all provider reads in the policy are authorized for this host and window.

For subsequent windows use the existing paths. New guided monitors use [one proactive watch pass](watch.md). The examples in this section show how to preserve an existing standard policy. The host captures JSON and the exit code. Use `--require-existing` to prevent silent reinitialization if storage is lost.

```sh
python3 -B scripts/monitor.py run --config "$POLICY" --state-dir "$STATE" \
  --require-existing --html "$ROOT/review.html"
```

Use `--format markdown` or `--format html` for a human-readable stdout stream. The separate `--html FILE` option preserves JSON stdout and publishes a private snapshot after ledger commit. It may refresh only a generated HTML report for that monitor. A failed save returns attention status. Read the returned findings and inspect the ledger before retrying. The HTML file has no ability to collect or send.


## Scheduling and alerts

Use a trusted host to invoke one window at a time. Select a cadence based on the expected source delay, event volume, cost and response requirement. The following are starting points. Nothing in this package installs a schedule.

| When | Host behavior |
|---|---|
| Urgent provider signal | Maintain a direct, authorized non-email route to on-call response. Trigger a review as soon as a complete window is available. Single-event notifications alone cannot certify a complete window. |
| Every five minutes | Run one collection using a 30-minute overlap. Process pending alerts on both complete and partial runs. Deduplicate by alert ID. |
| Independently of collection | Check `health` from a separate host process with read access to the same local state. Report missing runs, missing state, failed deliveries and expired receipts through a separate approved mechanism. Also watch for failure of the host itself. |
| Daily and after inventory changes | Reconcile scopes, feeds and running deployments. Check older unresolved provider findings, time synchronization, late arrivals, approvals and independent alert delivery. Refresh approved [threat context](threat-context.md). |

Examples of native notification paths include [AWS GuardDuty and EventBridge](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html), [Azure Monitor action groups](https://learn.microsoft.com/en-us/azure/azure-monitor/alerts/action-groups) and [Google Cloud log-based alerts](https://docs.cloud.google.com/logging/docs/alerting/log-based-alerts). Verify every downstream action is permitted and non-email. Measure occurrence, ingestion, collection, queue and receipt times independently. A five-minute polling interval cannot guarantee a five-minute response.

**Example host instruction**

> Use monitor-infra-security for one window of the authorized policy using the existing ledger and the job's approved access mode. Review urgent findings and gaps even on exit 2. Respect delivery holds. Use only the preapproved non-email incident channel and verify receipts. Report changes, current risk, delivery and proposed mitigations. Leave unconfirmed alerts pending. Do not change infrastructure, create schedules or send email.

Run the deterministic collector near the sources. Give a model only approved, minimized output. Keep the ledger, raw evidence, delivery token and provider credentials under separate access controls.

## Interpret the output

| Exit | Meaning and next step |
|---|---|
| 0 | The requested operation completed. A review may still contain critical cases. Inspect the report and delivery queue. |
| 2 with valid JSON | Operational attention. A watch also signals urgent cases or unconfirmed delivery. Review partial coverage, overdue receipts, failed delivery, preflight blockers or a failed HTML save. Process all usable results. A delivery preview is informational. |
| 3, argument errors, timeout, absent report or malformed output | Treat the run as failed or unknown. Flag the monitoring failure independently. Use the last saved state and queue to decide whether to retry. Argument errors also use exit 2 without a report. |

`demo --format json`, `watch`, `run` and `status` use the [review schema](../assets/schemas/report.schema.json). Schema `version` remains 1. `release` identifies the software version when available. Allow additional output fields. Keep policy validation strict.

- `as_of` is the last collection time in UTC. Check `health.evaluated_at` separately. `health.status` describes monitoring and delivery, independently of the incident priority.
- `coverage_status` includes policy-wide issues. Use `verified_source_count` out of `evaluated_source_count`. The compatibility field `checked_sources` counts all source entries evaluated, including failed entries. Inspect each `coverage[].status`, `gaps` and `checkpoint`. `inventory` is an observation of selected workloads.
- `review_counts` excludes linked child cases while the parent is open. `open_counts` includes all open case records. `cases` retains both and `observations` includes new, low-priority context. `status` reads the last collection and current dispositions without polling. It omits the previous run's informational observations and alert delta.
- `pending` contains all alerts without receipts or reviewed retirement. `new_alert_ids` is a delta only. Check `delivery_status.details` before any handoff. Follow [Alert delivery](delivery.md).
- `response_history` shows the newest 20 recorded hold or release entries retained in the incident timeline. A delivery receipt cannot remove that history. Check `guard status` and application evidence for the current state.
- `health` reports an overdue runner after twice the configured interval plus 60 seconds. A checkpoint older than that source's freshness limit, collection gaps, failed or interrupted delivery, or pending alerts aged at least `delivery_sla_minutes` also need attention. The default receipt target is ten minutes.

## Review and recovery

```sh
python3 -B scripts/monitor.py health --state-dir "$STATE"
python3 -B scripts/monitor.py status --state-dir "$STATE" --format markdown
python3 -B scripts/monitor.py history --state-dir "$STATE" --id "$CASE_ID"
python3 -B scripts/monitor.py backup --state-dir "$STATE" --directory "$NEW_BACKUP"
```

The backup destination must be new. It contains private state, including pseudonymization material. Use an encrypted volume and protected backup rotation. History returns the latest 100 entries in order, adjustable from 1 to 1,000. `earlier_entries` indicates truncation. Use the upstream evidence store for the full timeline.

Use these local changes only under an operator's documented instruction.

```sh
python3 -B scripts/monitor.py review --state-dir "$STATE" --id "$CASE_ID" \
  --stage investigating --review "$REVIEW_ALIAS"
python3 -B scripts/monitor.py resolve --state-dir "$STATE" --id "$CASE_ID" \
  --review "$REVIEW_ALIAS"
```

Record `investigating`, `contained` or `monitoring` only when verified. Review stages do not suppress alerts. Use `resolve` after impact, containment and recovery have been validated. Resolve related cases individually. Resolution leaves outstanding delivery for review. New evidence or a current coverage failure can reopen a case.

For evidence lookup, narrow by source and UTC time. Pipe one native ID from a trusted local process into `python3 -B scripts/monitor.py reference --state-dir "$STATE" --source "$SOURCE_ID"`. Compare the returned `ref`. Use `auditID/stage` for Kubernetes and the workload resource key for inventory. Keep native identifiers off the command line and out of chat. The original ledger is needed.

## Upgrade and restore

1. Pause overlapping writers and reconcile pending handoffs. Preserve the previous skill folder, trusted policy and a verified backup of the ledger. The v2 `backup` command can read v1 state before the first upgraded write.
2. Replace the complete skill folder only. Keep the same monitor alias, source IDs, identity realms, selectors and private state path. Version 2 added timeline and delivery tables. Version 3 adds a notice index on a writable open. Existing policy and report version fields remain 1. Old monitors keep standard mode until opted in. Earlier history cannot be reconstructed.
3. Run `status` and `doctor`. A pre-upgrade summary can report `refresh-after-upgrade`. Supervise the next authorized run with `--require-existing`. Check coverage, case IDs, pending alerts and receipts before resuming unattended invocation.
4. If restoring, stop all writers and use a fresh private copy of the matching backup. Check `status`, compare destination receipts since backup and replay complete source intervals. Reconcile before re-enabling delivery. A backup alone cannot reconstruct later handoffs.
5. The backup command copies only the monitoring ledger. If a [session gate](session-holds.md) was enabled, reconcile the application and gate separately. Do not activate a restored copy of a prior authorization.
6. If state is lost, report a gap. Restore from a known copy. Starting a fresh ledger changes references and can repeat alerts.

## Limits and acceptance checks

- One transaction covers a collection, incident updates and queued alerts. A competing writer can receive `ledger-busy`. Check health and retry after the current run finishes. Keep schedules from overlapping.
- Default initial coverage is 60 minutes. Guided setup expands it to at least one selected interval. Later runs start at the last verified checkpoint minus overlap, bounded by catch-up. Failed, stale, partial or malformed inputs hold the checkpoint. A discontinuous but complete new interval can advance it while creating a gap case. Reconcile prior intervals with complete exports and stable IDs. Older evidence beyond local retention needs upstream review.
- Event retention is seven days. Resolved cases and delivered alerts normally expire after 30 days. Retired items age out after 30 days. Timeline and review records age out after 90 days. Open cases and unsettled alerts persist. Cleanup runs during collection. These controls do not erase independent snapshots or backups.
- Each source defaults to 2,000 records per window and permits up to 20,000. Input files and individual provider replies are bounded at 32 MiB. Calls have a 60-second timeout within a 120-second per-source budget. Sources run serially and retained evidence is reevaluated. Test realistic peak volume. Split independent trust boundaries or send curated upstream detections at high volume. Keep correlating feeds together.
- Before production, test a known benign event, an empty complete window, a missing feed, a failed read, duplicate replay, an actual restored backup and approved non-email receipt verification in a controlled environment. Confirm that responders can find the original evidence and that failures reach an independent channel. Never simulate success in a live ledger.
