# Start small

| I want to… | Use | What changes |
|---|---|---|
| Try five incident decisions | [Browser demo](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/security-review-demo.html) | Answers stay in the tab. Reload to reset. |
| Review a local audit export | [review.pyz](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/review.pyz) | A short report goes to the terminal. No workspace. |
| Connect an agent or run repeated checks | [Full skill ZIP](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/monitor-infra-security.zip) | Setup creates a private workspace after you review and save the plan. |

These paths are independent. A demo or one-file review cannot activate monitoring.

## Verify a download

Get the file and `SHA256SUMS.txt` from the [same release](https://github.com/D1lanZ/monitor-infra-security/releases/latest). In the download directory, use the command for the file you chose.

```sh
# macOS or Linux with shasum
grep '  review\.pyz$' SHA256SUMS.txt | shasum -a 256 -c -
grep '  monitor-infra-security\.zip$' SHA256SUMS.txt | shasum -a 256 -c -
```

Expect the filename followed by `OK`. On Windows, use `Get-FileHash -Algorithm SHA256 .\review.pyz` or substitute the ZIP filename. Compare the full digest to the matching line. Stop on a mismatch. A matching digest verifies file consistency. Review the publisher and source before running code.

## Review an export

Use a supported Python 3 release, minimum 3.9. No packages, model, SQLite or cloud login are needed for `review.pyz`. It is a [Python ZIP application](https://docs.python.org/3/library/zipapp.html) containing the [preview command](../skills/monitor-infra-security/scripts/preview.py) and five local modules. Run it directly without unzipping. If your system uses the Windows Python launcher, replace `python3` with `py -3`.

```sh
python3 -I review.pyz
python3 -I review.pyz --help
python3 -I review.pyz aws-cloudtrail ./events.json
python3 -I review.pyz github-audit ./audit.json --json
```

The first command runs two synthetic events. For the last two commands, substitute an authorized local file and the appropriate format. The same reviewer is available in a source checkout as `python3 -B monitor.py preview FORMAT FILE`. See [examples with included files](../examples/README.md).

| Source | Format names |
|---|---|
| AWS | `aws-cloudtrail`, `aws-guardduty`, `aws-asff` |
| Azure | `azure-activity`, `azure-defender` |
| Microsoft Entra | `entra-signins`, `entra-audit`, `entra-workloads` |
| Google Cloud | `gcp-audit` |
| Kubernetes | `k8s-audit` |
| GitHub organization | `github-audit` |
| Applications and other systems | [`normalized`](../skills/monitor-infra-security/references/sources.md) |

Choose a regular UTF-8 JSON file containing an event, an array or one supported result list (`records`, `Records`, `Events`, `Findings`, `value`, `items` or `entries`). For one object per line, use `.jsonl` or `.ndjson`. Limit each file to 8 MiB and 2,000 records from **one source and identity realm**. Separate tenants, accounts, clusters and organizations before review. Some formats omit scope identifiers. Splitting files can separate related events.

**Read the result.** The terminal shows up to three cases. Each `#` points to the original one-based record position or physical JSONL line. Use `--json` to see all cases, priority factors, gaps and proposed responses. A grouped case retains up to eight evidence references. Identical normalized records with the same event ID count once. Skipped records and unfinished pages need follow-up. Protect terminal output as incident data.

| Exit | Meaning for the one-file reviewer |
|---|---|
| `0` | Built-in sample, or no case or input gap detected in the file |
| `2` | Review the reported cases or missing input |
| `3` | Input rejected or review failed. Read the local error. |

No result verifies a complete collection window, an approved change, a live threat or a delivered alert. For inventory comparisons, recurring deduplication and notification receipts use the [full skill](#install-the-skill).

## Install the skill

Verify and extract the [portable ZIP](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/monitor-infra-security.zip). Copy the entire `monitor-infra-security` folder to a trusted skills directory. Check that `SKILL.md` is directly inside it. If the folder already exists, review the [upgrade instructions](../skills/monitor-infra-security/references/operations.md) first.

| Host | Example directory | Start in a fresh session |
|---|---|---|
| Codex | `~/.codex/skills/` or `$CODEX_HOME/skills/` | `$monitor-infra-security` |
| Claude Code | `~/.claude/skills/` | `/monitor-infra-security` |
| Cursor | `~/.cursor/skills/` | Ask to use `monitor-infra-security` |
| Other compatible host | Its trusted skill directory | Invoke the skill or load [SKILL.md](../skills/monitor-infra-security/SKILL.md) |

The full runner uses Python 3.9+ with SQLite. From the extracted skill folder, you can also run `python3 -B scripts/monitor.py setup`. A source checkout has a root launcher, `python3 -B monitor.py setup`.

<details>
<summary><strong>Install from source instead</strong></summary>

From an empty parent directory, clone the release and run the offline lab.

```sh
git clone --depth 1 --branch v3.1.0 https://github.com/D1lanZ/monitor-infra-security.git
cd monitor-infra-security
python3 -B examples/try_watch.py
```

For an existing, trusted skills directory, use the optional installer. Substitute your host directory below. The first command previews the destination. Run the second only after reviewing it. The installer refuses to overwrite an existing installation.

```sh
python3 -B tools/install.py --into ~/.codex/skills
python3 -B tools/install.py --into ~/.codex/skills --apply
```

</details>

## Check your first run

Open the [offline planner](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/guided-setup.html) or start in chat. Choose the infrastructure, interval and alert destination. Use the private inbox for the first rehearsal. Keep credentials, private URLs and production logs out of chat.

1. Review the plan before saving. Expect a practice incident with zero duplicate alerts on replay.
2. Check each connection using the [guided pilot](../skills/monitor-infra-security/references/setup.md). Compare the evidence with an independently known event.
3. Confirm delivery with an approved non-email receiver. The local inbox alone cannot page responders.
4. Use the [host instructions](../skills/monitor-infra-security/references/watch.md) to verify the timing of two runs and a separate missed-run alarm.

[Setup screenshot](images/setup.png) · [Review screenshot](images/review.png) · [Field guide](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/infrastructure-security-field-guide.pdf) · [Deployment recipes](rollout.md)
