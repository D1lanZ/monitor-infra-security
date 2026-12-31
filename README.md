# Monitor Infrastructure Security

**A portable security monitoring skill for Codex, Claude Code, Cursor and other agent hosts.** Correlate suspicious access with sensitive actions, spot unexpected deployments and see exactly which systems went unobserved. Each case explains the evidence, likely impact, other plausible explanations and the next check.

[Download the skill](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/monitor-infra-security.zip) · [Offline demo](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/security-review-demo.html) · [Guided setup](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/guided-setup.html) · [Field guide (PDF)](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/infrastructure-security-field-guide.pdf)

Python 3.9+ with SQLite · Standard library only · No model or cloud account needed for the lab · [Apache 2.0](LICENSE)

**Start here.** Open the downloaded demo in a browser to explore five synthetic incidents. To use your own data, [install the skill](#install-the-skill) and complete the [first run](#first-run). Live reads, external alerts and session restrictions are off by default.

![Local incident review with grouped evidence, source coverage, critical cases and pending alerts](docs/images/review.png)

## Try the lab

Clone the release and run the offline lab. If you already have the [source archive](https://github.com/D1lanZ/monitor-infra-security/archive/refs/tags/v3.0.0.zip), run the last command from its extracted root.

```sh
git clone --depth 1 --branch v3.0.0 https://github.com/D1lanZ/monitor-infra-security.git
cd monitor-infra-security
python3 -B examples/try_watch.py
```

The lab pairs a risky sign-in with a restricted export, flags a branch protection change, replays the same records and interrupts a feed. It deletes its temporary workspace on exit. Look for these results.

```text
P1  Suspicious access followed by a sensitive action
P2  Repository safeguard disabled or overridden
Same window        zero duplicate alerts, two receipts still pending
Interrupted feed   one of two windows verified, coverage issue raised
```

For a visual walkthrough, generate a standalone review and open `drill.html` locally.

```sh
python3 -B monitor.py demo --html drill.html
```

Switch between five drills. Inspect **Evidence** for the timeline, **Scoring** for the reasons behind a priority and **Delivery** to see which alerts still need receipts.

| Drill | Try to answer |
|---|---|
| Access & release | Did a suspicious login precede sensitive activity? Did the release match its approval? |
| Deployment drift | Which running digest changed? Which workload disappeared from telemetry? |
| Recovery check | Why do cases remain open after the workload returns and the queue empties? |
| Session compromise | Which session do two sources identify? What would be needed to restrict it safely? |
| Treasury controls | Did one identity both submit and approve a payment? Was a changed beneficiary used? |

## Install the skill

Download `monitor-infra-security.zip` and `SHA256SUMS.txt` from the [same release](https://github.com/D1lanZ/monitor-infra-security/releases/latest). Verify the ZIP before extracting it. From the download directory on macOS or Linux with `shasum` installed, run the following.

```sh
grep '  monitor-infra-security\.zip$' SHA256SUMS.txt | shasum -a 256 -c -
```

Expect `monitor-infra-security.zip: OK`. Inspect the contents and copy the whole extracted `monitor-infra-security/` directory into a trusted host skills directory. Keep [SKILL.md](skills/monitor-infra-security/SKILL.md) directly inside it. If using a source checkout, copy [the same folder](skills/monitor-infra-security) or use the installer below. Other hosts can use the [Agent Skills format](https://agentskills.io/specification) or the CLI.

| Host | Example skills directory | Start |
|---|---|---|
| Codex | `~/.codex/skills` or `$CODEX_HOME/skills` | `$monitor-infra-security` |
| Claude Code | `~/.claude/skills` | `/monitor-infra-security` |
| Cursor | `~/.cursor/skills` | Ask for the `monitor-infra-security` skill |
| Other runner | Reviewed local checkout | `python3 -B monitor.py setup` |

From a source checkout, the optional installer previews the copy into an existing directory. Use `--apply` after checking the target. It refuses an existing installation. See [host and upgrade notes](skills/monitor-infra-security/references/operations.md).

```sh
python3 -B tools/install.py --into ~/.codex/skills
python3 -B tools/install.py --into ~/.codex/skills --apply
```

In a fresh host session, try this request.

> Set up infrastructure security monitoring. Ask me only for missing choices. Show me the plan, run a local practice incident and walk me through verifying each connection.

## First run

The [setup guide](skills/monitor-infra-security/references/setup.md) asks three questions.

1. **What do you run?** Choose one or more platforms, including private or custom feeds.
2. **How often should it check?** Start with 5, 10 or 30 minutes, or set another interval.
3. **Where should alerts go?** Use the local queue, an approved non-email host connector or a compatible HTTPS incident receiver.

Review the plan before saving it. The guide creates a private workspace outside the skill, tests the selected formats locally and walks through the first real window. It checks progress on the next visit. Keep credentials out of chat. The setup exercise creates no external subscription, live schedule or access change.

[View the setup screen](docs/images/setup.png) · [Choose a deployment recipe](docs/rollout.md) · [Connect sources](skills/monitor-infra-security/references/sources.md) · [Schedule a check](skills/monitor-infra-security/references/watch.md)

## Coverage and limits

| Evidence | Supported integration |
|---|---|
| AWS | CloudTrail management events and GuardDuty via scoped CLI reads or exports. Security Hub ASFF via export. |
| Azure and Microsoft Entra | Activity Log, Defender alerts, sign-in and directory events via authorized CLI reads or exports. Workload identity sign-ins via export. |
| Google Cloud | Scoped Cloud Audit Logs via CLI or file. |
| GitHub and Kubernetes | Organization audit JSON and Kubernetes audit exports. |
| CI/CD and running workloads | Normalized release events and current image digest snapshots against approved baselines. |
| Applications, endpoints, networks and other clouds | Trusted normalized feeds, including SaaS permissions, cost anomalies, backup risk, restricted exports and optional [Treasury scenarios](skills/monitor-infra-security/references/applications.md). |

Coverage depends on configured permissions, complete exports, current baselines and accurate identifiers. The skill cannot discover an entire estate or detect every attack. The [threat review](skills/monitor-infra-security/references/threat-context.md) explains the selected signals and optional CISA catalog matching.

## Run one check at a time

Your scheduler invokes a single pass against the existing ledger. Use the reviewed command generated by setup. The example assumes absolute private paths and file inputs.

```sh
python3 -B monitor.py watch --config "$POLICY" --state-dir "$STATE" --require-existing
python3 -B monitor.py health --state-dir "$STATE"
```

Proactive mode queues P1–P3 cases, explicit suspicious flags and urgent access signals. Exit **2 with a report** means the host needs to process it now. Inspect all reports, including successful pilots. A missing result, failed run or gap needs an independent alarm. The ledger commits alerts before any optional delivery. [Receipt contract and retries](skills/monitor-infra-security/references/delivery.md)

Keep native urgent alerts active. A five-minute job can arrive too late to prevent an incident. Use an event trigger and a separate watchdog for time-sensitive services. Processing is deterministic and works without model access. A host can give an AI reviewer a minimized report for investigation.

### Optional containment

The default is alert-only. An application owner can preapprove one standard human session on a trusted POSIX host. A separately integrated gate requires two current, independent, high-confidence signals and an accepted P1 alert. It can restrict new requests for up to five minutes and supports early release. Only the application can enforce the decision. It never disables a cloud account, changes IAM or moves funds. [Integration, limits and rehearsal](skills/monitor-infra-security/references/session-holds.md)

## Verify or contribute

```sh
python3 -B tools/check.py
python3 -B tools/package.py monitor-infra-security.zip
```

The checks run offline, exercise a clean extraction and verify installation in a temporary directory. Review [contribution guidelines](CONTRIBUTING.md), [the architecture](docs/architecture.md), [release notes](CHANGELOG.md) and [the release checklist](docs/release.md). Report security concerns privately through [the security policy](SECURITY.md).
