# A scheduled review that can fail visibly

Use a trusted scheduler or event consumer to call the runner **once per window**. Keep native urgent notifications and an independent heartbeat monitor. A sleeping laptop, disconnected connector, incomplete source window or late event can delay a polling job. No command here registers a job.

## Pick a cadence

| Example | Start with | Check independently |
|---|---|---|
| Identity abuse, production releases, payment controls | Native notification on the event plus five-minute reconciliation | Identity context, high-risk overrides and the affected application |
| Central operations, SaaS and internal services | Ten-minute checks | Delay between occurrence and export completion |
| Lower-risk development and inventory | Thirty-minute checks | Missing assets, baseline changes and missed runs |
| A narrow session hold | Event-triggered collection, receipt and evaluation | Both sources and the completed review must be at most 60 seconds old. A delayed poll can miss the hold window. |

These are planning examples. If an event happens just after a check, a five-minute interval can add almost five minutes before collection even begins. Add export latency, the time spent polling other sources, dispatch and receiver delay. A gap can make the wait longer. Measure the whole path with a controlled synthetic signal. Keep critical feeds in a small, separate policy if unrelated sources would delay them.

## Invoke the approved job

Complete [guided setup](setup.md) and one authorized pilot first. Set `POLICY`, `STATE` and `ROOT` to the private absolute paths reviewed for this service. Work from the trusted skill folder. Use the generated absolute command in `next-steps.md` when available.

```sh
python3 -B scripts/monitor.py watch --config "$POLICY" --state-dir "$STATE" \
  --require-existing --html "$ROOT/review.html"
```

The default pass never contacts a provider or receiver. It checks files, scores evidence, commits case and alert state, then writes the report. Missing state stops the pass. Use `--allow-live` only after the owner authorizes all configured read-only provider calls. To maintain an old policy exactly, use `run --require-existing` with the original arguments. Both return JSON by default.

| Behavior | Standard `run` | Proactive `watch` or `"alert_mode":"proactive"` |
|---|---|---|
| P1, P2, explicit suspicious signals and special access rules | Queue | Queue |
| Other P3 cases | Review | Queue |
| Ordinary P4 observations and exact routine approvals | Context | Context |
| Distinct new evidence while delivery is pending | Escalations requeue | Also queue new evidence, marking older items for review |
| Exact replay | No duplicate | No duplicate |
| Separate receipt and gate stages | Use separate commands | Optional in the same invocation, disabled by default |

`watch` always selects proactive scoring and notification policy for this pass. The policy field changes which alerts `run` queues. It never enables transmission. Normal reminder intervals still apply. An upstream `suspicious: true` flag is useful when a low-severity operation warrants immediate attention. An unclassified, unflagged record is not a security detection.

## Deliver and verify

1. Read `pending`, including earlier windows, and `delivery_status.details`. Use only one preauthorized route per alert. Respect review holds, leased items and backoff. A local inbox requires an actively monitored handoff. It cannot page anyone.
2. For a host connector, follow [receipt handling](delivery.md). A chat response, an HTTP success code or a local preview cannot substitute for acceptance of the exact alert ID.
3. For an incident receiver that implements the documented contract, preview `deliver`, review the full destination and scope with the operator and keep the approved fingerprint outside the model. A trusted runner with explicit permission may append `--route "$ROUTE" --send --confirm-route "$APPROVED_ROUTE"` to `watch`. The route flag alone previews locally and skips gate evaluation. Delivery errors also prevent new holds during that pass. Store the bearer credential in the runner's secret store. Never supply arbitrary URLs from a finding. Exclude email and email fan-out.
4. An optional, separately approved [application gate](session-holds.md) runs after delivery. Only the dedicated trusted host can add `--gate-dir "$GATE"`. No application integration means alert only. A short hold generates a second notice. The approved HTTPS path attempts it immediately. For a host channel, process the new pending notice through that approved channel.
5. Use provider-native paths for urgent delivery during runner outages. For example, see [GuardDuty notifications](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html), [Azure Monitor action groups](https://learn.microsoft.com/en-us/azure/azure-monitor/alerts/action-groups) and [Google Cloud log-based alerts](https://docs.cloud.google.com/logging/docs/alerting/log-based-alerts). Review every downstream action and keep it non-email.

## Read the result

| Signal | Duty action |
|---|---|
| `watch` exit 0 | The pass found no urgent open cases, unconfirmed alerts or reported execution trouble. Review lower-priority cases and `boundaries`. A quiet result has limited scope. |
| Exit 2 with a report | Process evidence and delivery now. The job can succeed operationally while reporting an urgent open case. Avoid retry storms. A standard `run` or pilot can return 0 with a P1. |
| Exit 3, no parseable report, timeout or missed heartbeat | Escalate independently, retrieve `status` and `pending` from the existing ledger and reconcile receipts before retrying. Check both stores if a gate is enabled. |
| `frontline` | Verify urgent case IDs, earliest receipt target, outstanding delivery and next action. The next expected window is calculated from policy. It cannot verify the host schedule. |
| `boundaries` | Compare declared assets, verified and missing required feeds, owner and deployment baselines with the actual inventory. An empty asset list can leave entire services unobserved. |
| `watch_errors`, `notification_passes` | Inspect delivery failure, partial batches, route mismatches or a skipped gate. For accepted deliveries compare `attempted_at`, `confirmed_at` and `queue_to_receipt_seconds`. Use the approved fallback and the same alert ID. A timeout can leave acceptance uncertain. |
| `confirmed_deliveries` | Count of successful receiver confirmations in this pass. `external_actions` counts confirmed deliveries only. The separate `session_response` records local decisions. If `queue_verified_after_actions` is false, refresh `pending` before retrying anything. |
| `session_response` | Off, unverified or evaluated. A recorded hold still requires application-side confirmation. Inspect expiry, any early release and its alert receipt. |

Check `health --state-dir "$STATE"` independently. The default heartbeat deadline is two intervals plus 60 seconds. A host watchdog should also catch missing processes, broken output and a failed monitor itself. Use an independent alarm when its own deadline expires. Avoid concurrent collection and preserve pending alerts during recovery.

## Brief for a scheduled AI reviewer

> Use monitor-infra-security for one authorized window. Read the approved result or run the fixed collection command. Do not change permissions, enable a route or authorize a hold. Lead with urgent evidence and any unconfirmed delivery. Include the UTC window, scope, owner role, outcome, evidence references, plausible explanations, immediate check, proposed mitigation, validation and rollback. Identify missing coverage, stale data and missed runs. Verify reported holds against trusted application evidence. Use only the approved non-email channel. Stop after this pass.

Use a deterministic runner for collection and immediate dispatch whenever practical. Keep raw evidence, the app gate, approval file, scheduler and receiver credentials outside model access. An agent that cannot run Python can still interpret a minimized report.
