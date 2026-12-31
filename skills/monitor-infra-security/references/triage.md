# Triage and response

## Decision order

1. Establish the window, source identity and freshness. Separate the security incident from any telemetry failure. Keep usable positive evidence even when other sources fail.
2. Confirm the actor and result. A denied request, challenged login or started deployment does not establish a successful change. A provider finding records a detection. Assess intent separately.
3. Join on immutable actor IDs within the same scope and deliberately shared realm. Check session IDs, change tickets, deployment digests, dependencies and actual effective permissions in the authorized evidence system. A time correlation is a lead.
4. Rank immediate risk before routine work. Explain the impact on this asset, which facts justify escalation, the plausible benign alternative and the next decisive check.
5. Escalate through the approved route. Retain evidence and owner handoff. Validate containment, recovery and recurrence before closure. Update the approved policy only through the operator's change process.

## Priority model

These defaults are local routing heuristics. They are neither probability estimates nor a standardized severity scale. Preserve the vendor severity and confidence separately. The authoritative numeric rules are in [triage.py](../scripts/triage.py).

| Priority | Points | Default handling |
|---|---:|---|
| P1 | 85–100 | Immediate incident-owner review. Prioritize active harm, credible compromise sequences, critical provider findings and high-impact artifact drift. |
| P2 | 60–84 | Immediate investigation or coverage repair. Verify reach, affected identity and containment options. |
| P3 | 30–59 | Proactive mode queues these cases immediately. Standard mode queues selected suspicious signals. |
| P4 | 0–29 | Record for context and trend review. A matching approval alone is informational. |

- Examples of starting weights include suspicious sign-in 62, role change 48, logging disabled 70, unusual transfer 58, artifact mismatch 78 and suspicious access followed by a sensitive action 91. A provider finding starts at 5, 19, 39, 66 or 88 from informational through critical. A coverage gap is P2 at 70.
- Production adds 8. High or critical dependency adds 5 or 10. Internet exposure adds 8 and sensitive data adds 7 for relevant event classes. A positive known-exploited vulnerability match adds 18. A verified affected version with that match has a P2 floor. Unknown applicability caps vulnerability priority at P3, and a reported unaffected version at P4. Confirm scope and backports before recommending change.
- Direct provider severity can raise a base. Unsuccessful attempts cap at 49, unknown outcomes at 69, low-confidence signals at 79 and most events without evidence of direct impact at 84. The report lists the actual adjustments, including caps.
- A successful sign-in outside a trusted network or an expected service target becomes suspicious. Five distinct failed sign-ins for an actor within ten minutes produce a burst signal. A later success in that window raises priority. A successful risky sign-in or corroborating success followed within 30 minutes by a sensitive change, workload access, unusual transfer or equivalent action creates a separate sequence.
- The failure window is per scope and identity realm. Five distinct accounts failing from one usable origin raise a P2 signal by default. A success must match both that origin and a previously targeted identity. Verify shared egress, devices and initiating applications. A repeated failure pattern cannot establish a particular attack technique on its own. [Microsoft investigation guidance](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-password-spray)
- Repeated incomplete MFA attempts use a separate counter. Five in ten minutes trigger access review. An ensuing successful sign-in increases urgency. Review expiration, device loss and legitimate retries, then confirm whether the prompts were expected. A normal MFA challenge or known policy denial does not count as a credential failure. The [source reference](sources.md) lists supported thresholds and exceptions.
- A missing workload is a visibility gap. A running image outside its approved set begins at 79 points. An untracked deployment begins at 38. Compare the immutable digests independently of the release event. A returning workload does not settle the prior incident.
- Logging and backup risks for one actor within 30 minutes create a recovery case. An unapproved pipeline or credential change followed by deployment creates a release case. Exact change matches remain evidence in identity investigations. Unverified deployments may be legitimate.
- The helper queues P1 and P2 cases immediately at the end of a successful transaction. Risky sign-ins, root activity, compromised-account signals, bursts, successes after failures, identity sequences and workload access also qualify at lower scores. When a single sequence covers all evidence for an equal or lower priority signal, one notification can represent related cases. Do not interpret case counts as an attack count.

[Application and Treasury controls](applications.md) add source-flagged events, exact revision checks and independent workflow findings. The [watch pass](watch.md) also queues P3 cases and fresh evidence. A signal can require immediate notification even if an upstream control blocked it. Only a separate [session gate](session-holds.md) can respond, with additional evidence and prior authorization. A score alone never authorizes action.

For a manual review, use the same priority bands and evidence rules. If inputs are too thin for precise scoring, report a qualitative priority with its assumptions. A verified ongoing business impact can warrant escalation outside the default score. Explain any override and keep the original decision visible. Do not silently downgrade credible active harm because of an approved change or a quiet feed.

## Current state and closure

New, updated, escalated and reopened cases take precedence over an unchanged backlog. A verified delivery can be followed by a reminder after the configured interval. A provider closure, expired local evidence or a restored feed moves the case to a verification state. Lack of evidence is insufficient for automatic resolution. The summary samples up to eight references, retaining current causal evidence and accounting for late arrivals. A late event can reopen a resolved case even when the event predates the latest visible activity. Investigate the complete timeline in the upstream store.

| Evidence | Check now | Proposed response if confirmed | Verify recovery |
|---|---|---|---|
| Suspicious login then new authentication method or grant | Confirm identity out of band, review session, token audience and exact grant | Revoke the affected sessions, remove unrecognized persistence and replace only affected credentials | Test approved access, rejection of old access and absence of follow-on grants |
| Integration identity reaches a new service | Verify tenant, expected audience, new secrets or certificates, and downstream access | Restrict the affected integration, preserve configuration, review dependent workloads and unauthorized grants | Test replacement credentials, intended audiences and application health |
| Release drift or runner concern | Match running digest with trusted provenance and approval | Hold that artifact, isolate the runner if needed and use a known-compatible build | Verify digest, dependencies, migrations and health before full rollout |
| Possible data loss | Verify transfer completion, volume, destination and legitimate jobs | Restrict the narrow session or destination and involve the data owner | Check egress stopped and legitimate flows still work |
| Audit and recovery controls degrade together | Preserve external evidence and check intact backups, keys and owner actions | Escalate, protect a known-good copy and isolate affected identities | Confirm independent log delivery and a successful isolated restore |
| Delivery or collection failure | Identify the last verified interval, permission change, clock skew or cap | Use an independent source and repair the narrow read path | Replay the gap, verify the next complete window and reconcile receipts |

## Minimum incident brief

Start with the urgency, what happened, owner role and decision needed now. Include observed UTC times, aliases, case and evidence references, asset context, outcome, confidence, plausible alternatives, business impact, gaps and delivery receipt state. Follow with conditional containment, durable repair, a health check and a rollback or recovery route. State clearly when no change was applied. Use only authorized, redacted evidence.

If the runner is unavailable, keep a protected host-side checkpoint per source, record the uncovered intervals and deduplicate by source plus immutable event ID and revision. Never advance a partially read source. If no durable state exists, mark the review as a snapshot and do not promise reliable deduplication.
