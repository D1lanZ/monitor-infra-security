# Deployment recipes

Start with a controlled environment. Run the [offline lab](../examples/try_watch.py), open a drill and choose the smallest trust boundary whose owners can confirm the expected assets and events. Complete the [guided pilot](../skills/monitor-infra-security/references/setup.md) before any recurring job.

## Choose a useful first boundary

| Starting point | Connect first | Then prove |
|---|---|---|
| Small software team | GitHub organization audit exports, CI/CD deployments, one application audit feed | A protected-branch change appears, the approved release remains quiet and an unexpected running digest is flagged |
| Cloud operations | Every authorized account, region, subscription, tenant or project with provider detections and identity audit | A known low-risk change appears, an unavailable region is visible and a repeated export generates no duplicate |
| On-premises or hybrid | Normalized identity, endpoint, network, SaaS and backup alerts from the SIEM | Missing one required feed raises a coverage issue and restoration leaves an auditable verification step |
| Data-sensitive service | Application controls, restricted export signals, identity risk and independent access logs | A blocked export stays distinct from confirmed transfer. A separate user session is unaffected. |
| Treasury | Payee revision register, payment workflow and file-integrity controls | Two identities approving normally remain quiet. A self-approval and a recent beneficiary change both reach the queue. |

## Attach the host

Run `python3 -B monitor.py setup` in a terminal or start the installed skill in the host. A private `next-steps.md` contains the command for that workspace. Use an existing trusted host scheduler with absolute paths, one writer and persistent local state. Keep the scheduler's execution identity separate from general interactive AI access.

1. Confirm the runner can read every expected feed without write privileges. Validate each source in `doctor`. Review a known event at the source and in the local evidence.
2. Run the first supervised window. Count verified windows and reconcile missing assets, owners, scopes and digests. Confirm the same input does not duplicate alerts.
3. Test a permitted incident receiver in its controlled test environment. Approve its exact scope and route independently. Verify one receipt and duplicate handling. A local-only queue cannot wake responders.
4. Observe two real host runs, verify the cadence against the host log and monitor the heartbeat from a separate process. Exercise a missed run and an interrupted exporter. Retain direct provider escalation while the monitor recovers.
5. Measure source lag, time to collection, queue delay, receiver confirmation and actual responder acknowledgement separately. Compare the slowest credible path to the required response time. Split slow sources or add a native event trigger if needed.

For optional containment, complete the separate [application integration and operator rehearsal](../skills/monitor-infra-security/references/session-holds.md). The default collection command cannot initiate holds. Do not substitute an organization-wide access revocation.

## Ready to rely on this boundary?

- All expected feeds have recent complete windows and the owner can explain what remains outside coverage.
- A synthetic positive, a benign near match, replay, a missing export and recovery behave as expected.
- The independent alarm catches a failed host and the assigned role receives and can find an approved alert.
- The service owner can restore a private ledger, reconcile unconfirmed receipts and prevent duplicate retries.
- Each optional application hold is authorized independently. Expiry, release, separate sessions and gate failure behavior have been tested in that deployment.

Record unverified items as open work. Refresh this evidence after changing a source, role, receiver, policy, host or application.
