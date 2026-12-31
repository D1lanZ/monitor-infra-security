# Optional application session holds

**Default off.** This is a local, single-host integration for an application you control. It adds a temporary restriction to one authenticated human session. An organization must authorize the integration, two independent sources, a verified non-email route and the exact session in advance. No hold follows from installing the skill, selecting a cadence, enabling a provider, viewing a drill or receiving a high score.

The gate cannot terminate existing requests, end a stream, revoke a bearer credential, change a provider account, reach an unintegrated application, block an IP or change a payment. Each protected request must consult the gate after normal authentication. Keep provider-native prevention and incident response in place. AWS role revocation can have a broader effect, and applications can retain separate sessions. Review [AWS role session guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html), [Microsoft session revocation guidance](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access) and [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

## 1. Test without infrastructure

From the extracted skill on a POSIX system with Python and SQLite, run the isolated integration tests.

```sh
python3 -B -m unittest discover -s scripts -p 'test_session_guard.py' -v
```

The tests use disposable stores, a simulated clock, invented evidence, in-process WSGI requests and a mock receiver. Verify an accepted alert precedes the hold, an unrelated authorized session still works, ordinary permission checks remain intact, and release and expiry restore the previous authorization decision. A skip on an unsupported platform provides no assurance. Use alert-only mode there.

## 2. Establish trust boundaries

- Use one trusted POSIX host, reliable UTC time, a private directory on local storage, owner-only mode 0700 for directories and 0600 for data. SQLite must use rollback journals. Keep both stores on a reliable local filesystem. Keep state, configuration, backups and operator approvals outside the skill and repository.
- The operator, application process, local runner and authorized exporters are trusted. The reference gate requires the same effective OS owner. Separate write privileges with a restricted supervisor or sandbox. Do not give a model, log producer or untrusted application an arbitrary shell under this account. File checks and the approval fingerprint do not protect against a compromised owner. If the host cannot enforce this separation, use alerts only.
- Keep application session material private. At session creation generate an independent non-secret correlation alias of the form `sess-` plus 32 random lowercase hexadecimal characters. Never use or derive it from a bearer token. Never accept that alias, role, realm, actor or resource from a client header. Never reuse it. Reauthenticate and issue a new session on a privilege change.
- Install [the read-only gate module](../scripts/session_gate.py) with the application. After authentication, call `held` using server-owned attributes on **every** protected request. True denies this request. False continues normal permission checks. `GateUnavailable` requires a reviewed failure path and a separate operational alert. The WSGI integration below calls an application-owned handler on uncertainty. Document your failure policy before activation.

```python
from session_gate import SessionHoldMiddleware

# Authentication middleware must create app.security_context on the server.
# The ordinary application must still enforce its normal permissions.
protected = SessionHoldMiddleware(
    application,
    gate_directory,
    context=lambda environ: environ.get("app.security_context"),
    on_unavailable=incident_handler,
)
```

The trusted context mapping contains only `monitor`, `scope`, `realm`, `actor`, `resource`, `session_ref` and `session_class`. Return `None` only when the ordinary authentication path will handle an unauthenticated request. Use `standard-human` exclusively for an individually controlled, nonprivileged interactive session. Classes `emergency`, `privileged`, `service`, `workload`, `shared` and `recovery` never receive the restriction. Unknown classes cause an unavailable decision. A missing session context on an authenticated route is an integration fault. Confirm every route is covered, including alternate APIs.

## 3. Prepare the two sources

Use two separately controlled, mandatory `normalized` file exports. Put their IDs in `required_sources` in the same scope and give them the same explicit, verified `realm`. Use distinct regular files. Ensure separate provenance, identities, collection credentials and integrity controls. Different filenames alone cannot prove independence. The [sample policy](../assets/demo/session/config.json) shows the field layout.

| Evidence | All conditions required |
|---|---|
| Identity | `account_compromise`, outcome `observed` or `success`, high confidence, high or critical severity |
| Application | A later `data_exfiltration` or `approval_bypass` exactly as approved, explicit `success`, high confidence, high or critical severity |
| Pair | Both sources explicitly report the same canonical actor, resource, non-secret session alias, scope and realm. Both records are active, present in the current complete exports, strictly ordered, after approval and at most 300 seconds old. |
| Current case | An unresolved P1 identity sequence with matching evidence, no reported coverage gaps and no containment or monitoring disposition. Recent emergency access on the actor also prevents a hold. A verified receipt must match the current alert before action. |
| Time | Both source checkpoints and the latest review are at most 60 seconds old. The hold ends at the earlier of the decisive event time plus 30–300 approved seconds and the end of the authorization window. Never extend on replay. |

Run an authorized first window, verify both exporters, test enforcement in a nonproduction integration and verify alert receipt. For a stale, ambiguous or unsupported case escalate to the responsible role immediately. Never weaken a source requirement to create a match.

## 4. Operator enrollment

Only the trusted operator performs these steps. The AI reviewer may explain the output. Keep the approval file, gate and command privileges outside the model. Use the private absolute paths for the existing `STATE`, a new sibling directory `GATE` and the separately prepared `APPROVAL` file.

```sh
python3 -B scripts/monitor.py guard init --state-dir "$STATE" --gate-dir "$GATE"
```

Initialize once per ledger. In a private owner-only copy of the [disabled template](../assets/session-approval.example.json), supply the real monitor, scope, realm, canonical actor, application resource and exact alias. All except the session alias use the ordinary service-alias format. Set the two trusted source IDs, one eligible action, operator ticket, UTC validity of at most one hour and duration. Set the two attestations true only after verifying independence and integration. The [schema](../assets/schemas/session-approval.schema.json) checks shape. The runner also checks the attestations, monitor, source binding, time, session class and current policy.

```sh
python3 -B scripts/monitor.py guard preview --state-dir "$STATE" --gate-dir "$GATE" \
  --policy "$APPROVAL"
```

Preview records no grant. Compare the entire private file, service, session, operator approval, deployment and scope against the independent authorization. Review the fingerprint outside the model. Save the exact authorized fingerprint as `APPROVED_FINGERPRINT` and the approval reference as `APPROVAL_REF`. Do not automatically pass the preview output into approval.

```sh
python3 -B scripts/monitor.py guard approve --state-dir "$STATE" --gate-dir "$GATE" \
  --policy "$APPROVAL" --confirm "$APPROVED_FINGERPRINT"
```

The approval is single-use. The operator can enroll at most an hour before the start. A completed approval cannot be renewed for the same session. Enrollment stores pseudonymous bindings. It does not restrict access. Changing a policy requires review. Never replace the gate or state to bypass a prior decision.

## 5. Apply, verify and undo

A trusted host may add `--gate-dir "$GATE"` to a [reviewed watch invocation](watch.md). In the approved HTTPS mode, it attempts ordinary delivery, evaluates previously enrolled sessions and attempts delivery of any hold notices. A route preview or delivery error skips new hold decisions. When combining HTTPS and the gate, include all configured scopes in the approved route or keep separate trust boundaries. With a host connector, deliver the matching P1 first and record its verified receipt, then invoke the separate evaluation below promptly. Use one writer and prevent overlapping runs.

```sh
python3 -B scripts/monitor.py guard evaluate --state-dir "$STATE" --gate-dir "$GATE"
python3 -B scripts/monitor.py guard status --state-dir "$STATE" --gate-dir "$GATE"
python3 -B scripts/monitor.py pending --state-dir "$STATE"
```

A recorded hold and its durable P1 notice commit together. Process the notice through the approved channel. A failed second receipt remains pending and requires immediate fallback. Use `history` and application logs to verify access denial and confirm unrelated users are unaffected. Never claim the application enforced a hold from a ledger entry alone. `guard status` shows the newest 100 approvals and indicates when older entries exist. Gate records persist for replay prevention. Protect them under the organization's retention policy.

The application computes expiry on each request even if polling stops. A trusted operator can cancel an unused approval or release an active hold early with an independently reviewed ticket. No action changes the ordinary authentication result.

```sh
python3 -B scripts/monitor.py guard release --state-dir "$STATE" --gate-dir "$GATE" \
  --id "$APPROVAL_REF" --review "$REVIEW_TICKET"
python3 -B scripts/monitor.py pending --state-dir "$STATE"
```

Deliver the release notice and verify the application decision with the incident owner. A release does not close an incident. On storage failure, clock regression, restore, suspected local compromise or divergent stores, stop evaluation, alert independently and coordinate recovery with the application owner. Do not replay old approvals. The ledger backup excludes the gate. Keep the application in its reviewed recovery mode until current sessions, gate state, approvals and alert receipts are reconciled.
