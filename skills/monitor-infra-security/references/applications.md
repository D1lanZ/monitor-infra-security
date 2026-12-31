# Applications, sensitive data and Treasury

Use an audited, server-generated source. File examples are fictitious and use a fixed simulation clock. Keep sensitive material in its system of record. Pass opaque aliases only. Do not include session credentials, customer details, messages, balances, bank details, account numbers or payment instructions.

## What qualifies

| Upstream observation | Normalized category | Immediate review |
|---|---|---|
| Emergency identity used | `emergency_access` | Check the incident, custodian and recovery path. Never hold this identity automatically. |
| App grant outside the allowed list | `unapproved_consent` | Verify the client, scopes and downstream token use. |
| Routing rule outside approved destinations | `unapproved_forwarding` | Confirm the rule, creators, delegates and possible downstream exposure. |
| Export flagged by a classification or destination policy | `restricted_export` | Confirm authorization, exact dataset, actual destination and completion. Useful for sensitive reports, health records or customer exports. |
| Confirmed bypass of required independent review | `approval_bypass` | Confirm policy, exception and actual impact with the process owner. |
| A source flags another unusual action | `suspicious_activity` or Boolean `suspicious` | Review the evidence even if the action failed. Do not infer success. |
| Batch integrity mismatch | `payment_file_mismatch` | Compare the approved version, bank status and release path. A blocked batch does not establish settlement. |
| Beneficiary details changed | `payee_change` | Independently verify the exact revision and any affected instructions. |
| Payment progression | `payment_submitted`, `payment_approved`, `payment_released` | Routine steps supply context. Alert on a correlation, upstream flag or medium or higher severity. |

Never mark all exports or consent operations suspicious indiscriminately. The trusted producer is responsible for classifying a policy breach. The skill evaluates the supplied event categories, outcomes and relationships. It does not inspect message contents, compute payment totals or connect to a banking service.

## How records join

Use a unique, stable event ID for each operation. The producer supplies canonical `actor` identities. A matching display name, address or network is insufficient. Correlation requires matching scope and trusted realm. A source without a shared realm remains separate. To join two feeds, configure an explicit equal realm only after verifying that their identifiers mean the same thing. Assign separate realms to conflicting namespaces.

- `session_ref` is a non-secret alias generated for exactly one authenticated session. It must be impossible to use it to sign in. Different explicit aliases cannot form one identity sequence. Without a session alias, an identity correlation alone never permits a hold.
- The report uses `session_match` to distinguish `same-alias`, `different-alias` and `identity-only` without disclosing the session. This compares the anchor and subsequent operation. An absent field means no comparison is reported. Different sessions need independent review.
- `payment_ref` identifies one immutable payment or batch revision. `beneficiary_ref` identifies one exact beneficiary revision. Reissue the corresponding alias whenever instructions change. Aliases begin with a letter and use at most 63 letters, digits, dots, underscores or hyphens. The ledger keeps keyed references.
- A successful beneficiary change followed by a successful payment stage using the exact changed revision raises `payee_then_payment`, even if the actors differ. A successful submission followed by successful approval of the same transaction by the same identity raises `self_approval`. Both remain visible when they occur together.
- The default correlation horizon is 30 minutes. Adjust `thresholds.sequence_minutes` between 1 and 120 after reviewing normal workflow timing. Both events must be active and strictly time ordered. Failed, blocked, unknown and merely observed stages cannot establish these payment sequences. Long settlement cycles need a separate upstream reconciliation control.
- Missing transaction or actor fields on a payment step and missing beneficiary revision on a change create coverage gaps. Include `beneficiary_ref` on each linked payment step for the payee check. Its absence limits that join. Reusing a payment alias across unrelated revisions can cause a false match.

## Rehearse

```sh
python3 -B scripts/monitor.py demo --scenario treasury
python3 -B scripts/monitor.py demo --scenario session
```

In the [Treasury fixture](../assets/demo/treasury/payment-log.json), an independently logged [beneficiary revision](../assets/demo/treasury/change-register.json) matches a submission and approval by one actor. Another pair uses separate actors and remains quiet. A blocked export and a blocked file mismatch require review without implying loss. The [application fixture](../assets/demo/session/config.json) demonstrates a separate user session, a source-reported compromise, transfer activity and SaaS controls.

For a financial concern, involve payment operations and an independent controller. Verify changed details through a previously trusted contact path. If funds may have moved, immediately contact the financial institution via its established fraud channel and follow the organization's incident process. Check for duplicate settlement before recovery. See the [Queensland Audit Office on independent verification](https://www.qao.qld.gov.au/resources/blog/are-your-everyday-internal-controls-strong-enough-prevent-fraud-attempt) and [Australian Cyber Security Centre recovery guidance](https://www.cyber.gov.au/guidance/recover-from-business-email-compromise). The skill never approves, pauses, releases or reverses a payment.
