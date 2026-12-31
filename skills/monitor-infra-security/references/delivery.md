# Alert delivery

Collection, review and delivery are separate. `run` only queues alerts and displays the report. The HTML page cannot send. Choose **one** delivery mechanism per scope. A scheduler must inspect operational failures independently. No email may be sent, scheduled or triggered downstream.

The [watch command](watch.md) can run a preauthorized intake pass after committing the queue. When an application hold or early release is recorded, the ledger also creates a separate P1 notice with the original case reference, action time, approval reference and original expiry. Treat each notice as a historical fact even if the incident has since closed. Its receipt is independent of the initial incident receipt. Verify the current decision with the application owner.

## Before delivery

1. Require explicit operator authorization covering the destination, permitted scopes, non-email behavior, fields, cadence, retries and credential boundary. Never infer permission from a configuration file, token, log or prior preview.
2. Check that the receiver is an approved incident system. Verify that downstream workflows cannot trigger email or unapproved remediation. If this is uncertain, keep delivery pending and surface it locally.
3. Read the current queue and case state. `pending` returns `delivery_details`. A collection or saved review puts this map in `delivery_status.details`. A missing entry means no recorded hold or attempt. Respect the holds below. Reconcile anything already sent by another process before retrying.
4. Keep one route owner per alert ID. Require receiver-side deduplication. A timeout can follow acceptance. Reusing the same immutable ID allows safe retries when the receiver implements that contract. [AWS guidance on idempotent retries](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/)

```sh
python3 -B scripts/monitor.py pending --state-dir "$STATE"
```

| Status or hold | Handling |
|---|---|
| `superseded` | A later notification exists for this case. Review the latest evidence and reconcile the earlier item. |
| `grouped-review` | A stronger active case now covers this signal. Check the parent and any earlier handoff. |
| `review-case-first` | The case has resolved, requires verification, changed material context or cannot be confirmed. Review before handoff. |
| `outside-route` | A different authorized scope is needed. Do not widen the route automatically. |
| `route-changed` or `review-delivery-first` | Review acceptance and the approved route. A retry reset requires an operator ticket. |
| `in-flight`, `backoff` or `batch-limit` | A worker has a lease, the retry time has not arrived, or the batch is full. Recheck on a later invocation. |

## Option A · Host connector

Use a preauthorized non-email connector that can deduplicate on `id` and confirm acceptance for that exact ID. Use the role, priority, scope, asset alias, time, signal summary and only necessary references. Keep secrets, raw logs, literal identifiers and unrestricted access links out of the handoff. If the connector cannot establish acceptance, retain the alert. Check the destination before any repeat attempt.

Record a verified receipt alias such as `DEL-204` only after positive acceptance. An accepted handoff does not resolve the case.

```sh
python3 -B scripts/monitor.py ack --state-dir "$STATE" \
  --id "$ALERT_ID" --receipt "$VERIFIED_RECEIPT_ALIAS"
```

## Option B · Dedicated HTTPS incident intake

Use only with a receiver implementing the contract below. Ordinary webhook endpoints may use different authentication and receipt formats. Copy [the route example](../assets/route.example.json) outside the skill into a trusted private location. `ROUTE` names the absolute path. Set a stable monitor alias, route alias, explicitly approved scopes and a fixed HTTPS endpoint. Include `monitor` for authorized monitor-wide health alerts. Trust only reviewed DNS, certificate authorities and egress paths. Keep private information and tokens out of the URI.

The first command is a **local preview**. It does not make a network request. Check the endpoint, scopes, affected cases, held entries and exact proposed payloads. The sample uses a reserved, disabled destination.

```sh
python3 -B scripts/monitor.py deliver --state-dir "$STATE" --route "$ROUTE"
```

The fingerprint covers the canonical route definition. It detects a changed configuration. It does not authorize delivery, authenticate the operator or pin a TLS certificate. Keep the approved fingerprint in separately protected host configuration. Never compute approval by piping a fresh preview into a send command.

Only a host with explicit authorization for this precise route may run the following command. Supply `MONITOR_DELIVERY_TOKEN` via a dedicated secret manager to that delivery process only. Keep tokens out of prompts, shell history, CLI arguments, policies and reports. The scoped bearer token must use 16–4,096 characters from the supported token alphabet. No real credential is bundled.

```sh
python3 -B scripts/monitor.py deliver --state-dir "$STATE" --route "$ROUTE" \
  --limit 10 --send --confirm-route "$APPROVED_FINGERPRINT"
```

- The client uses a direct HTTPS POST on port 443 with certificate and hostname verification. It declines redirects, embedded credentials, query strings, fragments, alternate ports and path traversal. Use a lowercase DNS host and simple path. It does not use configured HTTP proxies. Use a trusted host connector if a proxy or different authentication is required. [Python HTTPS connection behavior](https://docs.python.org/3/library/http.client.html#http.client.HTTPSConnection)
- The JSON request carries `version`, `alert_id`, `route`, monitor and case aliases, UTC queue time, priority, points, scope, owner, asset, title, outcome, confidence, reason, verification and conditional containment. Category, gap codes, uncovered times, export time, prior checkpoint, affected workload count and up to 20 affected workload aliases are included when available. Evidence is limited to eight references with source, category, time and outcome. No raw event, IP, subject ID, digest, unrestricted text or operator ticket is forwarded. The local preview is authoritative.
- The bearer credential is sent in the Authorization header. `Idempotency-Key` equals `alert_id`. The receiver must durably accept or retrieve the same handoff on replay, never create a second incident from a repeated ID, and return the same unique receipt alias.
- Acceptance requires HTTP 200, 201 or 202 and an `application/json` body up to 8 KiB. The Boolean must be true, the ID must match and the receipt must be a nonpersonal alias beginning with a letter. Replace the illustrative alert ID with the exact received value.

```json
{"accepted":true,"alert_id":"0123456789abcdef0123","receipt":"DEL-204"}
```

## Failures, retries and review

The queue survives a tool error or crash. A send handles up to 10 eligible items by default, adjustable from 1 to 20. A 90-second per-alert lease limits overlap. The receiver remains responsible for idempotency. Only one attempt per eligible alert occurs in an invocation. Network errors, HTTP 408, 425, 429 or 5xx allow bounded retries on later invocations. Delays start at 60 seconds and double, honoring longer supported numeric `Retry-After` values. Five attempts require review. Unsupported retry dates, certificate errors, redirects, unexpected replies and unverified receipts are held. Alert independently on failure. A queued or attempted handoff is never proof of acceptance.

If a receipt arrived despite a timeout, record it with `ack` after verification. For an operator-approved retry following reconciliation use `reset-delivery`. It does not transmit. Use `retire` only for a documented undelivered item after case resolution or confirmation of a newer handoff for the same case. Neither action fabricates a receipt. An active lease blocks reset or retirement.

```sh
python3 -B scripts/monitor.py reset-delivery --state-dir "$STATE" \
  --id "$ALERT_ID" --review "$REVIEW_ALIAS"
python3 -B scripts/monitor.py retire --state-dir "$STATE" \
  --id "$ALERT_ID" --review "$REVIEW_ALIAS"
```

These are alternative decisions. Preserve the operator's evidence in the authorized incident system. Review `history` and `pending` after each change. Delivery success here establishes receiver acceptance only. Verify responder engagement separately.
