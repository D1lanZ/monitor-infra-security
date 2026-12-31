# Data sources and policy

## Trusted policy

Use [the small file example](../assets/policy.example.json), [cloud selectors](../assets/cloud.example.json) or the [synthetic multi-source drill](../assets/demo/config.json) as a starting point. Use the [policy schema](../assets/schemas/policy.schema.json) for editor validation. The helper rejects unknown policy keys and enforces additional time, identifier and cross-source checks. A source definition is a trusted operator decision. Do not build it from a log message, link or ticket comment.

| Field | Meaning |
|---|---|
| `version`, `monitor` | Use version 1 and a stable, nonidentifying monitor alias. Each ledger belongs to one monitor. |
| `scopes` | Map each authorization boundary to its context. Avoid grouping unrelated tenants or customers. |
| `environment`, `criticality`, `exposure` | Choose `prod/staging/dev/unknown`, `critical/high/standard/low/unknown` and `internet/internal/isolated/unknown`. |
| `owner`, `sensitive` | Use a service or response-team alias and a Boolean for sensitive data. Leave unknowns unspecified. |
| `assets` | Within a scope, map an exact native resource ID to an object with `alias` and optional context overrides. The scope supplies defaults. |
| `required_sources` | Array of source IDs required in that scope, derived from an independent inventory. An omitted required feed creates a coverage case. |
| `expected_signin_cidrs` | Optional strict CIDRs for a scope with a documented sign-in boundary. A successful sign-in outside this list merits review. Account for VPNs, roaming users and proxy egress before adopting it. |
| `workload_targets` | Map exact service-principal IDs to arrays of expected resource IDs. Applies to successful sign-ins with matching actor IDs. Example `{"integration-1":["billing-api"]}`. Unlisted identities have no target restriction. |
| `sources` | Nonempty array. Each has a stable unique `id`, `scope`, `kind`, and `input` of `file` or `cli`. File mode requires `path`, absolute or relative to the policy. The input kind, scope, identity realm and cloud selectors bind to that ID. |
| `realm` | Optional identity namespace on a source. By default correlation stays within that source. Share a realm only for equal, immutable actor IDs in the same scope. Normalize identifiers upstream. Never join on display names or a shared IP. |
| `changes` | Trusted narrow approvals described below. Use an empty array if none are verified. |
| `kev` | Use `{"path":"kev.json"}` for a cache produced by the [optional refresh command](threat-context.md). For an independently retrieved file, supply the local [official CISA KEV mirror](https://github.com/cisagov/kev-data) JSON with an operator-verified fetch time, e.g. `{"path":"feeds/known_exploited_vulnerabilities.json","checked_at":"2026-12-01T11:45:00Z"}`. Replace the time with the actual successful check. After 48 hours the helper reports a gap while retaining positive matches. Never infer safety from absence. |

Aliases start with a letter followed by up to 62 letters, digits, hyphens, underscores or dots. Use an ASCII role or service alias for all reportable labels. Never put credentials in the configuration.

| Integer setting | Default | Range |
|---|---:|---:|
| `interval_minutes` | 5 | 1–1,440 |
| `initial_minutes` | 60 | 1–10,080 |
| `overlap_minutes` | 30 | 1–1,440 |
| `max_catchup_minutes` | 1,440 | 5–10,080 |
| `stale_minutes` | 15 | 1–1,440 |
| `remind_minutes` | 60 | 5–1,440 |
| `delivery_sla_minutes` | 10 | 1–1,440 |
| `limit` | 2,000 | 10–20,000 |

Set catch-up at least as large as the initial window, overlap and interval. The interval sets the expected heartbeat. The host must supply a schedule. A source can override `stale_minutes` and `limit`.

### Correlation thresholds

The optional top-level "thresholds" object accepts these integers. Use [the baseline example](../assets/inventory.example.json) and document the reason for local tuning. Validate changes against known incidents and legitimate activity before rollout.

| Key | Default | Range |
|---|---:|---:|
| failed_signins | 5 | 3–40 |
| incomplete_mfa | 5 | 3–40 |
| distinct_identities | 5 | 3–40 |
| failure_window_minutes | 10 | 1–60 |
| sequence_minutes | 30 | 1–120 |

### Approved changes

Use `ticket`, `source`, `scope`, exact `actor`, exact `resource`, `category`, `start`, `end` and, for deployments, an independently verified `artifact` digest. See the [drill](../assets/demo/config.json). Windows must be positive and at most 24 hours. No wildcard matching. Eligible classes are deployment, pipeline, network, role, credential, MFA or logging changes. A missing release digest cannot match. A digest conflict under an otherwise matching release becomes `artifact_mismatch`. Native deployment audit events often lack a digest. Use the normalized release feed for artifact verification. The helper compares a supplied digest with policy. The pipeline or a trusted verifier is responsible for signature and provenance validation.

## File inputs

Prefer a complete JSON envelope written atomically by a trusted exporter. A quiet window must include the source and timestamps with an empty records array. Set `complete` only after all pages and partitions have been retrieved. Use explicit UTC timestamps or offsets. The example illustrates the shape with synthetic data.

```json
{
  "source": "security-feed",
  "from": "2026-12-01T11:00:00Z",
  "through": "2026-12-01T12:00:00Z",
  "complete": true,
  "records": [
    {
      "id": "finding-17",
      "time": "2026-12-01T11:55:03Z",
      "category": "unusual_transfer",
      "outcome": "observed",
      "actor": "principal-2",
      "resource": "service-17",
      "severity": "high",
      "confidence": "medium"
    }
  ]
}
```

Each record has the native shape for the selected kind or the normalized contract below. Raw arrays, supported native wrappers, individual JSON objects and `.jsonl` or `.ndjson` files support ad hoc review. These lack a verified window, so they surface a gap and hold the checkpoint. An event timestamp alone does not prove the source is alive. Freshness of an exported window depends on its producer. Check producer authentication and health independently.

### Normalized feeds

See the [normalized export schema](../assets/schemas/normalized.schema.json) and [example release events](../assets/demo/release.json). The schema describes recommended producer input. Always run the helper to validate source binding, limits, time and context.

Use `kind: normalized` for a SIEM, endpoint detection, on-premises identity, CI/CD, SaaS, DNS, network, data loss prevention, AI usage, backup or existing vulnerability-management feed. Keys are case sensitive.

- Supply a stable unique `id`, `time` and `category`. Reuse an ID only for revisions of the same finding. New occurrences need new IDs. Give the real occurrence or update time with an offset. Keep ingestion time separately upstream.
- Use `actor` and `resource` for exact joins. Include `ip` if checking a network baseline. The report uses derived references. Do not forward raw tokens, request bodies or message text.
- `outcome` is `success`, `failed`, `blocked`, `observed` or `unknown`. Required for sign-ins. Default elsewhere is `observed`. Reserve a successful action for confirmed success. `status` is `active` by default or `closed` for a source-reported disposition.
- `severity` accepts `informational`, `low`, `medium`, `high` or `critical`. Required for `finding`. Signal `confidence` can be `low`, `medium` or `high` and defaults to medium.
- For sign-ins provide an IP where authorized. The helper derives a per-scope and per-realm origin reference for multi-account patterns. An absent usable IP limits that check. Review the actor and origin counts under the source's "identity_activity". Address sharing is common. It cannot prove two actors are the same.
- Optional sign-in "auth_reason" values are "credential", "challenge", "policy", "mfa-incomplete" and "other". Generic failures with no reason count toward failed attempts. Label challenges and policy decisions accurately to avoid inflated counts. Incomplete MFA activity uses its own threshold.
- Include the immutable `artifact` for deployments. For a vulnerability include `cve` and Boolean `affected` only if version applicability was verified. Unknown is different from false. Do not supply exploitation or scanning instructions.

| Domain | Supported `category` values |
|---|---|
| Identity | `signin`, `risky_signin`, `account_compromise`, `root_activity`, `credential_change`, `mfa_change`, `role_change` |
| Defense and recovery | `logging_disabled`, `logging_change`, `backup_risk`, `destructive_activity`, `ransomware`, `malware` |
| Network and data | `unusual_transfer`, `data_exfiltration`, `network_change`, `public_exposure`, `secret_access`, `policy_denial` |
| Delivery and workloads | `deployment`, `artifact_mismatch`, `pipeline_change`, `workload_access`, `cost_anomaly` |
| Repository controls | `repository_change`, `repository_safeguard` |
| Application | `unapproved_forwarding`, `unapproved_consent`, `emergency_access`, `restricted_export`, `approval_bypass`, `suspicious_activity` |
| Treasury | `payment_file_mismatch`, `payee_change`, `payment_submitted`, `payment_approved`, `payment_released` |
| Other | `finding`, `vulnerability`, `other` |

Set `suspicious` to the Boolean `true` for an explicit upstream flag. This queues even a low-priority unsuccessful attempt. See [application and payment correlations](applications.md) for `session_ref`, `beneficiary_ref`, `payment_ref`, scope and realm requirements. Use `finding` with severity for an unclassified security alert. Unflagged `other` without severity is a counted, unscored audit record. If a normalized `other` record carries severity, it becomes a finding. A normalized sign-in marked medium, high or critical becomes a risky sign-in. This helper consumes anomaly signals from approved tools. It does not learn a traffic baseline, discover vulnerabilities or inspect network traffic.

## Running deployment snapshots

Use the [inventory policy](../assets/inventory.example.json), [inventory schema](../assets/schemas/inventory.schema.json) and [sample export](../assets/demo/drift/exports/running.json). The input kind is "deployment-inventory" and accepts local exports only. For each asset, map the exact workload ID to an alias and a trusted deployment source. Maintain one or more approved lowercase SHA-256 digests. Include only permitted canaries and rollbacks. Remove expired versions through controlled policy review.

A snapshot uses the same source-bound envelope as event feeds. A point-in-time snapshot can have equal start and end. Provide one record per workload with its exact "resource", observed "time" and the distinct immutable "digests" actually running. For example, each digest may represent a different active replica version.

```json
{
  "resource": "store/api",
  "time": "2026-12-01T11:59:30Z",
  "digests": ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
}
```

The observed set must be a subset of the approved set. Any unapproved digest creates a drift case. An unknown workload is untracked. Missing, duplicate, malformed, stale, conflicting or regressed observations flag incomplete coverage. A trusted current match can move a prior drift case to verification only after the entire inventory is complete. A snapshot establishes the observed state at one time. Use a release feed alongside it to identify short-lived versions between checks.

Derive the approved digests from trusted release provenance. Obtain actual running digests independently. Tags, build logs or the release event itself do not establish runtime state. This comparison cannot verify a signature or prove exact replica counts.

## Read-only connectors

The CLI examples require the configured vendor identity to be authenticated outside the skill. Use scoped, short-lived credentials with only the required reads. Do not grant tenant-wide visibility when a curated export meets the need. File mode supports all kinds without cloud credentials. A successful query confirms only what that identity can see.

### AWS

- **aws-cloudtrail** uses AWS CLI v2 `sts get-caller-identity` and `cloudtrail lookup-events`. Pin the 12-digit `account`, `region` and optional trusted `profile`. Requires `cloudtrail:LookupEvents`. Include all approved regions and account for global service events. The lookup covers management history. Bring S3 object, secret reads and other data-plane events separately when enabled. Accepts native CloudTrail records or lookup entries. [Lookup limits](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/lookup-events.html) and [event fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- **aws-guardduty** adds the regional `detector` ID. Requires `guardduty:ListFindings` and `guardduty:GetFindings`. Filters by account and update window, then fetches groups up to 50. Use a separate authorized binding per account. Supports direct findings and EventBridge detail. [List filters](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-findings.html), [finding detail](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-findings.html) and [severity levels](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html)
- **aws-asff** accepts file exports in [Security Hub CSPM ASFF](https://docs.aws.amazon.com/securityhub/latest/userguide/asff-required-attributes.html). Normalize other schemas upstream. Avoid counting the same provider finding twice when forwarding to an aggregator.

### Azure and Microsoft Entra

Specify the Azure CLI `subscription` and `tenant` GUIDs. The helper checks both before reading. Graph and Defender CLI paths assume the public Azure cloud. For a separate sovereign endpoint, use an authorized export. Entra queries are tenant-wide even when a subscription selects the identity.

- **azure-activity** uses [Azure Activity Log](https://learn.microsoft.com/en-us/cli/azure/monitor/activity-log?view=azure-cli-latest) read access at subscription scope. Tracks selected terminal control-plane operations such as role changes, diagnostic settings and deployments. Resource data-plane logs and sign-ins are separate.
- **azure-defender** uses the [Defender for Cloud alerts list](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts/list?view=rest-defenderforcloud-2022-01-01) with alert read permission. The endpoint returns a subscription snapshot. The helper evaluates the time window and revisions of already tracked findings. Review older unresolved findings separately at onboarding. Large subscriptions should export an upstream filtered feed.
- **entra-signins** and **entra-audit** use Microsoft Graph [sign-ins](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0) and [directory audits](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0) through `az rest` GET with `AuditLog.Read.All` and any required role or licensing. [Hidden risk](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0) leaves a gap. Never assume these queries include every kind of workload or noninteractive sign-in.
- **entra-workloads** accepts exported [service principal](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs) or [managed identity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs) sign-in rows. Prefer `ServicePrincipalId` for the actor and `ResourceIdentity` for the target. Use `workload_targets` for expected audiences and share a realm with directory audits only for equivalent IDs.

Microsoft distinguishes authentication interruptions, blocked access, invalid credentials and incomplete MFA. The adapter separates representative codes and preserves risk indicators. It treats 50126 and 7000215 as credential failures and 500121 as incomplete MFA. Unknown numeric failure reasons do not count as password failures. Verify the source result, device and session in the original system. [Microsoft identity codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes) and [sign-in troubleshooting](https://learn.microsoft.com/en-us/Entra/Identity/monitoring-health/howto-troubleshoot-sign-in-errors)

### Google Cloud and Kubernetes

- **gcp-audit** uses [gcloud logging read](https://docs.cloud.google.com/sdk/gcloud/reference/logging/read) on an explicit `project` ID. Start with the approved log view. Ordinary Logs Viewer access can omit private Data Access logs. Verify [audit categories and access](https://docs.cloud.google.com/logging/docs/audit) separately. The adapter reads Cloud Audit Logs with `protoPayload`. Export other detections such as Security Command Center findings via the normalized contract.
- **k8s-audit** accepts [Kubernetes audit events](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) in file mode. Use an authorized metadata-level export with terminal stages, namespace, resource, verb, actor and outcome. Check whether the audit policy omits secret or interactive access. No cluster credentials are needed by this helper.

### GitHub organization audit logs

Use `kind: github-audit` and `input: file`. Supply a trusted JSON export in a complete envelope for one organization. Set `organization` in this source to reject records for other organizations and use the same casing for inventory keys as the raw repository name. Check unpinned sources before relying on their scope. The file reader requires no GitHub token. [GitHub export guidance](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization)

Rows use `_document_id`, `action`, `org`, `created_at` or `@timestamp` including epoch milliseconds. Repository events use `repo` in `owner/repository` form. Supply `actor_id` for stable attribution. The fallback login can change. Do not join it to a different identity provider. The adapter checks membership changes, MFA requirements, visibility, branch protection, immutable releases, secret scanning, integration secrets and repository deletion. Rejected updates remain blocked. A visibility change needs independent confirmation of actual exposure. Unmapped events count as routine. Review the fixed mapping in [the adapter](../scripts/adapters.py) against the [GitHub event catalog](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization). Verify export scope, available event types and retention at the source.

### Deployment and inventory coverage

Reconcile every account, tenant, project, region, cluster, namespace, endpoint group, identity provider, network boundary, pipeline, artifact registry, database, backup and external integration with an owned source or an explicit gap. Cover both control-plane and data-plane activity. Verify that each release feed has a stable ID, deployment target, actor, outcome and observed artifact digest. Verify outstanding provider findings at onboarding, whenever the scope changes and during the daily reconciliation.
