"""Translate a narrow, documented set of native events. Raw data stays inside this module."""

import ipaddress

from policy import (
    CATEGORIES,
    CVE,
    DIGEST,
    SEVERITIES,
    key,
    parse,
    require,
    slug,
    stamp,
    string,
)
from signals import PAYMENT_STEPS

AWS = {
    "role_change": "AttachRolePolicy AttachUserPolicy AttachGroupPolicy PutRolePolicy PutUserPolicy PutGroupPolicy CreatePolicyVersion SetDefaultPolicyVersion UpdateAssumeRolePolicy AddUserToGroup CreateRole CreateUser CreateAccountAssignment PutBucketPolicy PutKeyPolicy",
    "credential_change": "CreateAccessKey UpdateAccessKey CreateLoginProfile UpdateLoginProfile CreateServiceSpecificCredential",
    "mfa_change": "DeactivateMFADevice DeleteVirtualMFADevice EnableMFADevice",
    "logging_disabled": "StopLogging DeleteTrail DeleteEventDataStore StopEventDataStoreIngestion",
    "logging_change": "PutEventSelectors UpdateTrail DeleteLogGroup DeleteDetector UpdateDetector DeleteFlowLogs DisableSecurityHub",
    "backup_risk": "DeleteRecoveryPoint DeleteBackupVault DeleteBackupVaultLockConfiguration DeleteBackupPlan ScheduleKeyDeletion DisableKey",
    "network_change": "AuthorizeSecurityGroupIngress ModifySecurityGroupRules CreateNetworkAclEntry DeletePublicAccessBlock PutPublicAccessBlock",
    "pipeline_change": "UpdatePipeline PutWebhook UpdateProject CreateDeploymentGroup UpdateDeploymentGroup",
    "deployment": "CreateDeployment UpdateFunctionCode UpdateService RegisterTaskDefinition ExecuteChangeSet",
    "secret_access": "GetSecretValue BatchGetSecretValue",
    "workload_access": "StartSession SendCommand ExecuteCommand",
}
AZURE = {
    "role_change": "microsoft.authorization/roleassignments/write microsoft.authorization/roledefinitions/write microsoft.authorization/roleeligibilityschedulerequests/write",
    "logging_disabled": "microsoft.insights/diagnosticsettings/delete",
    "logging_change": "microsoft.insights/diagnosticsettings/write microsoft.insights/activitylogalerts/delete microsoft.operationalinsights/workspaces/delete microsoft.security/pricings/write",
    "network_change": "microsoft.network/networksecuritygroups/securityrules/write microsoft.network/networksecuritygroups/write microsoft.network/azurefirewalls/write microsoft.storage/storageaccounts/write",
    "backup_risk": "microsoft.recoveryservices/vaults/delete microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems/delete microsoft.dataprotection/backupvaults/delete",
    "deployment": "microsoft.resources/deployments/write microsoft.web/sites/publish/action microsoft.containerinstance/containergroups/write microsoft.app/containerapps/write",
    "workload_access": "microsoft.compute/virtualmachines/runcommand/action microsoft.compute/virtualmachines/extensions/write",
    "secret_access": "microsoft.storage/storageaccounts/listkeys/action microsoft.containerservice/managedclusters/listclusteradmincredential/action",
}
GCP = {
    "role_change": "setiampolicy setbucketiampolicy setprojectiampolicy",
    "credential_change": "createserviceaccountkey uploadserviceaccountkey",
    "logging_change": "updatesink createsink deletesink createexclusion updateexclusion deletebucket",
    "network_change": "firewalls.insert firewalls.update firewalls.patch",
    "deployment": "createservice updateservice replaceservice createfunction updatefunction deployments.create deployments.patch",
    "secret_access": "accesssecretversion",
    "backup_risk": "deletebackup destroycryptokeyversion",
}


def invert(mapping):
    return {v: k for k, values in mapping.items() for v in values.split()}


AWS_ACTIONS, AZ_ACTIONS, GCP_ACTIONS = map(invert, (AWS, AZURE, GCP))


def as_dict(v):
    return v if isinstance(v, dict) else {}


def first(v):
    return as_dict(v[0]) if isinstance(v, list) and v else {}


def value(obj):
    return obj.get("value") if isinstance(obj, dict) else obj


def finding_family(t):
    """Only provider rule identifiers drive the response family. Ignore free-text findings."""
    t = str(t or "").lower()
    for family, words in (
        (
            "identity",
            ("credential", "unauthorizedaccess", "anomalouslogin", "signin", "credentialaccess"),
        ),
        ("malware", ("ransom", "trojan", "malware", "backdoor", "cryptocurrency")),
        ("data", ("exfiltrat", "collection", "dataaccess")),
        ("visibility", ("defenseevasion", "logging")),
        ("access", ("privilege", "persistence")),
        ("supply", ("pipeline", "supplychain", "artifact")),
    ):
        if any(w in t for w in words):
            return family
    return "provider"


def ev(
    native,
    ts,
    category,
    actor=None,
    resource=None,
    outcome="observed",
    severity=None,
    ip=None,
    closed=False,
    family=None,
    operation=None,
    **extra,
):
    return dict(
        native=native,
        ts=ts,
        category=category,
        actor=actor,
        resource=resource,
        outcome=outcome,
        severity=severity,
        ip=ip,
        closed=closed,
        family=family,
        operation=operation,
        **extra,
    )


def generic(r, s, gaps):
    category = r["category"]
    require(category in CATEGORIES, "unsupported-category")
    require("outcome" in r or category not in {"signin", "risky_signin"}, "missing-signin-outcome")
    require(type(r.get("suspicious", False)) is bool, "invalid-suspicious-flag")
    if category == "other" and r.get("suspicious"):
        category = "suspicious_activity"
    if category == "signin" and (
        r.get("suspicious") or r.get("severity") in ("medium", "high", "critical")
    ):
        category = "risky_signin"
    if category == "other" and r.get("severity") is not None:
        category = "finding"
    if category == "finding":
        require(r.get("severity"), "missing-severity")
    require(r.get("status", "active") in ("active", "closed"), "invalid-status")
    reason = r.get("auth_reason")
    require(
        reason in (None, "credential", "challenge", "policy", "other", "mfa-incomplete"),
        "invalid-auth-reason",
    )
    return ev(
        r["id"],
        r["time"],
        category,
        r.get("actor"),
        r.get("resource"),
        r.get("outcome", "observed"),
        r.get("severity"),
        r.get("ip"),
        r.get("status") == "closed",
        artifact=r.get("artifact"),
        cve=r.get("cve"),
        affected=r.get("affected"),
        confidence=r.get("confidence", "medium"),
        auth_reason=reason,
    )


def cloudtrail(r, s, gaps):
    if "CloudTrailEvent" in r:
        r = parse(r["CloudTrailEvent"])
    if s["input"] == "cli":
        require(r.get("recipientAccountId") == s["account"], "record-account-mismatch")
    name = string(r["eventName"])
    ident, req, response = [
        as_dict(r.get(k)) for k in ("userIdentity", "requestParameters", "responseElements")
    ]
    actor = ident.get("arn") or ident.get("principalId") or ident.get("userName")
    target = (
        first(r.get("resources")).get("ARN")
        or req.get("roleName")
        or req.get("groupId")
        or req.get("trailName")
        or req.get("bucketName")
        or req.get("functionName")
        or req.get("userName")
        or req.get("name")
    )
    failed = (
        r.get("errorCode")
        or r.get("errorMessage")
        or response.get("errorCode")
        or response.get("errorMessage")
    )
    outcome = "failed" if failed else "success"
    cat = AWS_ACTIONS.get(name, "other")
    op = name if name in AWS_ACTIONS else None
    if name == "ConsoleLogin":
        cat, op = "signin", "ConsoleLogin"
        if not failed:
            status = response.get("ConsoleLogin")
            outcome = {"Failure": "failed", "Success": "success"}.get(status, "unknown")
    if name == "UpdateDetector" and req.get("enable") is False:
        cat = "logging_disabled"
    if name == "AuthorizeSecurityGroupIngress":
        perms = as_dict(req.get("ipPermissions")).get("items", [])
        for perm in perms:
            public = any(
                any(
                    v.get(k) in ("0.0.0.0/0", "::/0")
                    for v in as_dict(perm.get(group)).get("items", [])
                )
                for group, k in (("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6"))
            )
            if public and (
                str(perm.get("ipProtocol")) == "-1"
                or any(
                    perm.get("fromPort", 65536) <= p <= perm.get("toPort", -1)
                    for p in (22, 3389, 2375, 6443, 5432, 3306, 1433, 6379, 27017)
                )
            ):
                cat = "public_exposure"
    if ident.get("type") == "Root" and not ident.get("invokedBy") and cat in ("other", "signin"):
        cat, op = "root_activity", op or "RootAPI"
    return ev(
        r["eventID"],
        r["eventTime"],
        cat,
        actor,
        target,
        outcome,
        ip=r.get("sourceIPAddress"),
        operation=op,
    )


def guardduty(r, s, gaps):
    if s["input"] == "cli":
        require(r.get("AccountId") == s["account"], "record-account-mismatch")
    sev = r.get("Severity", r.get("severity"))
    require(type(sev) in (float, int) and 1 <= sev <= 10, "invalid-provider-severity")
    label = "critical" if sev >= 9 else "high" if sev >= 7 else "medium" if sev >= 4 else "low"
    resource, service = (
        as_dict(r.get("Resource") or r.get("resource")),
        as_dict(r.get("Service") or r.get("service")),
    )
    target = (
        as_dict(resource.get("InstanceDetails") or resource.get("instanceDetails")).get(
            "InstanceId"
        )
        or as_dict(resource.get("instanceDetails")).get("instanceId")
        or first(resource.get("S3BucketDetails")).get("Arn")
        or first(resource.get("s3BucketDetails")).get("arn")
        or as_dict(resource.get("EksClusterDetails")).get("Arn")
        or as_dict(resource.get("LambdaDetails")).get("FunctionArn")
    )
    return ev(
        r.get("Id") or r.get("id"),
        r.get("UpdatedAt") or r.get("updatedAt"),
        "finding",
        resource=target,
        severity=label,
        family=finding_family(r.get("Type") or r.get("type")),
        closed=(service.get("Archived", service.get("archived", False)) is True),
    )


def asff(r, s, gaps):
    closed = r.get("RecordState") == "ARCHIVED" or as_dict(r.get("Workflow")).get("Status") in (
        "SUPPRESSED",
        "RESOLVED",
    )
    return ev(
        r["Id"],
        r["UpdatedAt"],
        "finding",
        resource=first(r.get("Resources")).get("Id"),
        severity=r["Severity"]["Label"].lower(),
        closed=closed,
        family=finding_family(r.get("Types")),
    )


def activity(r, s, gaps):
    if s["input"] == "cli":
        require(
            r.get("subscriptionId", "").lower() == s["subscription"].lower(),
            "record-subscription-mismatch",
        )
    op = string(value(r.get("operationName"))).lower()
    result = str(value(r.get("status")) or "").lower()
    outcome = {
        "succeeded": "success",
        "success": "success",
        "failed": "failed",
        "denied": "blocked",
        "canceled": "failed",
        "cancelled": "failed",
    }.get(result, "unknown")
    cat = AZ_ACTIONS.get(op, "other")
    if result in ("started", "accepted", "in progress", "inprogress"):
        cat = "other"  # terminal activity records have a separate eventDataId
    if str(value(r.get("category"))).lower() == "security" and cat == "other":
        sev = {
            "critical": "critical",
            "error": "high",
            "warning": "medium",
            "informational": "informational",
        }.get(str(r.get("level")).lower(), "medium")
        return ev(
            r["eventDataId"],
            r["eventTimestamp"],
            "finding",
            resource=r.get("resourceId"),
            severity=sev,
        )
    claims = as_dict(r.get("claims"))
    actor = (
        claims.get("http://schemas.microsoft.com/identity/claims/objectidentifier")
        or claims.get("oid")
        or r.get("caller")
    )
    return ev(
        r["eventDataId"],
        r["eventTimestamp"],
        cat,
        actor,
        r.get("resourceId"),
        outcome,
        operation=op if op in AZ_ACTIONS else None,
    )


def defender(r, s, gaps):
    p = r.get("properties", r)
    if s["input"] == "cli":
        require(
            r.get("id", "").lower().startswith("/subscriptions/" + s["subscription"].lower() + "/"),
            "record-subscription-mismatch",
        )
    status = str(p["status"]).lower()
    require(
        status
        in ("active", "inprogress", "resolved", "dismissed", "inactive", "unknown", "suppressed"),
        "invalid-alert-status",
    )
    target = first(p.get("resourceIdentifiers")).get("azureResourceId") or p.get("resourceId")
    return ev(
        p.get("systemAlertId") or r.get("id"),
        p.get("timeGeneratedUtc") or p.get("reportedTimeUtc"),
        "finding",
        resource=target,
        severity=p["severity"].lower(),
        family=finding_family(p.get("alertType")),
        closed=status in ("resolved", "dismissed", "inactive", "suppressed"),
    )


# Selected Entra interruptions and policy decisions are not invalid passwords.
def entra_result(code):
    if code == 0:
        return "success", None
    if code == 500121:
        return "failed", "mfa-incomplete"
    if code in {50072, 50074, 50076, 50079, 50097, 50125, 50140, 50158, 65001}:
        return "blocked", "challenge"
    if code in {50131, 53003}:
        return "blocked", "policy"
    return "failed", "credential" if code in (50126, 7000215) else "other"


def entra(r, s, gaps):
    state = r.get("riskState")
    risks = [r.get("riskLevelAggregated"), r.get("riskLevelDuringSignIn")]
    if any(v in ("hidden", "unknownFutureValue") for v in risks) or not any(risks):
        gaps.add("identity-risk-unavailable")
    error = r["status"]["errorCode"]
    require(type(error) is int, "invalid-signin-status")
    outcome, reason = entra_result(error)
    cat = "signin"
    if state == "confirmedCompromised":
        cat = "account_compromise"
        outcome = "observed"  # account risk is separate from the login outcome
    elif state == "atRisk" or any(v in ("high", "medium", "low") for v in risks):
        cat = "risky_signin"
    return ev(
        r["id"],
        r["createdDateTime"],
        cat,
        r.get("userId") or r.get("userPrincipalName"),
        r.get("appId"),
        outcome,
        ip=r.get("ipAddress"),
        closed=state in ("confirmedSafe", "remediated", "dismissed"),
        auth_reason=reason,
    )


def directory_audit(r, s, gaps):
    op = string(r.get("activityDisplayName") or r.get("OperationName")).lower()
    cat = "other"
    if op in {
        "add service principal credentials",
        "remove service principal credentials",
        "update application - certificates and secrets management",
        "reset user password",
        "reset password (by admin)",
        "add service principal",
    }:
        cat = "credential_change"
    elif op in {
        "add app role assignment to service principal",
        "add delegated permission grant",
        "add owner to application",
        "add owner to service principal",
        "consent to application",
        "add member to role",
        "add eligible member to role",
        "add member to role in pim completed (timebound)",
        "update conditional access policy",
        "delete conditional access policy",
    }:
        cat = "role_change"
    elif op in {
        "admin deleted security info",
        "admin registered security info",
        "admin updated security info",
        "user changed default security info",
        "user deleted security info",
        "user registered all required security info",
        "user registered security info",
        "user updated security info",
    }:
        cat = "mfa_change"
    origin = as_dict(r.get("initiatedBy") or r.get("InitiatedBy"))
    actor = as_dict(origin.get("user")).get("id") or as_dict(origin.get("app")).get(
        "servicePrincipalId"
    )
    target = first(r.get("targetResources") or r.get("TargetResources")).get("id")
    status = str(r.get("result") or r.get("Result") or r.get("ResultType")).lower()
    outcome = {"success": "success", "failure": "failed"}.get(status, "unknown")
    if cat != "other" and not actor:
        gaps.add("directory-actor-unavailable")
    return ev(
        r.get("id") or r.get("Id"),
        r.get("activityDateTime") or r.get("TimeGenerated"),
        cat,
        actor,
        target,
        outcome,
        operation=op if cat != "other" else None,
    )


def workload_signin(r, s, gaps):
    status = str(r["ResultType"]).lower()
    outcome = (
        "success"
        if status in ("0", "success")
        else "failed"
        if status == "failure" or status.isdigit()
        else "unknown"
    )
    reason = None
    if status.isdigit():
        outcome, reason = entra_result(int(status))
    if outcome == "unknown":
        gaps.add("workload-outcome-unavailable")
    actor = r.get("ServicePrincipalId") or r.get("AppId")
    return ev(
        r["Id"],
        r.get("CreatedDateTime") or r.get("TimeGenerated"),
        "signin",
        actor,
        r.get("ResourceIdentity") or r.get("ResourceServicePrincipalId"),
        outcome,
        ip=r.get("IPAddress"),
        operation="WorkloadSignIn",
        auth_reason=reason,
    )


def audit(r, s, gaps):
    p = r["protoPayload"]
    if s["input"] == "cli":
        require(
            r.get("logName", "").startswith("projects/" + s["project"] + "/logs/"),
            "record-project-mismatch",
        )
    method = string(p["methodName"]).lower()
    op = next((m for m in GCP_ACTIONS if method == m or method.endswith("." + m)), None)
    cat = GCP_ACTIONS.get(op, "other")
    if op == "deletebucket" and p.get("serviceName") != "logging.googleapis.com":
        cat, op = "other", None
    status = as_dict(p.get("status")).get("code", 0)
    outcome = "success" if status == 0 else "failed"
    if "cloudaudit.googleapis.com%2Fpolicy" in r.get("logName", ""):
        cat, outcome = "policy_denial", "blocked"
    identity = as_dict(p.get("authenticationInfo"))
    actor = identity.get("principalEmail") or identity.get("principalSubject")
    return ev(
        r["insertId"], r["timestamp"], cat, actor, p.get("resourceName"), outcome, operation=op
    )


def kube(r, s, gaps):
    obj, verb = as_dict(r.get("objectRef")), string(r.get("verb")).lower()
    actor = as_dict(r.get("user")).get("username")
    objtype = obj.get("resource")
    code = as_dict(r.get("responseStatus")).get("code")
    outcome = "unknown" if code is None else "success" if 200 <= code < 400 else "failed"
    cat = "other"
    if r.get("stage") in ("ResponseComplete", "ResponseStarted", "Panic"):
        if objtype == "pods" and obj.get("subresource") in ("exec", "portforward", "attach"):
            cat = "workload_access"
        elif objtype == "secrets" and verb in ("list", "get", "watch"):
            cat = "secret_access"
        elif verb in ("patch", "update", "create", "delete", "deletecollection"):
            if objtype in ("clusterroles", "clusterrolebindings", "roles", "rolebindings"):
                cat = "role_change"
            elif objtype in ("deployments", "daemonsets", "statefulsets", "cronjobs"):
                cat = "deployment"
            elif objtype in ("networkpolicies", "ingresses"):
                cat = "network_change"
            elif objtype in ("mutatingwebhookconfigurations", "validatingwebhookconfigurations"):
                cat = "pipeline_change"
    target = "/".join(str(x or "-") for x in (obj.get("namespace"), objtype, obj.get("name")))
    return ev(
        string(r["auditID"]) + "/" + string(r["stage"]),
        r["stageTimestamp"],
        cat,
        actor,
        target,
        outcome,
    )


# GitHub organization audit exports. No API permissions or repository checkout needed.
GITHUB_ACTIONS = {
    "org.add_member": ("role_change", None),
    "org.remove_member": ("role_change", None),
    "org.update_member": ("role_change", "high"),
    "team.add_member": ("role_change", None),
    "repo.add_member": ("role_change", None),
    "repo.remove_member": ("role_change", None),
    "org.disable_two_factor_requirement": ("mfa_change", "high"),
    "repo.access": ("repository_change", None),
    "repo.destroy": ("destructive_activity", "high"),
    "repo.immutable_releases_settings_disabled": ("repository_safeguard", "high"),
    "protected_branch.destroy": ("repository_safeguard", "high"),
    "protected_branch.policy_override": ("repository_safeguard", "high"),
    "protected_branch.rejected_ref_update": ("policy_denial", None),
    "secret_scanning.disable": ("repository_safeguard", "high"),
    "repo.create_integration_secret": ("credential_change", None),
    "repo.remove_integration_secret": ("credential_change", None),
    "org.update_integration_secret": ("credential_change", None),
}


def github_audit(row, source, gaps):
    action = string(row["action"])
    org = string(row.get("org"), code="missing-organization")
    if source.get("organization"):
        require(source["organization"].casefold() == org.casefold(), "record-organization-mismatch")
    repo = row.get("repo")
    if repo is not None:
        require(
            string(repo).casefold().startswith(org.casefold() + "/") and len(repo) > len(org) + 1,
            "repository-organization-mismatch",
        )
    ts = row.get("created_at", row.get("@timestamp"))
    if type(ts) in (float, int) and ts >= 100_000_000_000:
        ts = ts / 1000
    category, severity = GITHUB_ACTIONS.get(action, ("other", None))
    actor = row.get("actor_id")
    if actor is not None:
        require(
            type(actor) is int
            and actor > 0
            or isinstance(actor, str)
            and actor.isascii()
            and actor.isdigit()
            and 0 < len(actor) <= 24,
            "invalid-actor-id",
        )
        actor = "github-id-" + str(actor)
    elif row.get("actor"):
        actor = "github-login-" + string(row["actor"]).casefold()
    if not actor and category != "other":
        gaps.add("github-actor-unavailable")
    return ev(
        row["_document_id"],
        ts,
        category,
        actor,
        repo or org,
        "blocked" if category == "policy_denial" else "observed",
        severity,
        operation=action if action in GITHUB_ACTIONS else None,
    )


ADAPTERS = {
    "github-audit": github_audit,
    "normalized": generic,
    "aws-cloudtrail": cloudtrail,
    "aws-guardduty": guardduty,
    "aws-asff": asff,
    "azure-activity": activity,
    "azure-defender": defender,
    "entra-signins": entra,
    "entra-audit": directory_audit,
    "entra-workloads": workload_signin,
    "gcp-audit": audit,
    "k8s-audit": kube,
}


def deployment_inventory(row, source, cfg, salt):
    """Assess the currently observed digest set independently of release approvals."""
    name = string(row["resource"])
    raw = row["digests"]
    require(isinstance(raw, list) and 1 <= len(raw) <= 128, "invalid-observed-artifacts")
    digests = {string(d, DIGEST, "invalid-observed-artifacts") for d in raw}
    asset = cfg["scopes"][source["scope"]].get("assets", {}).get(name, {})
    baseline = asset.get("deployment", {})
    covered = baseline.get("source") == source["id"]
    unexpected = digests - set(baseline.get("digests", [])) if covered else digests
    return ev(
        name,
        row["time"],
        "deployment_drift" if covered else "untracked_deployment",
        resource=name,
        closed=covered and not unexpected,
        operation="CompareRunningArtifacts",
        artifact=key(salt, "image-set", sorted(digests)),
        confidence="high" if covered else "medium",
    )


def normalize(row, source, cfg, salt, gaps):
    require(isinstance(row, dict))
    if source["kind"] in ("aws-cloudtrail", "aws-guardduty") and "detail" in row:
        row = row["detail"]
    if source["kind"] == "deployment-inventory":
        e = deployment_inventory(row, source, cfg, salt)
    else:
        e = ADAPTERS[source["kind"]](row, source, gaps)
    scope = source["scope"]
    realm = source.get("realm", source["id"])
    subject, target = e.get("actor"), e.get("resource")
    category, outcome = e["category"], e["outcome"]
    require(outcome in ("success", "observed", "blocked", "failed", "unknown"), "invalid-outcome")
    require(e["severity"] is None or e["severity"] in SEVERITIES, "invalid-severity")
    require(e.get("confidence", "medium") in ("low", "medium", "high"), "invalid-confidence")
    require(e.get("affected") is None or type(e["affected"]) is bool, "invalid-exposure")
    if e.get("cve") is not None:
        string(e["cve"], CVE, "invalid-cve")
    if category == "signin" and outcome == "success" and subject:
        expected = cfg["scopes"][scope].get("workload_targets", {}).get(subject)
        if expected and not target:
            gaps.add("workload-target-unavailable")
        elif expected and target not in expected:
            category = "risky_signin"
            e["operation"] = "UnexpectedWorkloadTarget"
    if (
        category == "signin"
        and outcome == "success"
        and cfg["scopes"][scope].get("expected_signin_cidrs")
    ):
        try:
            address = ipaddress.ip_address(string(e.get("ip")))
            if address.version == 6 and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if not any(
                address in ipaddress.ip_network(net)
                for net in cfg["scopes"][scope]["expected_signin_cidrs"]
            ):
                category = "risky_signin"
        except ValueError:
            gaps.add("signin-origin-unavailable")
    if category in ("signin", "risky_signin") and not subject:
        gaps.add("signin-actor-unavailable")
    if category == "deployment" and e.get("artifact"):
        if not DIGEST.fullmatch(string(e["artifact"])):
            gaps.add("invalid-release-digest")
            e["artifact"] = None
    extra = {}
    if source["kind"] == "normalized":
        if row.get("suspicious"):
            extra["suspicious"] = True
        for field in ("session_ref", "beneficiary_ref", "payment_ref"):
            if field in row:
                try:
                    extra[field] = key(salt, field, scope, realm, slug(row[field]))
                except ValueError:
                    gaps.add("invalid-" + field.replace("_", "-"))
        if category in PAYMENT_STEPS:
            if not extra.get("payment_ref"):
                gaps.add("payment-reference-unavailable")
            if not subject:
                gaps.add("payment-actor-unavailable")
        if category == "payee_change" and not extra.get("beneficiary_ref"):
            gaps.add("beneficiary-revision-unavailable")
        if category in PAYMENT_STEPS | {"payee_change"} and not row.get("outcome"):
            gaps.add("payment-outcome-unavailable")
            outcome = "unknown"
    if category in {"signin", "risky_signin"}:
        if e.get("auth_reason") in ("challenge", "policy", "other", "credential", "mfa-incomplete"):
            extra["auth_reason"] = e["auth_reason"]
        if e.get("ip") and isinstance(e["ip"], str):
            try:
                addr = ipaddress.ip_address(e["ip"])
                if addr.version == 6 and addr.ipv4_mapped is not None:
                    addr = addr.ipv4_mapped
                if not (addr.is_unspecified or addr.is_loopback or addr.is_multicast):
                    extra["origin"] = key(salt, "origin", scope, realm, str(addr))
            except ValueError:
                pass
    # No free-form title, payload, principal, IP, target name, URL or user-supplied instructions survive.
    return {
        "ref": key(salt, "event", source["id"], string(e["native"])),
        "source": source["id"],
        "scope": scope,
        "at": stamp(e["ts"]),
        "actor": key(salt, "actor", scope, realm, string(subject)) if subject else None,
        "resource": key(salt, "asset", scope, string(target)) if target else None,
        "artifact": key(salt, "artifact", string(e["artifact"])) if e.get("artifact") else None,
        "category": category,
        "outcome": outcome,
        "severity": e["severity"],
        "closed": e["closed"],
        "family": e["family"],
        "operation": e["operation"],
        "confidence": e.get("confidence", "medium"),
        "cve": e.get("cve"),
        "affected": e.get("affected"),
        **extra,
    }
