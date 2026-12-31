"""Advice for authorized responders. These strings never become commands."""

import signals
from triage import RULES

PLANS = {
    **signals.PLANS,
    "identity": (
        "Validate the sign-in out of band. Compare device, session, authentication methods, token grants and subsequent resource access.",
        "If unauthorized, revoke the affected sessions, block the compromised identity where safe and remove unrecognized authentication methods.",
        "Reissue affected credentials from a trusted device, enforce phishing-resistant authentication and review grants made during the window.",
        "Test legitimate sign-in and verify old sessions fail. Restore only verified access through the recovery process.",
    ),
    "access": (
        "Compare the principal, effective permissions, trust policy and key use with the change record and previous policy version.",
        "If unauthorized, restrict the new grant or affected credential after identifying dependent workloads and a safe recovery identity.",
        "Replace exposed credentials and limit trust, role scope and session lifetime through reviewed configuration.",
        "Check both a permitted and a denied action with policy simulation. Restore the reviewed prior policy if legitimate traffic breaks.",
    ),
    "visibility": (
        "Check effective audit settings and independent log delivery. Preserve a copy of external evidence and mark the blind interval.",
        "If unauthorized, restrict the changing principal and restore the last verified logging destination and retention settings.",
        "Protect the archive in a separate trust boundary, restrict deletion and monitor delivery independently.",
        "Confirm a benign audit event reaches the archive and backfill from independent sources. Keep the working destination during rollback.",
    ),
    "recovery": (
        "Confirm affected workloads, recovery points, key status and recent restore tests. Preserve evidence outside the affected account.",
        "Escalate to incident command. If active, isolate the affected workload or principal and protect a known-good recovery copy from further writes.",
        "Rebuild affected systems from trusted images, rotate affected access and restore from a verified recovery point.",
        "Test restoration in isolation and check integrity before reconnecting. Keep the isolated copy if validation fails.",
    ),
    "data": (
        "Confirm the source, destination, sensitivity, volume and whether transfer completed. Check service jobs and downstream copies.",
        "If unauthorized, restrict only the implicated session or destination and preserve access, flow and storage records.",
        "Narrow sharing and export permissions. Involve the data owner and privacy response function for confirmed exposure.",
        "Confirm the transfer stopped and normal flows still work. Restore narrowly scoped access only after validation.",
    ),
    "network": (
        "Compare effective routes, public access settings, allowed ports, policy and exposure with the approved baseline and access logs.",
        "If unintended, limit the affected ingress or sharing rule to approved sources while preserving a recovery path.",
        "Correct the deployment template and require review for public access or administrative ports.",
        "Verify effective access from policy and flow records and check service health. Revert to a reviewed restricted rule on failure.",
    ),
    "supply": (
        "Compare the deployed digest, provenance, build identity and environment approval with the trusted release record. Check runner and secret use.",
        "If provenance fails, pause further promotion of the affected artifact, isolate the implicated runner and preserve build logs.",
        "Rebuild on a clean runner from a reviewed revision. Pin dependencies and rotate only credentials exposed to the suspect build.",
        "Verify the running digest and smoke tests. Roll back to the last verified compatible release if the service degrades.",
    ),
    "provider": (
        "Open the evidence in the trusted provider console by time and reference. Check affected resources, first and last activity, and independent logs.",
        "If confirmed, isolate the narrowest affected identity or workload with its service owner. Preserve the original finding.",
        "Apply the provider-specific remediation after confirming the affected control, scope and business constraints.",
        "Verify the original signal and service health independently. Revert the scoped change if it disrupts approved use.",
    ),
    "vulnerability": (
        "Check the installed build, backports, affected configuration, internet reachability and current vendor guidance. Look separately for compromise indicators.",
        "If affected, limit exposure or apply the vendor's supported temporary mitigation while testing the fix.",
        "Deploy the supported fixed version through a staged rollout with a known-good recovery point.",
        "Verify the installed version and application health. If rollback is required, retain compensating access restrictions.",
    ),
    "malware": (
        "Validate the detection with endpoint and network telemetry. Preserve process, disk and identity evidence under the response policy.",
        "If active, quarantine the affected workload with the response team while retaining a forensic access path.",
        "Rebuild from a clean image, address the entry point and rotate credentials available to the affected process.",
        "Check for repeat detections and healthy dependencies before reconnecting. Keep suspect instances isolated.",
    ),
    "workload": (
        "Match the interactive session, identity, target and purpose to an approved maintenance record. Review surrounding control-plane logs.",
        "If unexpected, terminate the affected session and restrict the initiating principal while keeping an independent recovery path.",
        "Move interactive access behind short-lived, approved sessions with auditable role boundaries.",
        "Verify the session ended and authorized operations work. Restore only reviewed, time-limited access if needed.",
    ),
    "cost": (
        "Correlate usage by model, service, region, key and workload with releases, approved tests and billing history.",
        "If unauthorized, restrict the implicated token or workload and apply a scoped temporary quota with the service owner.",
        "Replace exposed credentials, separate service identities and set usage anomaly alerts and limits.",
        "Confirm spend velocity and API traffic normalize. Restore capacity gradually for verified consumers.",
    ),
    "approved": (
        "Retain the exact approval match and check the rollout health and neighboring events.",
        "No containment is indicated by the match alone.",
        "Keep the deployment evidence and let the exception expire.",
        "Reopen review if the digest, actor, scope or surrounding activity changes.",
    ),
    "coverage": (
        "Identify the last verified interval and check independent source health, read permissions, page limits and the collection clock.",
        "Use an independent feed for the blind interval and escalate unavailable critical telemetry to the monitoring owner.",
        "Restore the read path with least privilege, then replay the missing window with overlap and stable event identifiers.",
        "Verify a known event and a complete following window. Keep the gap open until the missing interval is reconciled or documented.",
    ),
}
PROVIDER = {
    "aws-cloudtrail": "Check CloudTrail event history in the configured account and region, then verify effective service settings.",
    "aws-guardduty": "Inspect the GuardDuty finding and related CloudTrail, DNS or flow evidence in the detector region.",
    "aws-asff": "Check the Security Hub product finding, affected resources and linked source records.",
    "azure-activity": "Compare Azure Activity Log operation and correlation IDs with RBAC, deployment and resource history.",
    "azure-defender": "Check the Defender for Cloud alert timeline, entities and associated security incident.",
    "entra-audit": "Inspect the Entra directory audit trail and verify the effective app credentials, consent and role assignments.",
    "entra-workloads": "Validate the workload identity, client credential, resource audience, tenant and network against the approved integration.",
    "entra-signins": "Compare Entra sign-in details, Conditional Access, authentication-method changes and audit events.",
    "github-audit": "Verify the original organization audit entry, repository rules and effective membership in GitHub.",
    "gcp-audit": "Compare Cloud Audit Logs with effective IAM, organization policies and service-specific logs.",
    "k8s-audit": "Check the Kubernetes audit ID, namespace, effective RBAC and deployed image digest.",
}


INTERPRETATION = {
    **signals.INTERPRETATION,
    "identity": (
        "An unauthorized session could inherit the identity's permissions and reach connected services.",
        "A new device, shared VPN, reauthentication or client retry can change the sign-in pattern.",
    ),
    "access": (
        "A new or exposed grant could extend access to other services or outlast the original session.",
        "An approved access review, policy rollout or credential rotation may explain the change.",
    ),
    "visibility": (
        "An audit gap could conceal changes and delay the response.",
        "A logging migration, maintenance window or permissions problem may affect visibility.",
    ),
    "recovery": (
        "Loss of recovery points or keys could interrupt service and prevent restoration.",
        "Retention expiry, a controlled recovery exercise or planned key maintenance may explain the activity.",
    ),
    "data": (
        "Information could have crossed the intended access or storage boundary.",
        "A scheduled export, replication job or approved analysis may explain the volume.",
    ),
    "network": (
        "Services or stored data could be reachable beyond the approved boundary.",
        "A temporary migration rule or an upstream access control may change effective reachability.",
    ),
    "supply": (
        "Unverified software could run with deployment or workload permissions.",
        "A canary, emergency rollback or delayed approval record may explain the difference.",
    ),
    "provider": (
        "The provider detection could indicate unauthorized use of the monitored resource.",
        "A test, duplicate finding or already-contained event may explain the signal.",
    ),
    "vulnerability": (
        "An affected, reachable component could put the service and its data at risk.",
        "A vendor backport or disabled feature may remove applicability. Catalog inclusion alone does not establish local exploitation.",
    ),
    "malware": (
        "Unauthorized code could affect availability, credentials or neighboring workloads.",
        "An approved security test or misclassified administrative tool can raise a detection.",
    ),
    "workload": (
        "Interactive access could expose runtime credentials, stored data or deployment settings.",
        "A time-limited maintenance or support session may have an independent approval.",
    ),
    "cost": (
        "Unexpected usage could incur charges, exhaust quotas or affect service capacity.",
        "A new release, traffic increase or approved load test may explain the change.",
    ),
    "approved": (
        "The change record covers this event. Continue checking service health.",
        "A matching approval cannot rule out a compromised build or unrelated account activity.",
    ),
    "coverage": (
        "Events in this scope could be missed or delayed while evidence is incomplete.",
        "A delayed export, rate limit or configuration issue can interrupt collection.",
    ),
}


def interpretation(case):
    family = case["family"]
    category = case["category"]
    ctx = case["context"]
    if category == "identity_sequence" and case["proofs"]:
        family = RULES[case["proofs"][-1]["event"]][2]
    impact, alternative = INTERPRETATION[family]
    if case.get("session_match") == "same-alias":
        alternative += " The sources report the same session alias. Verify it against application audit records."
    elif category == "identity_sequence":
        alternative += (
            " Confirm the same session was involved. The correlation uses identity and time."
        )
    if category == "multi_identity_failure":
        impact = (
            "Several accounts could be targeted. The unsuccessful attempts do not establish access."
        )
        alternative = "A shared gateway or a misconfigured client can create a similar pattern."
    elif category in ("mfa_incomplete_burst", "success_after_mfa"):
        alternative = "Expired prompts and client retries can produce this pattern. An incomplete prompt alone does not establish intent."
    elif category in ("untracked_deployment", "deployment_drift"):
        alternative = "Check a canary, rollback or newly added workload against the signed release and inventory."
    if case["outcome"] in ("failed", "blocked"):
        impact = "The recorded action did not succeed. Check for other sessions or a later successful attempt."
    elif family not in ("approved", "coverage"):
        if ctx.get("sensitive") and family in ("data", "access", "network", "supply", "identity"):
            impact += " This asset handles sensitive data."
        if ctx["exposure"] == "internet" and family in ("network", "supply", "vulnerability"):
            impact += " The inventory marks the service as internet-facing."
    return {"potential_impact": impact, "alternative": alternative}


def advice(case, sources):
    verify, contain, fix, validate = PLANS[case["family"]]
    if case["outcome"] in ("failed", "blocked", "unknown"):
        verify = (
            "The action is not established as successful. Check for a later success or a separate session. "
            + verify
        )
        contain = "Do not disrupt service on this evidence alone. " + contain
    if case["category"] == "identity_sequence":
        contain += " Check downstream grants, keys, new authentication methods and transfers for changes that survive session revocation."
    if case.get("session_match") == "different-alias":
        verify = (
            "The recent identity signal refers to a different session. Investigate both independently. "
            + verify
        )
    if case["category"] == "failed_burst":
        verify = (
            "Check the failure reasons for policy challenges, retries or a stale client credential. "
            + verify
        )
    if case["category"] in ("mfa_incomplete_burst", "success_after_mfa"):
        verify = (
            "Check whether the user initiated the MFA prompts through an independent channel. "
            "Review device, sign-in method, prompt result and any later session. Rule out expired prompts and client retries."
        )
        contain = (
            "If prompts were unsolicited, protect the affected account and revoke the implicated sessions through the authorized response process. "
            "Preserve an approved recovery path and do not ask anyone to approve a prompt."
        )
        fix = "Investigate how the sign-in was initiated. Reissue compromised credentials and prefer phishing-resistant authentication."
    if case["category"] in ("multi_identity_failure", "success_after_sweep"):
        verify = (
            "Check shared VPN or proxy egress, authentication results and affected identities. "
            "Match any success to the exact identity and device. Check subsequent grants and data access."
        )
        contain = (
            "For confirmed abuse, restrict the affected session or principal. Avoid blocking shared egress "
            "or locking unrelated users on the strength of a common network alone."
        )
        fix = "Review sign-in controls and privileged access. Use phishing-resistant authentication and remove exposed credentials."
        validate = "Verify legitimate sign-ins still succeed and the anomalous pattern stops. Roll back only the temporary restriction if it disrupts valid access."
    if case.get("affected_workloads"):
        verify = "Confirm which workloads should exist. Check exporter scope and permissions. Obtain a current independent inventory with the service owner."
        contain = "Keep affected workloads under independent observation until their running versions and access history are verified."
        fix = "Repair the inventory export or update the approved baseline only after verified retirement. Reconcile changes during the gap."
        validate = "Confirm the complete expected inventory in a fresh snapshot and compare each image with signed release evidence. Retain the prior exporter settings for rollback."
    if case["category"] == "deployment_drift":
        verify = "Compare each running image with the signed release and deployment baseline. Check canaries and approved rollbacks before intervening."
    if case["category"] == "untracked_deployment":
        verify = "Confirm the workload belongs to the approved inventory, identify its owner and obtain the signed release evidence before updating the baseline."
        contain = "Investigate the missing baseline first. Hold promotion only if the workload or build is unauthorized."
    links = sorted(
        {sources.get(p["source"]) for p in case["proofs"] if sources.get(p["source"]) in PROVIDER}
    )
    if "entra-workloads" in links:
        verify = "Confirm the expected service-to-service call with the application owner. Check new app credentials, roles and downstream access."
        contain = "If unauthorized, restrict the compromised application identity, preserving its configuration. Review other credentials and grants created during the incident."
        fix = "Remove unauthorized application credentials and grants after review. Replace exposed secrets and prefer short-lived workload identities where supported."
        validate = "Test the approved integration and confirm anomalous access and old credentials no longer work. Recover using a reviewed replacement identity."
    if case["category"] == "identity_sequence":
        follow_up = RULES[case["proofs"][-1]["event"]][2]
        if follow_up != "identity":
            verify += " " + PLANS[follow_up][0]
            if follow_up in signals.PLANS:
                fix += " " + PLANS[follow_up][2]
                validate += " " + PLANS[follow_up][3]
            if follow_up in (
                "data",
                "supply",
                "recovery",
                "visibility",
                "access",
                "workload",
                "cost",
                "network",
                *signals.PLANS,
            ):
                contain += " " + PLANS[follow_up][1]
    if links:
        verify += " " + " ".join(PROVIDER[k] for k in links)
    if case["context"]["environment"] == "prod" and case["family"] not in ("approved", "coverage"):
        validate += " Confirm production health and a fallback with the service owner."
    return {
        **interpretation(case),
        "verify_now": verify,
        "proposed_containment": contain,
        "durable_fix": fix,
        "validation_and_rollback": validate,
    }
