"""Portable application audit signals. All identifiers here are already pseudonymous."""

APPLICATION_RULES = {
    "repository_change": ("Repository visibility changed", 56, "repository"),
    "repository_safeguard": ("Repository safeguard disabled or overridden", 71, "repository"),
    "suspicious_activity": ("Source flagged suspicious activity", 52, "provider"),
    "emergency_access": ("Emergency identity used", 75, "emergency"),
    "unapproved_consent": ("Application access granted outside policy", 72, "consent"),
    "unapproved_forwarding": ("Forwarding outside approved destinations", 68, "mail"),
    "restricted_export": ("Restricted data export flagged", 75, "restricted"),
    "approval_bypass": ("Required approval control bypassed", 88, "control"),
    "payment_file_mismatch": ("Payment file differs from the approved batch", 93, "settlement"),
    "payee_change": ("Beneficiary details changed", 51, "beneficiary"),
    "payment_submitted": ("Payment submission flagged for review", 49, "settlement"),
    "payment_approved": ("Payment approval flagged for review", 54, "settlement"),
    "payment_released": ("Payment release flagged for review", 74, "settlement"),
}
SEQUENCES = {
    "payee_then_payment": ("Payment uses recently changed beneficiary details", 85, "beneficiary"),
    "self_approval": ("The same identity submitted and approved a payment", 91, "segregation"),
}
PAYMENT_STEPS = {"payment_submitted", "payment_approved", "payment_released"}
URGENT = set(APPLICATION_RULES) - PAYMENT_STEPS
SENSITIVE = set(APPLICATION_RULES) - {"suspicious_activity", "emergency_access"}
ACUTE = set(SEQUENCES) | {"approval_bypass", "payment_file_mismatch"}


class PaymentHistory:
    """Link only successful operations in the same namespaced transaction or revision."""

    def __init__(self, span):
        self.span = span
        self.revisions = {}
        self.makers = {}

    def observe(self, event, add):
        if event["outcome"] != "success":
            return
        category = event["category"]
        revision = event.get("beneficiary_ref")
        transaction = event.get("payment_ref")
        actor = event.get("actor")
        if category == "payee_change" and revision:
            self.revisions[revision] = event
        if category not in PAYMENT_STEPS:
            return
        changed = self.revisions.get(revision)
        if changed and 0 < event["at"] - changed["at"] <= self.span:
            add(event, "payee_then_payment", [changed])
        if not (transaction and actor):
            return
        pair = transaction, actor
        if category == "payment_submitted":
            self.makers[pair] = event
        elif category == "payment_approved":
            submitted = self.makers.get(pair)
            if submitted and 0 < event["at"] - submitted["at"] <= self.span:
                add(event, "self_approval", [submitted])


PLANS = {
    "repository": (
        "Compare the repository audience, rules, release protections and audit actor with the approved change. Check new clones and downstream releases.",
        "If unauthorized, have the repository owner restore the affected protection or prior visibility and review recent releases and exposed secrets.",
        "Require reviewed policy changes, narrow bypass permissions and preserve an independent audit stream.",
        "Verify expected access, required reviews and release integrity. Use the previous reviewed policy if the change interrupts a valid build.",
    ),
    "emergency": (
        "Verify the emergency declaration, custodian, independent witness, session and actions against the access register.",
        "Escalate to the duty lead. Preserve an independent recovery path. Never automatically suspend an emergency identity.",
        "Review custody and expiry, account for each action and replace exposed recovery material under dual control.",
        "Test the approved recovery path with the owner before retiring any temporary grant. Restore the prior reviewed access path if needed.",
    ),
    "consent": (
        "Check the client and publisher, requested scopes, affected identities, approver and subsequent token use.",
        "If unauthorized, have the identity team restrict the specific grant and investigate existing tokens and affected applications.",
        "Require approval for sensitive scopes, remove unused permissions and restrict who can authorize application access.",
        "Verify the unauthorized grant is ineffective and approved integrations still work. Recover using the last reviewed permissions.",
    ),
    "mail": (
        "Check the rule creator, destination policy, active sessions, delegated access and downstream changes through an independent channel.",
        "Have the messaging team preserve rule history and disable only the verified unauthorized rule. Alert affected data owners through a trusted channel.",
        "Review delegated grants, restrict external forwarding and require independent verification for sensitive requests.",
        "Verify the rule stays absent, legitimate routing works and any related access is contained. Restore only a reviewed rule.",
    ),
    "restricted": (
        "Check classification, exporter, destination, volume and authorization with the data owner. Keep records inside the approved system.",
        "For confirmed unauthorized transfer, request a pause of the specific export and limit access to the destination. Involve the privacy or security lead.",
        "Enforce destination controls and audited, time-limited export grants. Review downstream copies.",
        "Check the receiving system and audit trail. Test approved access and undo only the temporary restriction once safe.",
    ),
    "control": (
        "Compare the actual approval chain, policy version, actors and signed change record. Rule out an authorized emergency exception.",
        "Have the process owner pause the affected request if unauthorized. Preserve approval history and leave unrelated work running.",
        "Enforce separation of duties on the server and require fresh independent approval after any material change.",
        "Verify the same identity cannot approve its own work. Test a valid workflow and revert to the prior reviewed policy if necessary.",
    ),
    "beneficiary": (
        "Verify the exact payee revision with a known contact using independently held details. Compare the change record, second approval and linked payments.",
        "Ask payment operations to review the affected item before release. If funds may have moved, contact the financial institution immediately through its verified fraud channel.",
        "Require a second person to verify beneficiary changes and repeat approval for payments tied to changed instructions.",
        "Reconcile the bank status, approved revision and audit trail. Revert only a verified incorrect change under dual control. Never resubmit blindly.",
    ),
    "segregation": (
        "Verify the maker and approver against the same immutable payment revision. Check delegation, shared identities and any authorized exception.",
        "Escalate to an independent controller before release. If funds may have moved, contact the financial institution immediately through its verified fraud channel.",
        "Block self-approval in the transaction system, separate entitlements and invalidate approvals after edits.",
        "Test a rejected self-approval and a valid two-person flow. Reconcile settlement before a reviewed recovery. Avoid duplicate payments.",
    ),
    "settlement": (
        "Compare the approved batch, integrity result, control totals, release channel and independent bank status inside the payment system.",
        "Request a review of this batch before release. If funds may have moved, contact the financial institution immediately through its verified fraud channel.",
        "Bind approval to the exact batch version, reauthorize changes under dual control and protect the handoff.",
        "Reconcile the bank acknowledgement and ledger first. Restore the verified batch only after independent confirmation that it cannot settle twice.",
    ),
}

INTERPRETATION = {
    "repository": (
        "A visibility or control change could expose code or allow unreviewed changes.",
        "A planned migration, visibility restriction or approved maintenance exception may explain this event.",
    ),
    "emergency": (
        "Emergency access can bypass normal safeguards and affect recovery.",
        "A documented outage or a scheduled recovery exercise can require emergency access.",
    ),
    "consent": (
        "A delegated application could retain access to data after the original session ends.",
        "A newly approved integration might be missing from the policy inventory.",
    ),
    "mail": (
        "Correspondence or change requests could be exposed or redirected.",
        "A migration or a reviewed routing exception might explain the change.",
    ),
    "restricted": (
        "Sensitive material could reach an unapproved audience.",
        "An authorized regulatory extract, backup or scheduled publication may explain the export.",
    ),
    "control": (
        "A sensitive change might take effect without independent review.",
        "An approved emergency procedure or a delayed audit record may explain the missing step.",
    ),
    "beneficiary": (
        "A payment could be directed to the wrong destination. A change or submission alone does not establish settlement.",
        "An independently verified supplier update may be legitimate. Confirm the exact revision and timing.",
    ),
    "segregation": (
        "One identity appears to control two payment stages. This can defeat independent review.",
        "A shared integration identity may hide two independent human approvals. Check the authoritative workflow.",
    ),
    "settlement": (
        "Unauthorized or duplicate settlement is possible. Verify actual movement independently.",
        "A reviewed file regeneration or a delayed acknowledgement can produce a discrepancy.",
    ),
}
