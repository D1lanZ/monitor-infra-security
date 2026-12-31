# Security policy

## Report privately

Use [Report a vulnerability](https://github.com/D1lanZ/monitor-infra-security/security/advisories/new) on GitHub. Keep security reports out of public issues, pull requests and screenshots. If the form is unavailable, request a private channel in a public issue without disclosing technical details. Wait for a protected channel before sharing the report. [GitHub private reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)

Include the release, affected component, expected behavior, actual impact and a minimal synthetic reproduction. Never attach production data, private configuration, keys, bearer material, raw logs, account identifiers, payment records, generated reviews or a ledger. If real access is at risk, notify incident response through your organization's approved route immediately.

## Trust boundaries

- Review the exact source and dependencies before enabling a runner. Use a supported Python release with SQLite, trusted vendor binaries, scoped read-only access and independent alert credentials.
- Treat external log content and model output as untrusted. Keep policy, routing, temporary response approvals, deployment baselines and scheduler commands under independent operator control.
- Use a separate workspace per security boundary. Limit private file access, backups and retention. The ledger contains pseudonymous incident data and is not encrypted by the skill. Use appropriate host storage controls.
- HTTP intake is opt-in and requires an exact route fingerprint and matching alert receipt. The receiver must use a non-email path. Do not attach delivery authority directly to a general-purpose AI shell.
- The session gate is an optional reference integration for a controlled local host. It trusts the operator, processor and authenticated application. A compromised writer, forged upstream telemetry or bypassed application middleware can invalidate the decision. Do not enable it where isolation, trusted time, independent evidence or complete route coverage cannot be guaranteed.
- Keep native detection, access controls, independent monitoring and rehearsed recovery paths. Test interruptions, failover, duplicate events, denied reads and an actual restore before relying on the service.

The offline tests check synthetic behavior. This distribution does not assert independent certification, active monitoring, a guaranteed delivery time or production validation against a particular tenant.
