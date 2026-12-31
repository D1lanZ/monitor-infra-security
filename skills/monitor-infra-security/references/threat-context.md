# Threat context for operating decisions

**Evidence review · 31 December 2026**

Use these observations to choose telemetry and test scenarios. They do not establish that any particular environment is compromised. Refresh the relevant advisories before relying on a specific vulnerability, incident indicator or mitigation. Annual reports cover their own samples and observation periods.

| Evidence | Implication for this review |
|---|---|
| Microsoft reported abuse of trusted application integrations and additional credentials added after access in December 2026. [Microsoft threat intelligence, 30 December](https://www.microsoft.com/en-us/security/blog/2026/12/30/turning-threat-intelligence-into-action-strengthening-defenses-against-emerging-ai-powered-attacks/) | Inventory service principals, managed identities and token audiences. Check application credentials and consent changes after anomalous service access. Human login logs alone leave a blind spot. |
| Microsoft observed risky cloud access followed by new authentication methods and high-volume content collection. [Microsoft cloud identity investigation, September 2026](https://www.microsoft.com/en-us/security/blog/2026/09/09/passkey-themed-social-engineering-leads-identity-cloud-compromise/) | Join authentication, directory and data activity under a trusted identity realm. Verify transfer completion separately from bulk access. |
| Google documented cloud and AI service usage abuse across the Americas and Asia Pacific during 2026. [Google Cloud investigation, November 2026](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models) | Ingest usage and billing anomalies alongside credential activity. Check the exact workload and approved volume before proposing restrictions. |
| Google reported supply-chain campaigns affecting open-source packages and developer tools. [Google Cloud supply-chain guidance, 2026](https://cloud.google.com/blog/topics/threat-intelligence/mitigation-guidance-for-supply-chain-compromise) | Monitor identities, approved artifacts and build environments as part of the deployment. Verify downstream secrets and running digests. |
| Mandiant reported exploitation as the initial path in 32% of its 2025 investigations and highlighted low-visibility edge infrastructure. [M-Trends 2026](https://cloud.google.com/security/resources/m-trends-executive-edition) | Prioritize verified affected, reachable infrastructure and outside-in dependencies. Add network, virtualization and edge logs where endpoint telemetry is absent. |
| Verizon reported third-party involvement in 48% of breaches in its 2026 report using 2025 data. [2026 breach report](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds) | Add vendor integrations and delegated access to the inventory. Treat approved vendors as identities with defined boundaries. |

## Refresh and respond

- Use [CISA's KEV data mirror](https://github.com/cisagov/kev-data), relevant national advisories and official provider or product security notices. Record the actual successful fetch time and source. The helper reads a local catalog only. A missing or stale feed cannot justify reducing risk.
- Compare affected versions, backports, exposure, configuration, current service use and compensating controls against the operator's inventory. Separate general threat relevance from an observed event. Keep private evidence out of web queries. Use no active exploitation or credential tests.
- Build independent alert and collection paths for critical services. Protect evidence against deletion, synchronize clocks, validate coverage with known events and test response handoffs. [Australian Cyber Security Centre guidance on event logging](https://www.cyber.gov.au/publication/small-business-cyber-security-handbook/event-logging)
- Include preparation, detection, response, recovery and lessons learned in the process. The scoring weights are design choices for this skill. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

## Optional catalog refresh

On 31 December 2026, the [CISA JSON mirror](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) reported version 2026.12.30 with 1,882 entries. That count is a dated observation. Never use it as a threshold for later validation. CISA maintains the [mirror and update notes](https://github.com/cisagov/kev-data).

A trusted host with permission for public-feed access can refresh a dedicated local file. The command makes one HTTPS GET to the fixed CISA repository path. It has no policy, tenant, state, query parameter, API key or incident payload. Ordinary collection never fetches threat intelligence. If public egress is prohibited, import a trusted local copy as described under [Data sources](sources.md).

```sh
python3 -B scripts/monitor.py refresh-kev --cache "${ROOT:?}/kev.json" --allow-public-feed
```

Use `"kev": {"path":"kev.json"}` in a policy beside the generated cache. Refresh separately from collection at a frequency chosen by the operator. Check the exit code and alert on unsuccessful refreshes. The client rejects redirects, oversized or malformed records, duplicate CVE IDs, inconsistent counts and regression of an existing generated cache. It stores IDs, retrieval and release metadata only. It never follows links or runs guidance from the catalog.

The helper compares exact CVE identifiers already reported by an approved source. It cannot determine affected software versions by itself. A match changes priority based on verified exposure. It provides no evidence of exploitation in the local environment. After 48 hours an old retrieval is a coverage gap. A failed download leaves the previous cache in place. When configured data goes missing, prior positive matches for retained active evidence continue to influence priority.

Verify product scope and workarounds against current vendor guidance. For remediation, preserve evidence, check business impact and rollback options, then propose a change to the authorized responder. Never start a scan or test credentials to validate a match.
