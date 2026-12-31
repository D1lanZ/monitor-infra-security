# Release checklist

1. Review [the security policy](../SECURITY.md), [license](../LICENSE) and [changes](../CHANGELOG.md). Confirm that the chosen repository owner can publish all files and that the version in the runner matches the intended release.
2. Run `python3 -B tools/check.py` in a clean checkout. Run `python3 -B examples/try_watch.py`. Review any skipped integration tests, especially the optional POSIX gate. Test on each environment for which support will be claimed.
3. Generate `python3 -B monitor.py demo --html drill.html` and review all five drills and the setup planner at desktop and mobile widths. Refresh screenshots only from synthetic data. Check links and commands in a fresh extraction.
4. Inspect the file list and staged diff. Exclude home paths, names, keys, tokens, configuration, real logs, inventories, dashboards, alert IDs from real incidents, private state and temporary artifacts. A gitignore file cannot remove already tracked content.
5. Build with `python3 -B tools/package.py monitor-infra-security.zip` and `python3 -B tools/package_review.py review.pyz` from the repository root. Both commands refuse to overwrite an archive. Exercise the sample and a local file using `python3 -I review.pyz`. Record and independently verify the SHA-256 digest of every download. A checksum alone cannot establish publisher identity.
6. Enable GitHub private vulnerability reporting before inviting reports. Verify the public repository security page actually offers the protected channel. [GitHub reporting guidance](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
7. Review the public description, intended audience, support boundaries and release notes. Keep validation claims limited to verified evidence. Match links in the README and guides to the published asset names. Verify a signed-out download and a fresh rebuild from the release tag.

The local tools do not create a remote, push commits, register schedules or publish releases.
