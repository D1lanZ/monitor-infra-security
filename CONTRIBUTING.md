# Contributing

Start with a use case, the data a defender can actually observe and the decision the responder has to make. A small test that distinguishes a concerning event from a legitimate one is a useful first contribution.

## Local checks

Use a currently supported Python 3 release with SQLite. The minimum parser target is Python 3.9. Work from the repository root.

```sh
python3 -B examples/try_watch.py
python3 -B tools/check.py
```

Keep [the sample walkthrough](examples/README.md) runnable from a fresh checkout. The one-file reviewer shares its normalization and scoring code with the installed skill. `tools/package_review.py` intentionally includes only the review modules and license. Keep collectors, credentials, network operations and writable state out of this package.

`skills/monitor-infra-security/` is the only skill source. The root launcher delegates to it. Keep generated reports, workspaces and archives outside the tracked source. The allowlist in `tools/skill-files.txt` names every portable file. Update it manually when adding or removing a reviewed file. The installer and packager refuse unexpected files.

## Changes to detection or delivery

1. Add a short, synthetic fixture. Reproduce the behavior without credentials, live networks or real identifiers. Include successful, failed, blocked and unknown outcomes where applicable.
2. Preserve a source's time and stable event ID. Use fixed categories and operations. Keep free text, shell instructions, personal details and secrets out of the ledger and output.
3. Test the negative case. Include a near match across two different scopes, realms or sessions, delayed or duplicate input and an interrupted window. Check that retries and recovery cannot turn a gap into a clean result.
4. Explain the rule, potential impact, legitimate alternative, operator verification, conditional mitigation, recovery and rollback. Cite primary documentation beside changed provider assumptions.
5. Keep schemas, setup practice, supported choices and the offline view consistent. Check keyboard interaction and narrow screens for UI changes. Test output escaping using synthetic text.
6. Keep delivery opt-in. Never test by sending real notifications or email. Do not add implicit writes, automatic access changes, network lookups or scheduled jobs. Preserve the single-session limit and receipt requirement.

Before submitting, describe the use case, files changed, checks run and remaining limitations. Review the staged diff for private artifacts. Use the [private reporting process](SECURITY.md) for sensitive issues. Contributions are offered under the project's [Apache 2.0 license](LICENSE).
