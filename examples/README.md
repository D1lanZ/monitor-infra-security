# Try an incident before you connect anything

All examples use fictional events. The CLI commands start in the repository root.

## What changed on the branch?

```sh
python3 -B monitor.py preview github-audit examples/audit.json
```

Read [the two records](audit.json) in order, then compare the priorities.

| Row | What happened | What to verify |
|---|---|---|
| 1 · P4 | GitHub rejected a branch update. | Check for later successful changes. |
| 2 · P2 | The same actor disabled branch protection a minute later. | Compare the rule change with an approved ticket and review subsequent commits. |

The later change deserves attention even though the earlier update failed. Neither event establishes that an unauthorized commit landed. An exit of `2` with this report means there is a case to review. [GitHub organization event reference](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)

With only [the standalone reviewer](../docs/start.md#review-an-export), save `audit.json` beside `review.pyz` and run `python3 -I review.pyz github-audit audit.json`.

## Would the same logs page you twice?

```sh
python3 -B examples/try_watch.py
```

The lab creates a temporary workspace, flags a sensitive export and a repository change, then replays the records. Two alerts stay pending. No duplicates appear. One feed then stops providing complete data and the review reports missing coverage. The lab cleans up on exit.

## Make five decisions

[Download the offline demo](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/security-review-demo.html) or generate it locally and open `drill.html` in a browser.

```sh
python3 -B monitor.py demo --html drill.html
```

| Drill | Question |
|---|---|
| Access and release | Does the same identity establish the same session? |
| Deployment drift | Which release evidence should match the running image? |
| Recovery check | Do three receipts prove all cases can close? |
| Session compromise | Which session could qualify for a temporary hold? |
| Treasury controls | Does payment approval prove settlement? |

Choose an answer, then **See evidence** to open the relevant case. **Back to drill** returns to your decision. **Hide questions** leaves the report available for independent review.

[Review screen](../docs/images/review.png) · [Set up your own feeds](../docs/start.md) · [Source formats](../skills/monitor-infra-security/references/sources.md)
