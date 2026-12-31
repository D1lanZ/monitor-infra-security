# Monitor Infrastructure Security

A small security skill for **Codex, Claude Code, Cursor** and other agent hosts. It groups related audit events, ranks incidents and shows what to check next. You can also run it entirely offline with Python.

[**Get the skill**](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/monitor-infra-security.zip) · [Try the offline demo](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/security-review-demo.html) · [Review one file](#review-one-file) · [Apache 2.0](LICENSE)

![Synthetic example in UTC. A risky sign-in at 11:48:15 and an unusual transfer at 11:54:12 share one identity.](docs/images/incident.svg)

<details>
<summary><strong>Same identity, six minutes apart. Was it the same session?</strong> Reveal the answer.</summary>

**You can’t tell yet.** These two events deserve one urgent investigation. The records share an identity but lack a matching session reference. Confirm the sign-in independently, check the destination and verify whether the transfer completed. A scheduled export could explain it.

The reviewer groups the signals into **one P1 case**. The score sets review order. It doesn’t establish a breach or authorize a lockout.

</details>

Download the [interactive demo](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/security-review-demo.html) and open it in a browser. Try five decisions, check the evidence and switch to **Set up** when ready. No account or data upload.

## Review one file

Download [`review.pyz`](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/review.pyz) and [verify it](docs/start.md#verify-a-download). From the download directory, run the built-in sample with Python 3.9+. No installation or extra packages.

```sh
python3 -I review.pyz
```

Already cloned this repo? Run `python3 -B monitor.py preview` from the root.

To try an authorized export, choose one command and substitute your local filename.

```sh
python3 -I review.pyz github-audit audit.json
python3 -I review.pyz aws-cloudtrail events.json
python3 -I review.pyz entra-signins signins.json
```

It shows the top three cases, source row numbers and immediate checks. Add `--json` for every case. Nothing is sent or saved. One file cannot establish complete coverage. [Try a sample export](examples/README.md) · [All 12 formats and limits](docs/start.md#review-an-export)

## Install the skill

1. [Download and verify the skill ZIP](docs/start.md#install-the-skill). Copy the extracted `monitor-infra-security` folder into your host’s skills directory.
2. Start a fresh chat and paste this request.

```text
Use monitor-infra-security. Ask what to monitor, how often and where to alert.
Run a practice incident first. Walk me through testing each connection.
```

The skill works with AWS, Azure, Entra, Google Cloud, Kubernetes, GitHub, CI/CD and custom feeds. [See supported sources](skills/monitor-infra-security/references/sources.md) · [Preview guided setup](https://github.com/D1lanZ/monitor-infra-security/releases/latest/download/guided-setup.html)

## Before going live

Your host runs each check. Keep native urgent alerts active between runs. Missing feeds and unconfirmed deliveries stay visible. External delivery and [single-session holds](skills/monitor-infra-security/references/session-holds.md) require separate authorization and integration.

[Deployment guide](docs/rollout.md) · [How scoring works](skills/monitor-infra-security/references/triage.md) · [Security](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [Releases](https://github.com/D1lanZ/monitor-infra-security/releases)
