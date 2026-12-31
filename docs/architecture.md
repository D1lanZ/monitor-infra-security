# What happens in one pass

The portable directory under [skills](../skills/monitor-infra-security/SKILL.md) contains the instructions, runner, schemas, examples and tests. The top-level launcher only selects that directory. A scheduler, application and incident receiver remain separate operator-controlled systems.

```text
Operator policy + approved exports / scoped reads
                         |
                 normalize and check
                         |
        correlate, prioritize and explain
                         |
            commit cases + alert queue
                         |
          +--------------+----------------+
          |                               |
    private review             approved receiver
                                          |
                               exact receipt recorded
                                          |
                              optional enrolled gate
                                          |
                          response notice + local hold
                                          |
                       app checks each protected request
```

## One-file review

The [standalone package](../tools/package_review.py) runs the same [preview](../skills/monitor-infra-security/scripts/preview.py) as the full CLI. It reads one selected file or two sample records, uses the existing adapters, scoring rules and response guidance, and prints evidence positions. An ephemeral key lets it group events within that run. It contains no provider client, alert receiver, application gate or ledger. The operator must supply a single coherent scope.

## Decision boundaries

| Component | Responsibility | Failure behavior |
|---|---|---|
| [Setup](../skills/monitor-infra-security/scripts/setup_workspace.py) | Private paths, selected feeds, practice and pilot | Never overwrite an existing workspace or silently recreate lost recurring state |
| [Collection](../skills/monitor-infra-security/scripts/collect.py) and [adapters](../skills/monitor-infra-security/scripts/adapters.py) | Read explicitly configured sources and translate known fields | Mark limited, stale, partial, unreadable and mismatched windows |
| [Engine](../skills/monitor-infra-security/scripts/engine.py) | Compare required sources, checkpoints and current inventories | Preserve usable positive evidence even with gaps |
| [Triage](../skills/monitor-infra-security/scripts/triage.py) and [signals](../skills/monitor-infra-security/scripts/signals.py) | Correlate by scoped identifiers and time, explain priority and link evidence | Cap uncertain impact and keep independent workflow problems visible |
| [Ledger](../skills/monitor-infra-security/scripts/ledger.py) | Commit evidence, case stages and queue intent together | Replaying the same data preserves pending IDs. A missing recurring ledger stops the pass. |
| [Delivery](../skills/monitor-infra-security/scripts/delivery.py) | Preview or send through a pinned, explicitly authorized route | Keep unverified and failed items outstanding. Reconcile uncertainty before retrying. |
| [Watch](../skills/monitor-infra-security/scripts/watch.py) | Combine one pass with optional delivery, approved guard evaluation and a refreshed queue | Report partial results and unresolved handoffs even when a later stage fails |
| [Session guard](../skills/monitor-infra-security/scripts/session_guard.py) and [application gate](../skills/monitor-infra-security/scripts/session_gate.py) | Check prior approval and evidence, then restrict one session only where the app checks it | Unverified evidence cannot initiate a hold. Gate read errors use an explicit application incident path. |

## What an agent receives

Prefer a private, minimized report. `review_counts` excludes linked child signals, `cases` includes the complete decision set and `pending` captures unresolved handoffs. A source-marked closure needs operator verification. The score is a review priority, not a probability estimate. The model can explain and propose actions. No language model is in the enforcement path.

A receipt confirms that a receiver accepted an alert ID. It does not establish that a human read it or that the incident is contained. A gate entry likewise requires application-side evidence of enforcement. Inspect the original sources and independently trusted systems before making those claims.

## Operating limits

A single writer handles a local SQLite ledger. Source queries are sequential. There is no cross-host consensus, remote session control, content inspection or automatic asset discovery. Missing inventory can conceal an entire service. Compare inputs to a separately maintained inventory and split large environments by trust boundary while preserving verified joins. See [capacity, retention and recovery](../skills/monitor-infra-security/references/operations.md).
