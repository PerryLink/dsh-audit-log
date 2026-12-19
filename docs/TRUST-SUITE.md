# Trust Suite — audit, human exceptions, and review lenses

> **Non-official.** The Trust Suite is a set of independent community plugins by
> PerryLink. None of them is affiliated with, sponsored by, or endorsed by
> DeepSeek, and none is a certified security product or security audit. The
> plugins share an event contract, not a support contract.

This document is the single reference for how the Trust Suite plugins fit
together:

| Package | Role | npm |
|---|---|---|
| [dsh-permission-rules](https://github.com/PerryLink/dsh-permission-rules) | rule-based allow / deny / ask decisions and network policy; emits session audit rows | separate release line |
| [dsh-auto-review](https://github.com/PerryLink/dsh-auto-review) | second-model review of risky tool calls before execution; emits verdicts | separate release line |
| [dsh-review-inbox](https://github.com/PerryLink/dsh-review-inbox) | local queue of human exceptions (reviewer fallbacks, permission `ask` decisions) | `dsh-review-inbox@0.2.1` |
| [dsh-audit-log](https://github.com/PerryLink/dsh-audit-log) | hash-chained audit authority, retention, verify/export, CUA evidence | `dsh-audit-log@0.3.1` |
| [dsh-review-lenses](https://github.com/PerryLink/dsh-review-lenses) | ForgeLens filters for the Session review view | `dsh-review-lenses@0.2.0` |

The three packages in **this** repository family (`dsh-audit-log`,
`dsh-review-inbox`, `dsh-review-lenses`) were first published to npm on
2026-12-19. Those first publications used maintainer npm tokens and therefore
have **no npm provenance attestation**. GitHub tags and Releases for the same
versions already existed (v0.3.1, v0.2.1, v0.2.0); the documentation and tests
in this document are on `main` after those tags.

The first publish of each brand-new package name also exposed npm's public
`0.0.0-stage` placeholder briefly (`Temporary package placeholder for staged
publishing`). The real versions appeared after registry processing (about
1–2 minutes later) and `dist-tags.latest` now resolves to 0.3.1 / 0.2.1 / 0.2.0.
`npm stage list` showed no remaining staged entries after the versions became
public.

## Event flow

```text
dsh-permission-rules ── plugin:dsh-permission-rules/decision ──┐
                     └─ permissionRules/network ────────────────┤
                                                               ├─ session/event dispatch
dsh-auto-review ────── plugin:dsh-auto-review/verdict ────────┤   (internal/dispatch)
                                                               │
                             ┌─────────────────────────────────┴─────────────────────────────────┐
                             │                                                                 │
                       dsh-audit-log                                                   dsh-review-inbox
                  autoIngest: permission-rules.decision /                        automatic ingest:
                  permission-rules.network / auto-review.verdict                 auto-review fallbacks and
                  → audit.jsonl hash chain (+ anchor/head)                       permission-rules asks
                  → verify / export / tail / prune                               → items.jsonl exception queue
                             │                                                                 │
                             │                                                   human list/show/resolve
                             │                                                   (records a decision only;
                             │                                                    never executes a tool call)
                             │
CUA host: cua/operation-submit, user-questions/request ──► dsh-audit-log CUA evidence only
                                                          (cua.operation / cua.approval)

dsh-review-lenses: no session-event subscription; ForgeLens filters the changed files
                    and line ranges of the Session review view.
```

Key properties:

- `dsh-audit-log` and `dsh-review-inbox` **independently** subscribe to the
  same host `internal/dispatch` `session/event` stream. They do not import each
  other, do not share a file, and neither waits for the other.
- The audit log records **every mapped event**. The inbox records only **human
  exceptions** (see the table below).
- CUA evidence is captured by `dsh-audit-log` only.
- `dsh-review-lenses` is a UI filter for the review view; it is not part of the
  event/audit loop.

## Event contract (checked against the source plugins on 2026-12-19)

The two source packages were read at `dsh-permission-rules@0.10.1` and
`dsh-auto-review@0.16.2`. The 0.3.x hosts write these session records through
the host `appendPluginRecord` API, which produces the `plugin:`-prefixed names.
Both consumers accept the historical spellings as well.

| Source event | Historical spelling | audit-log mapping | review-inbox behavior |
|---|---|---|---|
| `plugin:dsh-permission-rules/decision` | `permissionRules/decision` | `permission-rules.decision`; outcome from `outcome` or `action`; target = `ruleId` or `source` | Enqueues only an enforced ask: `(action === "ask" || outcome === "ask") && !dryRun`. A `toolName` is required. `toolArgsHash` is not present in the event and is therefore not filled by automatic ingestion. |
| `plugin:dsh-permission-rules/network` | `permissionRules/network` | `permission-rules.network`; target = `domain[:port]` | Not mapped (network asks are out of the inbox MVP). |
| `plugin:dsh-auto-review/verdict` | `autoReview/verdict` | `auto-review.verdict`; outcome from `outcome`, `decision`, or `fallback` | Enqueues a verdict with a `fallback`, an `escalation`, or no `outcome` (an unsettled verdict). Settled verdicts are ignored. A `toolName` is required. |
| `plugin:dsh-auto-review/rejection`, `.../circuit`, `.../state`, `.../override` | `autoReview/*` | Not mapped | Not mapped |
| `cua/operation-submit`, `user-questions/request` | n/a | `cua.operation`, `cua.approval` (CUA evidence) | Not mapped |

The payload fields used by these mappings (seen in the source packages):

- permission-rules `decision` rows: `toolName`, `callId`, `source`, `action`,
  `outcome`, `cwd`, `policyHash`, optional `ruleIndex`, `ruleId`, `reason`,
  `passthroughReason`, `dryRun`, `granted`, quota fields.
- auto-review `verdict` rows: `reviewId`, `toolName`, `durationMs`, optional
  `decision`, `riskLevel`, `escalation`, `fallback`, `error`, `outcome`,
  `cached`, `reviewerPath`, `mode`.

Raw tool arguments are not part of either source event. Both consumers are
best-effort and silent on malformed events; a malformed event never breaks the
host dispatch.

### Duplicate handling

- audit-log dedupes in memory by `(sessionId, event.seq, eventType)`; there is
  no backfill after a restart, so a replayed event can be appended again.
- review-inbox dedupes by fingerprint (source, sessionId, tool, ruleId, reason,
  normalized evidence) and only drops a repeat while the earlier item is still
  open. Its listener does not dedupe by `seq`.

## Configuration and enablement

### dsh-audit-log

- `autoIngest: true` (default) — observes the three mapped event classes and
  CUA events (if `cuaIngest` is true). `autoIngest: false` disables all
  automatic capture; explicit `audit_log_append` / `ctx.auditLog` still work.
- `cuaIngest: true` (default) — CUA evidence only; disabling it leaves
  permission/auto-review session-event capture on.
- `path` — default `$DSH_HOME/audit-log/audit.jsonl`; state and lock files sit
  next to it.
- Retention/limits: `maxEntries`, `retentionDays`, `maxEvidenceBytes`,
  `maxDetailBytes`, `exportLimit` (see the main README).

### dsh-review-inbox

- Automatic ingestion is wired whenever `apply(ctx)` can register an
  `internal/dispatch` listener; there is no configuration switch to disable it.
  Malformed events and storage errors are swallowed.
- The explicit path is the four tools (`review_inbox_add`, `review_inbox_list`,
  `review_inbox_show`, `review_inbox_resolve`), the CLI, or the adapter helpers
  in `dsh-review-inbox/adapters`.
- Resolving an item records a human decision only. It does **not** approve,
  replay, or retry a tool call.

### Source plugins (outside these three repositories)

The events exist only if the source plugin actually writes its session audit
rows:

- `dsh-permission-rules` 0.3.x uses the host `appendPluginRecord` bridge and
  writes `plugin:dsh-permission-rules/decision` rows (with the network rows
  following the same path). On hosts where the bridge/capability is unavailable,
  it disables session-log audit with a warning instead of emitting bad records;
  `allowUnmarkedAudit` is a deliberate legacy escape hatch, not a default.
- `dsh-auto-review` writes `plugin:dsh-auto-review/*` records on hosts that
  expose `appendPluginRecord` (its documentation cites 0.2.2-rc.4+ hosts). On
  older hosts it probes the writer and writes no session events, keeping an
  in-memory mirror only.
- Consequently, if a source plugin has session audit disabled, the audit log
  and inbox are simply idle for that plugin's events. This is a documented
  limitation, not a retry consumer. Neither consumer emits its own source
  event, so enabling them does not create a loop.

## Commands

### Install / smoke (throwaway profile)

Use a temporary `DSH_HOME` so tests never touch your real profile:

```sh
export DSH_HOME="$(mktemp -d /tmp/dsh-trust-home-XXXXXX)"
dsh plugin --profile verify add dsh-audit-log
dsh plugin --profile verify add dsh-review-inbox
dsh plugin --profile verify add dsh-review-lenses
dsh plugin --profile verify list
```

For a local tarball use `dsh plugin --profile verify add /path/to/package.tgz`.
The lenses package still needs the host forge bundle
(`@deepseek-ai/dsh-experimental-forge-bundle`) for `forgePanel`; without it the
plugin stays inactive by design.

### Inspect the audit chain

```sh
node bin/dsh-audit-log.mjs verify --path "$DSH_HOME/audit-log/audit.jsonl"
node bin/dsh-audit-log.mjs tail --path "$DSH_HOME/audit-log/audit.jsonl" --limit 20
node bin/dsh-audit-log.mjs export --path "$DSH_HOME/audit-log/audit.jsonl" --format json --siem --out audit.siem.json
```

### Inspect / resolve the human-exception queue

```sh
node bin/dsh-review-inbox.mjs list --home "$DSH_HOME"
node bin/dsh-review-inbox.mjs show <id> --home "$DSH_HOME"
node bin/dsh-review-inbox.mjs resolve <id> --decision approve --note "reviewed" --home "$DSH_HOME"
```

### Tests

```sh
# dsh-audit-log
npm test
# dsh-review-inbox
npm test
# dsh-review-lenses
npm test
```

`dsh-audit-log/tests/trust-suite.test.mjs` feeds the 0.3.x plugin-prefixed
permission-rules and auto-review session events through one simulated
`internal/dispatch` listener and verifies that the resulting hash-chained
records verify. `dsh-audit-log/tests/ingest.test.mjs` and
`dsh-review-inbox/tests/ingest.test.mjs` cover the same event shapes on each
consumer independently.

## Verified layers (2026-12-19)

- **Source contract (read-only inspection):** the source packages emit the
  `plugin:`-prefixed session event types listed above and their payloads carry
  the fields the adapters read.
- **Unit/listener level:** both consumers accept the plugin-prefixed spellings;
  synthetic dispatch events produce the expected audit records / inbox items;
  the audit chain verifies; malformed events do not throw.
- **Audit writer level:** the batch of permission-rules and auto-review session
  events was written to a temporary audit log by the real listener and read back
  through `ctx.auditLog`; the chain verified. This is a simulated dispatch, not
  a live GUI session.
- **Combined installed-tarball simulation:** `dsh-audit-log@0.3.1` and
  `dsh-review-inbox@0.2.1` were installed from their packed tarballs into one
  throwaway profile, then the same three synthetic prefixed events were sent to
  both real listeners. Result: audit chain valid with 3 records (permission
  decision, fallback verdict, settled verdict); inbox had 2 open items
  (permission `ask` + auto-review fallback) and ignored the settled verdict.
- **Package level:** unit suites, `npm pack` contents, and temporary-profile
  install smoke were run for the three published packages.
- **Host compatibility:** DSH `0.3.0-rc.4` (`dsh --version`) was the host used;
  Node `v24.22.3`. DSH 0.3.0 stable was not published at the time, so no
  "0.3.0 final tested" claim is made.

**Not verified:**

- No end-to-end run in a live DSH Web GUI session: no real permission-rules or
  auto-review emission observed in a running profile, no real CUA session, no
  real browser plugin-card rendering of these packages. The tools were not
  invoked through a live GUI.
- No real GUI/agent session observed the inbox auto-enqueue from the source
  plugins. Only the listener-level simulations above were run.
- No multi-profile, Windows/NFS locking, SIEM ingestion, or performance tests.
- The first npm publications have no provenance attestation. `dsh-review-lenses`
  has a release workflow that supports OIDC trusted publishing for later
  versions once the package exists and the repository/workflow is configured as
  a trusted publisher; `dsh-audit-log` and `dsh-review-inbox` currently only
  have CI workflows, so later releases would need the same bootstrap/trusted
  publisher configuration added if provenance is desired.

## Scope, limits and security notes

- **Not an endpoint security product.** These plugins are local, best-effort
  tooling. They do not certify, enforce, or guarantee policy compliance.
- **Audit log** is tamper-evident against naive edits and prefix/tail deletion,
  but not tamper-proof: rewriting both the log and its local state can forge a
  consistent chain. No signing/HMAC, WORM, or remote anchor. Redaction is
  best-effort pattern matching, not DLP.
- **Review inbox** is a narrow queue. It stores only an allow-listed evidence
  object and optional SHA-256 hash of the tool arguments; raw arguments are
  rejected. `reason` is free text supplied by the caller and is not secret-
  scanned. It does not execute approvals, notifications, or multi-level
  workflows.
- **Review lenses** only filter files and point at lines in the Session review
  view using conservative patterns. SQL is parsed heuristically, secrets are a
  small pattern set, and `api-breaking` is symbol-level, not a type checker.
  They do not edit, comment, or call a model.
- **No shared storage / no imports between these three packages.** Each is
  independently installable; the only coupling is the host event contract and
  documentation-based conventions.
- **Non-official.** No DeepSeek endorsement, certification, or security audit is
  claimed or implied. DeepSeek and DeepSeek Harness are marks of their owners.

## License and sources

- `dsh-audit-log`: Apache-2.0 — `LICENSE`.
- `dsh-review-inbox`: Apache-2.0 — `LICENSE`.
- `dsh-review-lenses`: MIT — `LICENSE`.
- Source repositories:
  [dsh-audit-log](https://github.com/PerryLink/dsh-audit-log),
  [dsh-review-inbox](https://github.com/PerryLink/dsh-review-inbox),
  [dsh-review-lenses](https://github.com/PerryLink/dsh-review-lenses),
  [dsh-auto-review](https://github.com/PerryLink/dsh-auto-review),
  [dsh-permission-rules](https://github.com/PerryLink/dsh-permission-rules).
