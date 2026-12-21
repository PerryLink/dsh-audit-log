# dsh-audit-log

A local hash-chained audit log for DeepSeek Harness (**0.3.2**; host-only, pure
JavaScript, no build step, no third-party dependencies).

> **Disclaimer**: This is an independent community plugin by PerryLink and is
> **not affiliated with, sponsored by, or endorsed by DeepSeek**. DeepSeek,
> DeepSeek Harness and related marks belong to their respective owners.
> License: Apache-2.0.
>
> 中文说明：[README.md](README.md).

> **npm status (2026-12-19):** `dsh-audit-log@0.3.2` is published on npm as
> its first release. It was uploaded with a maintainer npm token, so this first
> publication has **no npm provenance attestation**. Install it with
> `dsh plugin --profile web add dsh-audit-log`; GitHub and local installation
> remain supported.

`dsh-audit-log` is the **integrity / retention / SIEM-export authority** for
audit events. Events are appended to JSONL and every record is chained with
`sha256(prevHash + canonical payload)`. The plugin provides a `ctx.auditLog`
service for other host plugins and registers four model-visible tools:
`audit_log_append`, `audit_log_verify`, `audit_log_export`, and
`audit_log_tail`. On mount (`autoIngest: true` by default) it also observes the
host `internal/dispatch` `session/event` stream and automatically records
`permissionRules/decision`, `permissionRules/network`, and `autoReview/verdict`
(including the 0.3.x `plugin:`-prefixed spellings). Since 0.3.0,
`cuaIngest: true` is the default and the plugin additionally records CUA
operations and best-effort observations of CUA app-access / system-input
approvals; see [CUA evidence bridge](#cua-evidence-bridge).

```text
$DSH_HOME/audit-log/
├── audit.jsonl              # append-only event log (one JSON object per line)
├── audit.jsonl.state.json   # local anchor + chain head (detects peeled-off prefix/tail)
└── audit.jsonl.lock         # cross-process append/prune mutex
```

`DSH_HOME` defaults to `$DSH_HOME` and otherwise to `~/.dsh` (the same
convention as `dsh-install-ledger`).

Last verified: DeepSeek Harness `dsh-v0.3.0-rc.4` (2026-12-18, re-checked
2026-12-19 on Node `v24.22.3`). DSH 0.3.0 stable had not been released at that
time.

## Install and enable (temporary profile verified; real session tool calls not verified)

This package is a standard DSH bundle:

- `package.json` declares `dsh.bundle.patch: ./cordis.patch.yml`, and
  `cordis.patch.yml` inserts a host row with id/name `dsh-audit-log`.
- Install the package directory or packed tarball through DSH's plugin install
  entry points (Plugin Manager / `install_bundle`); the exact profile activation
  flow depends on the host version. The package was installed in a throwaway
  DSH profile and the plugin row was checked with `--dump-config` on
  2026-12-18/2026-12-19. The tools were **not** invoked from a running GUI
  session. The plugin lifecycle (`ctx.provide` / `inject` / `ctx.effect`) was
  also exercised directly with the checkout's Cordis 4.2.1 runtime.
- There is no client/UI entry point. An icon and `locale/*.json` display
  metadata are provided (plugin card). The real GUI rendering is **unverified**.
- There is no exported `Config` schema; configuration is validated manually in
  `apply(ctx, config)` and invalid values fail activation.

```sh
# npm (first publication: 2026-12-19)
dsh plugin --profile web add dsh-audit-log

# GitHub channel
dsh plugin --profile web add github:PerryLink/dsh-audit-log

# local checkout or packed tarball
dsh plugin --profile web add /path/to/dsh-audit-log
```

`web` is only an example profile name; pass the profile you actually use.

## Trust Suite

`dsh-audit-log` is part of the PerryLink **Trust Suite**. The suite is a set of
independent, non-official plugins that together provide permission decisions,
AI pre-execution review, a human-exception queue, a tamper-evident audit trail,
and review lenses:

- [dsh-permission-rules](https://github.com/PerryLink/dsh-permission-rules) —
  rule-based allow / deny / ask decisions and network policy.
- [dsh-auto-review](https://github.com/PerryLink/dsh-auto-review) — a second
  model reviews risky tool calls before execution.
- [dsh-review-inbox](https://github.com/PerryLink/dsh-review-inbox) — a local
  queue for human exceptions (reviewer fallbacks and permission `ask`
  decisions).
- **dsh-audit-log** (this package) — the hash-chained audit authority.
- [dsh-review-lenses](https://github.com/PerryLink/dsh-review-lenses) — review
  lenses for the Session review view (a UI filter, not part of the event loop).

The shared event contract, configuration, commands, verified layers and limits
are documented in [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md). In short:
permission-rules and auto-review emit log-only session events; audit-log and
review-inbox independently subscribe to those events (audit-log records every
mapped event, review-inbox enqueues only human exceptions); CUA evidence is
captured by audit-log only; review-lenses is not event-driven. The packages
share no storage and do not import one another.

## Configuration

Defaults from `cordis.patch.yml`; every field is optional:

| Option | Default | Meaning |
|---|---|---|
| `path` | `$DSH_HOME/audit-log/audit.jsonl` | Absolute log path (an explicit absolute path is recommended). `state` is `<path>.state.json`; the lock is `<path>.lock`. |
| `autoIngest` | `true` | Automatically record the three mapped session-event classes from permission-rules / auto-review. `false` disables all automatic ingestion and leaves only explicit tool/service writes. |
| `cuaIngest` | `true` | While `autoIngest` is enabled, additionally capture CUA operation/approval evidence. `false` disables only CUA capture. `autoIngest: false` disables all automatic capture. |
| `maxEntries` | `10000` | Maximum retained entries; `0` = unlimited; maximum `1,000,000`. Oldest prefix entries are pruned first. |
| `retentionDays` | `0` | Age-based retention; `0` = disabled; maximum `36500`. The oldest prefix with `ts < now - days` is pruned. |
| `maxEvidenceBytes` | `16384` | Serialized `evidence` limit in bytes per record; larger values are rejected. |
| `maxDetailBytes` | `65536` | Serialized `detail` limit in bytes per record; larger values are rejected. |
| `exportLimit` | `1000` | Default `audit_log_export` limit when no explicit `limit` is passed; `0` = unlimited; maximum `10000`. |

```yaml
- insert:
    - id: dsh-audit-log
      name: dsh-audit-log
      config:
        autoIngest: true
        cuaIngest: true
        maxEntries: 10000
        retentionDays: 0
        maxEvidenceBytes: 16384
        maxDetailBytes: 65536
        exportLimit: 1000
```

## CUA evidence bridge (0.3.0)

CUA is enabled by default in DSH 0.3.0-rc.x. The host currently has **no**
durable CUA approval event, and the operation-submit event carries no input
text or screenshots. This plugin records **evidence only**: it is not a CUA
control plane, does not intercept or veto, and does not change UI or host
behavior.

Observation points (metadata only):

1. `cua/operation-submit` (emit): emitted for every native CUA request with
   `sessionId`, `method`, `target?{appId,appName,windowId?}`,
   `useSystemInput?`, and `finished`. After `finished` settles, the plugin
   appends one `cua.operation` record and **does not block** the submit path.
   The event contains no input text, paste content, screenshots, or clipboard
   content. The plugin deliberately does **not** listen to
   `cua/operation-prepare` (which carries raw `typeText`/`paste` content and
   would alter host prepare behavior).
2. `user-questions/request` (waterfall): CUA app access (question id
   `cua-app-access`, `intent.kind: "approval"`) and explicit system-input
   approval (`cua-system-input`) are asked through this waterfall. The plugin
   registers a **passthrough observer** (`prepend: true`, appends after the
   result settles) that always calls `next()`. Non-CUA requests pass through
   unchanged; CUA answers/errors are returned or rethrown unchanged. It records
   the locally generated `requestId`, structured intent
   (`kind`/`questionId`/`subject`/`remember`), and outcome. It **does not record
   question text, detail text, option copy, or free-text "Other" answers.**

Record shapes:

```json
{
  "type": "cua.operation",
  "actor": "agent",
  "sessionId": "sess-...",
  "tool": "cua.typeText",
  "target": "Editor@win-1",
  "outcome": "settled",
  "evidence": {
    "method": "typeText",
    "target": { "appId": "app-...", "appName": "Editor", "windowId": "win-1" },
    "useSystemInput": false,
    "finished": { "settled": true, "ok": true, "windowId": "win-1" }
  }
}
```

```json
{
  "type": "cua.approval",
  "actor": "dsh-cua",
  "sessionId": "sess-...",
  "target": "1Password",
  "outcome": "approved",
  "evidence": {
    "requestId": "<uuid>",
    "intent": { "kind": "approval", "questionId": "cua-app-access", "subject": "1Password", "remember": true }
  }
}
```

- `cua.operation.outcome` is `settled` (`finished` resolved normally) or
  `failed` (`finished` rejected unexpectedly; the host contract says it never
  rejects). **The host event does not report native success/failure/cancel**,
  so the record only says "the request settled" and never fabricates a result.
  Correlate with the session JSONL tool result to learn the operation outcome.
- `cua.approval.outcome` is one of `approved` / `rejected` / `cancelled` /
  `timed_out` / `unavailable` / `error`. `requestId` is a correlation id
  generated locally by the plugin (the host does not currently provide a
  durable request id). It is written once after the request settles;
  **pending requests are never written**. `actor` identifies the observation
  source (`dsh-cua`), not the decision-maker (the host does not record the
  answerer either).
- `cua.approval.outcome` reflects the answer observed on `user-questions`. The
  caller may still refuse the grant afterwards (for example, an app-consent
  revision check), so it **does not guarantee that consent was persisted or
  took effect**; confirm actual consent through the CUA app-consent list / host
  storage.
- Attribution is based on the host question id plus `intent.kind: "approval"`
  (the model-visible `ask_user_question` tool cannot set `intent`). This is
  observation metadata, not cryptographic proof of origin. The CUA first-use
  notice (`cua-first-use`) is not an authorization decision and is not recorded.
- This observer only sees the `user-questions` waterfall. Requests completed
  before the plugin loaded, handled outside this waterfall, or still pending
  during a plugin/host crash are not in the chain. It is not a veto and cannot
  stop or revoke a grant.

## Record format and hash chain

```json
{
  "v": 1,
  "id": "8f0c2c7e-... (uuid)",
  "seq": 1,
  "ts": "2026-12-14T10:00:00.000Z",
  "type": "tool.call",
  "actor": "agent",
  "sessionId": "sess-42",
  "tool": "read",
  "target": "/tmp/x",
  "outcome": "success",
  "detailHash": "64-char lowercase hex or null",
  "evidence": { "ok": true },
  "prev": null,
  "hash": "sha256(prev + '\\n' + canonical(payload))"
}
```

- `payload` is **all** fields except `hash` (including `prev`); `canonical` is
  deterministic JSON with recursively sorted keys.
- `hash = sha256((prev ?? '') + '\n' + canonical(payload))`, where `prev` is the
  previous record's `hash` and genesis is `null`.
- `seq` starts at 1; after retention pruning it continues at `anchor.seq + 1`
  instead of resetting.
- `detail` **is never stored in plaintext**; only `detailHash` is kept. Passing
  `detail` computes `sha256(canonical(scrubValue(detail)))`; passing
  `detailHash` (64 hex) validates and lowercases it; passing both requires them
  to agree.
- `evidence` is optional; it is scrubbed and stored (`null` when absent).
- `ts` is the host's current UTC time (ISO 8601). **The service and tools never
  accept caller-supplied timestamps**, preventing backdated audit times; the
  library-level `appendEvent(input, { now })` exists for embedding/tests.

## Integrity verification (`verify`)

`verify` recomputes each record hash, checks `prev`/`seq` linkage, the retained
prefix anchor, the tail chain head, and the state snapshot. It returns:

- `ok` and `valid`: **both are the chain verdict** (`true` = pass). Detected
  tampering is a normal return value (`ok: false` + `firstBad`), not an
  exception; only read/option errors become `{ ok: false, error }` at the tool
  layer.
- `count`: records verified before the failure point; for a tail/head mismatch,
  the total number of verified records.
- `head` / `anchor`: `{ seq, hash }` (omitted when absent).
- `firstBad`: `{ index, line?, seq?, id?, reason, message? }`. `index` is the
  0-based record index (`-1` for state-file errors); `line` is the 1-based file
  line number.

| `reason` | Meaning |
|---|---|
| `invalid-json` | a line is not valid JSON |
| `invalid-record` | the record is not an object, fields are missing/mistyped, the version is unsupported, or the hash format is invalid |
| `missing-anchor` | the state file is missing and the first record is not genesis (the retained prefix cannot be verified) |
| `prev-mismatch` | the link to the previous record's `hash` is broken (reordering, deleted middle line, edited `prev`, deleted first line) |
| `seq-mismatch` | `seq` is not contiguous |
| `hash-mismatch` | the payload was modified and no longer matches the stored `hash` |
| `truncated-tail` | the state `head` is ahead of the log (tail deleted) |
| `head-mismatch` | the log tail disagrees with state `head` (including records appended outside the service) |
| `state-invalid` | corrupt/illegal state file (`index: -1`) |

The state snapshot is a **local anchor**: after pruning, `anchor` = the last
pruned record and `head` = the last retained record. The first retained record
must satisfy `prev == anchor.hash` and `seq == anchor.seq + 1`. If the state
file is lost, a genesis log can still be verified and state is rebuilt on the
next append, but **tail truncation can no longer be detected**. A previously
pruned log reports `missing-anchor` and refuses further writes (fail closed).
If the log tail disagrees with state, append/prune also refuse to modify it.

## Retention

- `maxEntries` / `retentionDays` are enforced on every `append`;
  `ctx.auditLog.prune()` or the library `pruneLog()` can run them immediately.
- Only the **oldest contiguous prefix** can be pruned (removing a middle record
  would break the chain). Pruning writes a new `anchor` and keeps the remaining
  chain verifiable.
- Age pruning depends on write order (`ts` is expected to be monotonic); old
  records outside the prefix due to clock rollback are not removed by that pass.
- Emptying the log is allowed: `kept = []`, `head = null`, while `anchor` keeps
  the last pruned record; the next append continues from `anchor.seq + 1` with
  `prev = anchor.hash`.

## Redaction (best effort, not DLP)

Before writing, the plugin scrubs `actor`/`sessionId`/`tool`/`target`/`outcome`/
`type` and recursively scrubs `evidence`. It scrubs again on read (`export`,
`tail`) to defend against old data or external edits. `detail` is stored only
as a hash.

- Sensitive key names (exact or suffix match after normalization):
  `authorization`, `cookie`, `token`, `accessToken`, `refreshToken`, `idToken`,
  `apiKey`, `X-Api-Key`, `secret`, `clientSecret`, `privateKey`, `accessKey`,
  `password`, `passwd`, `pwd`, `passphrase`, `credential(s)`, `pat`, etc. Their
  values become `[REDACTED]`.
- String patterns: PEM private-key blocks, `Bearer/Basic/Token <v>`, whole
  `Authorization`/`Cookie` header values, `gh[pousr]_…`, `github_pat_…`,
  `sk-…`/`pk-…`/`rk-…`, `xox[baprs]-…`, `AKIA/ASIA…`, `AIza…`, `glpat-…`,
  `npm_…`, `hf_…`, JWTs (`eyJ….….…`), URL userinfo
  (`scheme://user:pass@host`), JSON quoted key-values (`"token": "…"`), and
  `key=value`/`key: value` (including `token=`, `password=`, `api_key=`,
  `X-Amz-Signature=`, `sig=`, `key=`, etc.).
- Design trade-off: over-redaction is preferred to leaking known secret shapes
  (for example, `key=value` inside ordinary text is also replaced). Non-secret
  names such as `tokenCount`, `author`, and `actor` are unaffected.
- **Limits**: unknown/custom secret formats can pass; environment variables are
  not scanned; data is not encrypted and no file permissions or access control
  is set up. Callers should still avoid passing secrets.

## CLI (operations / CI)

```sh
node bin/dsh-audit-log.mjs verify --path /path/to/audit.jsonl
node bin/dsh-audit-log.mjs export --path /path/to/audit.jsonl --format json --siem --limit 1000
node bin/dsh-audit-log.mjs tail --path /path/to/audit.jsonl --limit 20
node bin/dsh-audit-log.mjs prune --path /path/to/audit.jsonl --max-entries 10000 --retention-days 30
```

`verify` exits 0 for a valid chain and 1 for an invalid chain, so it can be put
in cron/CI. `export` writes to stdout by default; `--out` writes a file. The
default path is `$DSH_HOME/audit-log/audit.jsonl` (override with
`--path`/`--home`).

## Model-visible tools

| Tool | Parameters | Return / behavior |
|---|---|---|
| `audit_log_append` | `type` (required), `actor`, `sessionId`, `tool`, `target`, `outcome`, `detailHash`, `detail` (object), `evidence` (object) | Append an event; returns `ok/id/seq/hash/prev?/ts/pruned`. `actor` defaults to `"agent"` inside an agent session and `"unknown"` otherwise; `sessionId` defaults to `exec.agent.session.id`. |
| `audit_log_verify` | none | Returns `ok/valid/count/head?/anchor?/firstBad?`; `ok` is the chain verdict. |
| `audit_log_export` | `format` (`jsonl`\|`json`), `from`, `to`, `type`, `types`, `siem`, `limit` | Returns `ok/format/count/total/truncated/siem/data`; `data` is the exported text. |
| `audit_log_tail` | `limit` (1–10000, default 20) | Returns `ok/count/total/events` (oldest→newest, including the newest N). |

`audit_log_export` treats `from`/`to` as a **closed interval** over `ts` (ISO
8601 or epoch ms); `type`/`types` are exact matches; `limit: 0` means unlimited
(default `exportLimit`). With `siem: true`, each record is flattened to
ECS-style fields:

```json
{
  "@timestamp": "record.ts",
  "event.kind": "event",
  "event.category": ["audit"],
  "event.action": "record.type",
  "event.outcome": "record.outcome or unknown",
  "event.id": "record.id",
  "event.sequence": 1,
  "user.name": "record.actor",
  "session.id": "record.sessionId",
  "tool.name": "record.tool",
  "host.name": "os.hostname()",
  "audit.schema": "dsh-audit-log/v1",
  "audit.version": 1,
  "audit.target": "record.target",
  "audit.detail_hash": "record.detailHash",
  "audit.evidence": { "...": "scrubbed evidence" },
  "audit.hash": "record.hash",
  "audit.prev_hash": "record.prev",
  "message": "type outcome actor=... tool=... target=..."
}
```

## Using the service from other plugins (`ctx.auditLog` event contract)

Other host plugins declare an `auditLog` dependency (Cordis `inject`; the
checkout's Cordis 4.2.1 runtime has verified that a dependent plugin can read
the service):

```js
// Another host plugin
export const inject = ['auditLog']

export function apply(ctx) {
  const result = ctx.auditLog.append({
    type: 'policy.deny',          // required; dot-separated is recommended; ≤128 chars; open set, no enum validation
    actor: 'plugin:my-guard',     // who triggered it; ≤256; defaults to 'unknown'
    sessionId: 'sess-...',        // optional; ≤256
    tool: 'bash',                 // optional; ≤128
    target: 'rm -rf /',           // optional; ≤2048 (sensitive strings are scrubbed)
    outcome: 'denied',            // optional; ≤128
    detail: { rule: 'no-rm', cwd: '/w' }, // optional; only its sha256 is stored
    evidence: { matched: 'rm -rf' },      // optional; scrubbed; ≤maxEvidenceBytes
  })
  // result: { ...record, pruned } with id / seq / hash / prev / ts / type / ... / pruned
}
```

- **Event-type convention (suggested, not enumerated)**: `tool.call`,
  `tool.result`, `policy.allow`, `policy.deny`, `approval.request`,
  `approval.decision`, `plugin.install`, `plugin.remove`, `plugin.enable`,
  `config.change`, `session.start`, `session.end`, `auth.login`,
  `auth.failure`, `audit.verify`, `audit.export`, etc. Types are ≤128 chars and
  scrubbed before writing.
- **Single authority**: business plugins only call `ctx.auditLog.append(...)`;
  the hash chain, retention (`maxEntries`/`retentionDays`), anchor, scrubbing,
  and export are owned by this plugin. Do not write your own log or chain.
- **Automatic ingestion**: `autoIngest` maps only three known session-event
  classes — `permissionRules/decision` → `permission-rules.decision`,
  `permissionRules/network` → `permission-rules.network`, and
  `autoReview/verdict` → `auto-review.verdict`. Both historical and 0.3.x
  `plugin:`-prefixed spellings are recognized. Unknown events and other
  tool/approval events are ignored; dedupe is in-memory by
  `(sessionId, event.seq, eventType)`; there is no backfill after restart, so a
  replayed event can be appended again; ingestion failures are silent and never
  block host dispatch. `cuaIngest` (default true) additionally records
  `cua.operation` / `cua.approval` (see [CUA evidence bridge](#cua-evidence-bridge)).
  Other events still require an explicit `append`.
- **`detail` vs `detailHash`**: normally pass `detail` and let the service hash
  it. If you already have a digest, pass `detailHash` (64 hex, case-insensitive,
  stored lowercase). Passing both requires `detailHash == hashDetail(detail)`
  (`hashDetail` is a library export; see `lib/audit.mjs`) or it throws. `detail`
  is any JSON value (the tool layer restricts it to an object).
- **`evidence`**: tool layer = object; library/service layer = any JSON value.
  It is scrubbed and bounded by `maxEvidenceBytes`; exceeding it rejects the
  write (no truncation, no partial record).
- **`ctx.auditLog` methods** (the path is fixed when the service is created;
  the service cannot change it or backdate timestamps):

| Member | Meaning |
|---|---|
| `path` | read-only absolute log path |
| `maxEntries` / `retentionDays` | read-only current configuration |
| `append(event)` | append an event; returns `{ ...record, pruned }` using the host's current time |
| `verify()` | returns `{ ok, valid, count, head, anchor, firstBad }`; `ok`/`valid` is the verdict |
| `export(options?)` | `{ format, count, total, truncated, siem, data }`; same options as the tool; **the service has no default limit (exports all matches)**, unlike the tool's `exportLimit` |
| `tail(n \| { limit })` | returns `{ count, total, events }` (old→new) |
| `prune()` | immediately applies retention; returns `{ pruned, kept, anchor, head }` |

The library API lives in `lib/audit.mjs` (for example `appendEvent`,
`verifyLog`, `exportEvents`, `tailEvents`, `pruneLog`, `hashDetail`,
`canonical`, `scrubValue`) for embedding and tests. `package.json` exports
`dsh-audit-log/lib/audit.mjs`; **subpath import resolution of this package
inside a DSH profile is unverified**, so normal integrations should depend on
`ctx.auditLog` only.

## Relationship to dsh-observe (OTel)

- `dsh-observe` creates turn / step / tool / LLM spans from `session/event` and
  normally tags spans with `metadata.sessionId`; it covers latency, tokens,
  cost, and context pressure telemetry.
- `dsh-audit-log` records only security-relevant events (`permissionRules/decision`,
  `permissionRules/network`, `autoReview/verdict`) and maintains the hash
  chain. Records have `sessionId` and `ts`; `sourceSeq` / `sourceEventType` are
  inside `detail`.
- Both can run together: each independently listens to `session/event` (Cordis
  broadcast) without blocking the other. Join by `sessionId` + time (or
  `sourceSeq` when the span carries it) in your SIEM/OTel backend. **The audit
  log is the integrity authority; observe is the telemetry exporter — they do
  not replace each other.**
- This package does not emit OTel directly. Configure `dsh-observe` if you need
  OTel, and forward audit-log's JSONL/SIEM export to the same backend.

## Security, permissions and telemetry

- **Permissions**: host-only Cordis plugin. It injects the `tools` service,
  registers four tools, optionally listens to `internal/dispatch`,
  `cua/operation-submit`, and `user-questions/request`, and provides
  `ctx.auditLog`. It registers no client/UI code and no network handlers.
- **Data access**: reads/writes only the configured audit file, its
  `.state.json`, and `.lock` (default under `$DSH_HOME/audit-log/`). It does not
  inspect other files, environment variables, processes, or screenshots; CUA
  evidence reads event metadata only.
- **Network and telemetry**: no network access, no outbound telemetry, no
  analytics, no remote calls. Data leaves the machine only when an operator runs
  export/CLI or copies the JSONL.
- **Secrets**: best-effort redaction on write and read; unknown, encoded, or
  split secrets can pass. Do not log secrets.
- **Not official / not certified**: an independent community plugin, not
  affiliated with or audited/certified by DeepSeek.
- **Limits**: not tamper-proof (an administrator who can rewrite both the log
  and state can forge a self-consistent chain), not a DLP, single file, no
  signing/HMAC, no WORM or remote anchoring, no forwarder.

## Tests

```sh
npm test
# equivalent to
node --test tests/*.test.mjs
```

Coverage: append/chain formula/verification; payload tampering, reordering,
deleted middle/first/last lines, forged tails, invalid JSON, corrupt state,
missing state and `missing-anchor`; `detail` plaintext absence and `detailHash`;
JSONL/JSON export, closed time intervals and type filters, `limit/truncated`,
SIEM fields; `maxEntries`, `retentionDays`, empty-log continuation, `prune`,
`applyRetention`; config validation; common token patterns and object-key
scrubbing, re-scrubbing on read/export; service API boundaries; concurrent
cross-process appends; Cordis registration/disposal, tool output schemas and the
DSH tool schema subset, manifest/patch/default path; automatic ingestion (three
event mappings, plugin-prefix normalization, dedupe, disable switches, ignoring
unknown events); CUA evidence bridge (operation resolve/reject, no write before
`finished` settles, no input text/screenshots, approval passthrough/outcome
classification/error rethrow, `cuaIngest: false`, `autoIngest: false`); and the
Trust Suite closure test (prefixed permission-rules/auto-review events on one
dispatch → hash-chained records that verify).

## Verified and unverified (MVP boundary)

Verified locally (Node `v24.22.3`; re-checked on DSH `dsh-v0.3.0-rc.4` on
2026-12-18/2026-12-19; earlier entries keep their original dates and host
versions):

- 2026-12-19: `dsh plugin --profile <temp> add <packed tarball>` in a throwaway
  DSH profile and `--dump-config` confirmed the plugin row. Unit suite 49/49
  (including the Trust Suite test). A shared-dispatch simulation against the
  installed audit-log + review-inbox tarballs produced 3 valid audit records
  and 2 human-exception inbox items (a simulated dispatch, not a live GUI
  session).
- 2026-12-18: `node --test` 48/48 passed (before the 2026-12-19 Trust Suite
  test was added). CUA evidence used mocked `cua/operation-submit` (`finished`
  resolve/reject), `user-questions/request` waterfalls (approve/reject/cancel/
  no-answerer), and a real temporary audit JSONL to verify that input text,
  screenshots, and free text never land on disk.
- 2026-12-18: the checkout's vendored Cordis 4.2.1 `Context` was used to check
  the `cua/operation-submit` `emit` listener and the
  `user-questions/request` `prepend` waterfall observer: the answer object is
  returned unchanged, the answerer is called once, and an operation record is
  appended after `finished` resolves. **Listener-level only**; not mounted in a
  full DSH profile or a real CUA session.
- 2026-12-18: used the DSH checkout (`dsh-v0.3.0-rc.4-258-g9e7a095561`) built
  `packages/core/tools/lib/types/json-schema.js` to run
  `assertSupportedJsonSchema` / `validateJsonSchemaValue` on all four tool
  parameter/output schemas and representative return values; all passed.
- 2026-12-18: mounted the plugin with the checkout's vendored Cordis 4.2.1
  `Context`: `ctx.auditLog` was readable, the four tools registered,
  a plugin with `inject: ['auditLog']` could read the service, and
  `fiber.dispose()` cleaned up tools and the service.
- 2026-12-18: with DSH's
  `semver.satisfies(runtimeVersion, range, { includePrerelease: true })` and
  strict semver, `engines.dsh: >=0.2.1-0 <0.4.0-0 || >=0.3.0-0 <0.4.0-0` accepts
  `0.3.0-rc.4` (both strict and includePrerelease) and `0.3.0-rc.3`, and rejects
  `0.4.0-0`.
- Same-process/cross-process concurrent appends keep a single valid chain via
  the local file lock.

**Unverified / not included**:

- Tools were **not** invoked in a running real session, and the Plugin Manager
  card, detail page, restart/HMR behavior were not verified; `icon.svg` and
  `locale/*.json` exist, but real GUI rendering is unverified.
- Not verified in a real DSH profile / real CUA session; `engines.dsh` versions
  other than `0.3.0-rc.4` were not run one by one (declared range above; semver
  accepts `0.3.0-rc.4` and rejects `0.4.0-0`).
- Locks and atomic rename on Windows / network filesystems are unverified; no
  cross-machine mutex test on NFS or shared drives.
- **SIEM fields are only an ECS-aligned flat mapping**; no ingestion test with
  Splunk / Elastic / Sentinel. Fields such as `event.category` may need
  product-side mapping.
- **Not tamper-proof**: the local anchor detects deleted prefixes/tails and
  appends bypassing the service, but a host administrator who can rewrite both
  `audit.jsonl` and `state.json` can forge a self-consistent chain. No signing/
  HMAC, external WORM, or remote anchoring, and no forwarder.
- **Not a DLP**: pattern-based redaction is best effort; unknown secret formats
  can pass; no encryption at rest, no file-permission setup, no environment/
  process-memory scanning.
- **Limited automatic ingestion**: only the three session-event classes
  (`permissionRules/decision`, `permissionRules/network`, `autoReview/verdict`)
  are observed; general tool calls, approvals, plugin installs, etc. are not.
  Events must actually be written by the source plugin (if the source plugin
  disables session audit, there is nothing to ingest); other events require an
  explicit `append`.
- **CUA evidence is not a complete CUA approval chain**: the host currently emits
  no durable approval event; `cua.approval` is a best-effort observation of the
  `user-questions/request` waterfall and misses requests completed before the
  plugin loaded, routed outside the waterfall, or pending during a crash. It is
  not a veto or a grant-control plane. `cua.operation.outcome` can only be
  `settled`/`failed` and cannot distinguish native success/failure/cancel. Input
  text, screenshots, clipboard content, secrets, and paste content are not
  recorded. Real macOS/Windows CUA sessions are unverified.
- **Operations CLI, no automatic repair**: `bin/dsh-audit-log.mjs` supports
  `verify`, `export`, `tail`, and `prune`. A crash between appending a line and
  writing state can surface as `head-mismatch`/`truncated-tail`; it needs manual
  inspection and has no automatic repair.
- Single log, single path; no multi-profile routing, sharding, rotation
  archives, compression, streaming pagination, or performance benchmark;
  `export`/`tail` read the whole file.
- Cross-plugin subpath import of `dsh-audit-log/lib/audit.mjs` inside a DSH
  profile is unverified; prefer `ctx.auditLog`.

## License

Apache-2.0. See [LICENSE](LICENSE). This project is not affiliated with DeepSeek.
