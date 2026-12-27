# dsh-audit-log

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE) [![DSH plugin](https://img.shields.io/badge/dsh--plugin-✅-green)](https://github.com/topics/dsh-plugin)

[简体中文](README.md) | English

**Local hash-chained audit log for DeepSeek Harness: tamper-evident append, chain verification, prefix retention pruning, read-only CUA operation/approval evidence bridge, and SIEM-friendly JSONL/JSON export (host-only, zero dependencies).**

<!-- automd:compat -->
DSH `>=0.4.0-rc.1 <0.5.0-0` · Node `>=24.9.0 <25 || >=26.13.1` · Apache-2.0 · Zero runtime dependencies
<!-- /automd:compat -->

<!-- automd:npm-downloads -->
> npm total downloads: **557** (2026-12-19 to 2026-12-21, [official API](https://api.npmjs.org/downloads/point/2026-12-19:2026-12-21/dsh-audit-log); raw npm count incl. CI/mirrors/bots)
<!-- /automd:npm-downloads -->

## Overview

`dsh-audit-log` serves as the integrity, retention, and SIEM export authority for PerryLink's **Trust Suite**. It appends JSONL records under `$DSH_HOME/audit-log/` chained via `sha256((prev ?? '') + '\n' + canonical(payload))` alongside a local anchor/head state snapshot. It provides the `ctx.auditLog` host service, four model-callable tools, a `dsh-audit-log` CLI, and automatic ingestion of `permissionRules/*`, `autoReview/verdict`, and read-only CUA metadata.

## Quick Start

1. Install the plugin:

```sh
dsh plugin --profile <profile> add dsh-audit-log
```

2. Verify profile registration:

```sh
# macOS / Linux
dsh --profile <profile> --dump-config | grep dsh-audit-log
# Windows PowerShell
dsh --profile <profile> --dump-config | Select-String dsh-audit-log
```

3. Run the local test suite, or try in chat: `Verify the audit log hash chain and summarize the latest 10 events`:

```sh
npm test
```

To uninstall, run `dsh plugin --profile <profile> remove dsh-audit-log`.

## Core Capabilities

- **Tamper-evident hash chain & anchor**: Every record includes monotonic `seq`, host-generated UTC `ts`, `prev`, and `hash`; `audit.jsonl.state.json` tracks `anchor` and `head` to detect edits, reordering, deletions, and tail truncation.
- **Auto-ingest & read-only CUA evidence bridge**: `autoIngest: true` records `permissionRules/decision`, `permissionRules/network`, and `autoReview/verdict`; `cuaIngest: true` observes `cua/operation-submit` and `user-questions/request` metadata without blocking, vetoing, or capturing typed text or screenshots.
- **Prefix retention & size caps**: Prunes oldest contiguous prefixes by `maxEntries` or `retentionDays` while preserving verification anchors; `detail` is stored only as `detailHash` (never plaintext), with strict byte limits on `evidence` and `detail`.
- **SIEM export & CLI**: Exports JSONL/JSON via tools or the `dsh-audit-log` binary.

## How It Works

Appends are serialized through a cross-process lock (`audit.jsonl.lock`). Each event hashes `detail` into `detailHash`, applies best-effort scrubbing to `evidence`, links to the previous `hash`, appends to `audit.jsonl`, and updates `audit.jsonl.state.json`. `verify` recomputes every hash and checks `prev`, `seq`, `anchor`, and `head`, returning `ok: false` with a precise `firstBad` diagnostic when tampering is detected.

## Commands, Tools & UI

| Tool / Interface | Kind | Purpose |
|---|---|---|
| `audit_log_append` | Model tool | Appends a hash-chained audit event (host UTC timestamp, no backdating) |
| `audit_log_verify` | Model tool | Verifies chain hashes, sequence continuity, retention anchor, and head |
| `audit_log_export` | Model tool | Exports SIEM-friendly JSONL / JSON records |
| `audit_log_tail` | Model tool | Returns the most recent audit records |
| `ctx.auditLog` | Host service | Programmatic append, verify, and `prune()` API for sibling host plugins |
| `dsh-audit-log` | CLI | Command-line inspection, verification, and export (`./bin/dsh-audit-log.mjs`) |

## Configuration

All config fields are optional and validated on `apply(ctx, config)`. See [docs/configuration.md](docs/configuration.md) for the full option table and verification failure codes.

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

## Security Boundaries, Permissions & Known Limitations

- **Zero network, local storage only**: Writes strictly under `$DSH_HOME/audit-log/` (`audit.jsonl`, `audit.jsonl.state.json`, `audit.jsonl.lock`) with zero outbound network or model calls.
- **Observer-only CUA bridge**: Never hooks `cua/operation-prepare`, never logs prompt text, choices, clipboard contents, or screenshots, and cannot veto or revoke grants.
- **Fail-closed anchor checks**: Missing state files on pruned logs fail verification with `missing-anchor` and block further appends. Scrubbing is best-effort, not full DLP.
- **Verification scope**: Verified via temp-profile install, Cordis lifecycle checks, and unit tests; live GUI tool invocation has not yet been tested end-to-end.

## Compatibility

- **DeepSeek Harness**: `>=0.4.0-rc.1 <0.5.0-0`
- **Node.js**: `>=24.9.0 <25 || >=26.13.1` (pure ESM, no build step, zero third-party dependencies)

## Extensions & Advanced Usage

Host plugins can inject `auditLog` via Cordis to append domain events and trigger `ctx.auditLog.prune()`. Shared Trust Suite event contracts are documented in [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md).

## FAQ

- **Will deleting a middle line or truncating the tail be detected?**
  Yes. `audit_log_verify` reports `prev-mismatch`, `seq-mismatch`, or `truncated-tail` in `firstBad` with the exact index and line number.
- **Does the CUA evidence bridge capture typed passwords or screenshots?**
  No. It only observes structured metadata from `cua/operation-submit` and `user-questions/request` and never accesses `cua/operation-prepare`, typed text, or screenshots.
- **Why is `detail` not stored in plaintext?**
  To keep sensitive payloads off disk, `detail` is scrubbed, canonicalized, and stored only as a 64-char hex `detailHash`.

## Ecosystem & Interoperability

Part of PerryLink's **Trust Suite** alongside `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox`, and `dsh-review-lenses` (independently installed, communicating via host events with no shared storage). See the full 99-plugin catalog in [docs/family.md](docs/family.md).

## Development & License

- Local verification: `npm test` (`node --test tests/*.test.mjs`)
- License: Apache-2.0 (see [LICENSE](LICENSE))

<!-- automd:footer -->
© PerryLink · Apache-2.0 · [GitHub](https://github.com/PerryLink/dsh-audit-log)
<!-- /automd:footer -->
