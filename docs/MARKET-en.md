# Audit Log Market Listing (English)

## Positioning

`dsh-audit-log` is the local hash-chained audit authority of PerryLink's **Trust Suite** for **DeepSeek Harness (DSH 0.3/0.4.x)**. It delivers tamper-evident append, full-chain integrity verification, prefix retention pruning, a read-only CUA operation/approval evidence bridge, and SIEM-friendly JSONL/JSON export with zero runtime dependencies.

## Core Capabilities

- **Tamper-Evident Hash Chain & Local Anchor**: Chains every record with `sha256((prev ?? '') + '\n' + canonical(payload))` inside `$DSH_HOME/audit-log/audit.jsonl`, while `audit.jsonl.state.json` tracks `anchor` and `head` to catch deleted lines, reordering, payload edits, and tail truncation.
- **Auto-Ingest & Read-Only CUA Evidence Bridge**: `autoIngest: true` captures `permissionRules/*` and `autoReview/verdict`; `cuaIngest: true` passively records structured metadata from `cua/operation-submit` and `user-questions/request` without intercepting actions or storing text inputs/screenshots.
- **Retention & Size Guardrails**: Supports `maxEntries` and `retentionDays` prefix pruning with anchor updates, hashes `detail` into `detailHash` instead of persisting plaintext, and enforces `maxEvidenceBytes` / `maxDetailBytes` caps.
- **Tools + Host Service + CLI**: Exposes 4 model tools (`audit_log_append`, `audit_log_verify`, `audit_log_export`, `audit_log_tail`), the `ctx.auditLog` Host service, and the `dsh-audit-log` CLI.

## Why Audit Log

- **100% Local & Fail-Closed**: Touches only `$DSH_HOME/audit-log/` with zero outbound network calls; missing state files on pruned logs fail closed with `missing-anchor`.
- **Trust Suite Interoperability**: Works independently alongside `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox`, and `dsh-review-lenses` via host event contracts (see [TRUST-SUITE.md](TRUST-SUITE.md)).

## Install & Configuration

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

All 7 configuration keys (`autoIngest`, `cuaIngest`, `maxEntries`, `retentionDays`, `maxEvidenceBytes`, `maxDetailBytes`, `exportLimit`) are optional; see [configuration.md](configuration.md) for full details.

## Compatibility & License

- **DSH**: `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (compatible with `0.4.1-alpha.1` default PTC mode)
- **Node.js**: `^24.22.3 || >=26.13.1`
- **License**: Apache-2.0 (see [LICENSE](../LICENSE))
