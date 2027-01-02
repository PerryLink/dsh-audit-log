# dsh-audit-log

[简体中文](README.md) | **English** | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | [हिन्दी](README-hi.md) | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

Local hash-chained audit log plugin for **DeepSeek Harness (DSH 0.3/0.4.x)**, serving as the audit integrity and retention authority of PerryLink's **Trust Suite**: tamper-evident append, full-chain verification, prefix retention pruning, a read-only CUA operation/approval evidence bridge, and SIEM-friendly JSONL/JSON export (Host-only, zero runtime dependencies).

## Installation

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **Compatibility**: DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (compatible with `0.4.1-alpha.1` default PTC mode), Node.js `^24.22.3 || >=26.13.1`.
- **Trust Suite Interop**: Coordinates independently with `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox`, and `dsh-review-lenses` via host event contracts (see [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)).

## Tools & Interfaces

This is a Host-only tool/CLI plugin (no standalone Web UI) exposing 4 model tools, 1 Host service, and 1 CLI:

| Tool / Interface | Type | Description |
| --- | --- | --- |
| `audit_log_append` | Model Tool | Appends a hash-chained audit record (caller timestamp backdating disallowed). |
| `audit_log_verify` | Model Tool | Verifies hash-chain integrity, sequence continuity, retention `anchor`, and `head` consistency. |
| `audit_log_export` | Model Tool | Exports SIEM-friendly JSONL / JSON audit records. |
| `audit_log_tail` | Model Tool | Views the most recent audit entries. |
| `ctx.auditLog` | Host Service | Internal append, verify, and `prune()` API for sibling Host plugins. |
| `dsh-audit-log` | CLI | Command-line query, verification, and export entrypoint (`./bin/dsh-audit-log.mjs`). |

## Typical Workflow

1. **Integrity Check**: Call `audit_log_verify` to validate the full hash chain and anchor, then `audit_log_tail` to review recent events.
2. **Automatic Capture & Read-Only Bridge**: With `autoIngest` and `cuaIngest` enabled by default, `permissionRules/*`, `autoReview/verdict`, and structured CUA operation/approval metadata are recorded automatically.
3. **SIEM Archival**: Export JSONL/JSON records via `audit_log_export` or the `dsh-audit-log` CLI for external SIEM ingestion.

## Configuration

All keys are optional with the defaults below; see [docs/configuration.md](docs/configuration.md) for full details and verification failure codes:

| Key | Default | Description |
| --- | --- | --- |
| `autoIngest` | `true` | Automatically logs `permissionRules/decision`, `permissionRules/network`, and `autoReview/verdict`. |
| `cuaIngest` | `true` | Passively records structured metadata from `cua/operation-submit` and `user-questions/request`. |
| `maxEntries` | `10000` | Maximum retained entries; prunes the oldest contiguous prefix and updates the anchor when exceeded. |
| `retentionDays` | `0` | Day-based retention threshold (`0` disables age-based pruning). |
| `maxEvidenceBytes` | `16384` | Maximum byte size for a single entry's `evidence` payload. |
| `maxDetailBytes` | `65536` | Maximum byte size for `detail` before computing `detailHash`. |
| `exportLimit` | `1000` | Default maximum entries returned per `audit_log_export` call. |

## Security & Privacy

- **Zero Outbound Calls**: Reads and writes only `$DSH_HOME/audit-log/` (`audit.jsonl`, `audit.jsonl.state.json`, `audit.jsonl.lock`) with no network or LLM calls.
- **Read-Only CUA Boundary & Fail-Closed Protection**: Never subscribes to `cua/operation-prepare`, never stores text inputs, clipboard contents, or screenshots; persists only `detailHash` instead of plaintext `detail`; fails closed with `missing-anchor` if state files are missing on a pruned log.

## Documentation & License

- Chinese Market Listing: [docs/MARKET-zh.md](docs/MARKET-zh.md)
- English Market Listing: [docs/MARKET-en.md](docs/MARKET-en.md)
- Configuration & Failure Codes: [docs/configuration.md](docs/configuration.md) · Trust Suite Contract: [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- Screenshot Storyboard: [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- License: Apache-2.0 (see [LICENSE](LICENSE))
