# Changelog

## 0.2.0 — 2026-12-16

- Add `dsh-audit-log` operations CLI (`bin/dsh-audit-log.mjs`): verify, export, tail, prune.
- Add plugin metadata: `locale/en.json`, `locale/zh.json`, `icon.svg`.
- Add CLI tests (verify/export/tail/prune and tamper exit code).
- Document the CLI and update the profile-verification status.

## 0.1.0 — 2026-12-14

- Initial local hash-chained audit log: append/verify/export/tail, retention,
  SIEM-friendly export, auto-ingest for permission-rules and auto-review events.
