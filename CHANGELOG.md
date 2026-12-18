# Changelog

## 0.3.0 — 2026-12-18

- Add CUA evidence ingest (default on, `cuaIngest: true`): observe
  `cua/operation-submit` and append `cua.operation` after the native request
  settles; observe CUA application-access / system-input approvals through a
  pass-through `user-questions/request` waterfall middleware and append
  `cua.approval` (requestId, structured intent, outcome only). Input text,
  screenshots, clipboard content, question copy and free-text answers are
  never recorded.
- Document the CUA evidence boundary: `cua.operation.outcome` is `settled`
  (the host event does not report success/failure/cancellation), approval
  observation is best effort and not a veto, and the host still has no
  durable native CUA approval event.
- Add tests for operation resolve/reject, redaction, approval pass-through,
  `cuaIngest: false`, and `autoIngest: false`.

## 0.2.0 — 2026-12-16

- Add `dsh-audit-log` operations CLI (`bin/dsh-audit-log.mjs`): verify, export, tail, prune.
- Add plugin metadata: `locale/en.json`, `locale/zh.json`, `icon.svg`.
- Add CLI tests (verify/export/tail/prune and tamper exit code).
- Document the CLI and update the profile-verification status.

## 0.1.0 — 2026-12-14

- Initial local hash-chained audit log: append/verify/export/tail, retention,
  SIEM-friendly export, auto-ingest for permission-rules and auto-review events.
