# Changelog

## [Unreleased]

## [0.3.8] - 2027-01-02

- Docs: standardize the 11-language READMEs, market docs, and documentation gate.
- Release: patch version bump.

## [0.3.7] - 2026-12-27

- Compatibility: support DeepSeek Harness `0.4.0-rc.1` and Node `>=24.9.0 <25 || >=26.13.1`.

## [0.3.5] - 2026-12-26

- feat(audit): auto-ingest checkpoint/restore and research-report/after-seal events

## 0.3.4 — 2026-12-24

- Compatibility: align with DeepSeek Harness 0.4.0-alpha.1 (`dsh-v0.4.0-alpha.1`); refresh devDependencies/toolchain pins, append-only peer/engines clauses, and the five-language README verification stamps.

## 0.3.3 — 2026-12-23

- Maintenance release: sync the latest repository state, metadata and documentation.

## 0.3.2 — 2026-12-21

- Maintenance release: sync the latest repository state, metadata and documentation.

## 0.3.1 — 2026-12-18

- Compatibility: declare DeepSeek Harness `0.3.0-rc.4` support in `engines.dsh` (append `>=0.3.0-0 <0.4.0-0`; existing clause kept) and add the README verification stamp (`dsh-v0.3.0-rc.4` / 2026-12-18).
- Docs: refresh the verification notes for Cordis 4.2.1 and the rc.4 semver / JSON-Schema / Cordis mount probes; CUA evidence statements remain accurate (no runtime change); rerun `node --test` 48/48 on 2026-12-18.
- Docs (2026-12-19): add `README-en.md` and `docs/TRUST-SUITE.md`; document the Trust Suite event contract, npm publication, security / permissions / telemetry scope, and non-affiliation.
- Release (2026-12-19): first npm publication of `dsh-audit-log@0.3.1` (manual maintainer npm token; no npm provenance attestation). Add the `tests/trust-suite.test.mjs` simulated-dispatch closure test; suite 49/49.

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
