/**
 * dsh-audit-log — local hash-chained audit log for DeepSeek Harness.
 *
 * Host-only Cordis plugin. It owns one audit store under
 * `$DSH_HOME/audit-log/` (or the configured path), provides the stable
 * `ctx.auditLog` service for other plugins, and registers four model-visible
 * tools: audit_log_append, audit_log_verify, audit_log_export, audit_log_tail.
 *
 * All integrity, retention, redaction and export logic lives in
 * lib/audit.mjs; the service and tools are thin adapters over the same store.
 */
import { createAuditLog, normalizeOptions, scrubString } from './lib/audit.mjs'
import { createAuditIngestListener } from './lib/ingest.mjs'
import { createCuaApprovalObserver, createCuaOperationListener } from './lib/cua.mjs'

export const name = 'dsh-audit-log'
export const inject = ['tools']
export const TOOL_NAMES = Object.freeze([
  'audit_log_append',
  'audit_log_verify',
  'audit_log_export',
  'audit_log_tail',
])

// ---------------------------------------------------------------------------
// Output schemas (subset accepted by DSH tools: single scalar `type` per node,
// object properties, arrays with items, scalar enums; no nullable type unions).
// ---------------------------------------------------------------------------

const APPEND_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['ok'],
  properties: {
    ok: { type: 'boolean' },
    id: { type: 'string' },
    seq: { type: 'integer' },
    hash: { type: 'string' },
    prev: { type: 'string' },
    ts: { type: 'string' },
    pruned: { type: 'integer' },
    error: { type: 'string' },
  },
}

const HASH_REF_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['seq', 'hash'],
  properties: {
    seq: { type: 'integer' },
    hash: { type: 'string' },
  },
}

const FIRST_BAD_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['index', 'reason'],
  properties: {
    index: { type: 'integer' },
    line: { type: 'integer' },
    seq: { type: 'integer' },
    id: { type: 'string' },
    reason: { type: 'string' },
    message: { type: 'string' },
  },
}

const VERIFY_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['ok'],
  properties: {
    ok: { type: 'boolean' },
    valid: { type: 'boolean' },
    count: { type: 'integer' },
    head: HASH_REF_SCHEMA,
    anchor: HASH_REF_SCHEMA,
    firstBad: FIRST_BAD_SCHEMA,
    error: { type: 'string' },
  },
}

const EXPORT_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['ok'],
  properties: {
    ok: { type: 'boolean' },
    format: { type: 'string', enum: ['jsonl', 'json'] },
    count: { type: 'integer' },
    total: { type: 'integer' },
    truncated: { type: 'boolean' },
    siem: { type: 'boolean' },
    data: { type: 'string' },
    error: { type: 'string' },
  },
}

const TAIL_OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['ok'],
  properties: {
    ok: { type: 'boolean' },
    count: { type: 'integer' },
    total: { type: 'integer' },
    events: { type: 'array', items: { type: 'object' } },
    error: { type: 'string' },
  },
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function errorText(error) {
  return scrubString(String(error?.message ?? error))
}

function inputObject(args) {
  return args !== null && typeof args === 'object' && !Array.isArray(args) ? args : {}
}

function agentSessionId(exec) {
  const id = exec?.agent?.session?.id
  return typeof id === 'string' && id !== '' ? id : undefined
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

function makeAppendTool(auditLog) {
  return {
    name: 'audit_log_append',
    description: [
      'Append one event to the local hash-chained audit log (dsh-audit-log).',
      '',
      'Returns the event id, sequence number and chain hash. The record is appended as JSONL',
      'with hash = sha256(prevHash + canonical payload). Pass structured `detail` to record',
      'context that is stored only as a sha256 detailHash (never as plaintext), and optional',
      '`evidence` for small supporting data; token-like keys and values are redacted before',
      'writing. Use this for events other plugins or the agent must leave tamper-evident.',
    ].join('\n'),
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        type: {
          type: 'string',
          description: 'Event type, e.g. tool.call, tool.result, policy.deny, approval.decision, config.change, plugin.install (required).',
        },
        actor: { type: 'string', description: 'Who caused the event: user, agent, plugin name, system. Defaults to "agent" inside an agent session, otherwise "unknown".' },
        sessionId: { type: 'string', description: 'DSH session id; defaults to the current agent session when omitted.' },
        tool: { type: 'string', description: 'Tool name for tool-related events.' },
        target: { type: 'string', description: 'Affected target: path, plugin name, URL, command, etc.' },
        outcome: { type: 'string', description: 'Result of the action: success, failure, denied, skipped, etc.' },
        detailHash: { type: 'string', description: 'Optional sha256 hex digest (64 chars) of a detail object; stored as-is. Prefer passing detail instead.' },
        detail: { type: 'object', description: 'Optional structured detail. Only sha256(canonical detail) is stored; plaintext is never written to the log.' },
        evidence: { type: 'object', description: 'Optional supporting evidence (redacted before writing; size-limited by maxEvidenceBytes).' },
      },
      required: ['type'],
    },
    output: {
      schema: APPEND_OUTPUT_SCHEMA,
      render(_args, value) {
        if (typeof value.error === 'string') return [{ type: 'text', text: `audit_log_append failed: ${value.error}` }]
        const pruned = value.pruned ? `, pruned ${value.pruned}` : ''
        return [{ type: 'text', text: `audit_log_append: seq ${value.seq}, id ${value.id}, hash ${value.hash}${pruned}` }]
      },
    },
    isConcurrencySafe: () => false,
    async execute(args, exec) {
      try {
        const input = inputObject(args)
        const actor = input.actor !== undefined && input.actor !== null
          ? input.actor
          : (exec?.agent ? 'agent' : undefined)
        const sessionId = input.sessionId !== undefined && input.sessionId !== null
          ? input.sessionId
          : agentSessionId(exec)
        const result = auditLog.append({
          type: input.type,
          actor,
          sessionId,
          tool: input.tool,
          target: input.target,
          outcome: input.outcome,
          detailHash: input.detailHash,
          detail: input.detail,
          evidence: input.evidence,
        })
        return {
          ok: true,
          id: result.id,
          seq: result.seq,
          hash: result.hash,
          ...(typeof result.prev === 'string' ? { prev: result.prev } : {}),
          ts: result.ts,
          pruned: result.pruned,
        }
      } catch (error) {
        return { ok: false, error: errorText(error) }
      }
    },
  }
}

function makeVerifyTool(auditLog) {
  return {
    name: 'audit_log_verify',
    description: [
      'Verify the local audit log hash chain and state anchor (dsh-audit-log).',
      '',
      'Recomputes every record hash, checks prev/seq links, the retained prefix anchor',
      '(after retention) and the tail head. Returns ok/valid and, when invalid, the first',
      'bad point (index, line, seq/id, reason such as hash-mismatch, prev-mismatch,',
      'seq-mismatch, truncated-tail, head-mismatch, invalid-json, missing-anchor, state-invalid).',
    ].join('\n'),
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
    output: {
      schema: VERIFY_OUTPUT_SCHEMA,
      render(_args, value) {
        if (typeof value.error === 'string') return [{ type: 'text', text: `audit_log_verify failed: ${value.error}` }]
        if (value.ok === true) {
          const head = value.head
            ? `, head seq ${value.head.seq} ${value.head.hash.slice(0, 12)}...`
            : ', empty log'
          return [{ type: 'text', text: `audit_log_verify: valid (${value.count ?? 0} records${head})` }]
        }
        const bad = value.firstBad
        if (bad) {
          const where = bad.index >= 0
            ? `index ${bad.index}${bad.seq !== undefined ? ` (seq ${bad.seq})` : ''}`
            : 'state'
          return [{
            type: 'text',
            text: `audit_log_verify: INVALID — first bad point at ${where}: ${bad.reason}${bad.message ? ` — ${bad.message}` : ''}`,
          }]
        }
        return [{ type: 'text', text: 'audit_log_verify: INVALID' }]
      },
    },
    isConcurrencySafe: () => true,
    async execute() {
      try {
        const result = auditLog.verify()
        return {
          ok: result.ok,
          valid: result.valid,
          count: result.count,
          ...(result.head ? { head: result.head } : {}),
          ...(result.anchor ? { anchor: result.anchor } : {}),
          ...(result.firstBad ? { firstBad: result.firstBad } : {}),
        }
      } catch (error) {
        return { ok: false, error: errorText(error) }
      }
    },
  }
}

function makeExportTool(auditLog, settings) {
  const defaultLimit = settings.exportLimit
  return {
    name: 'audit_log_export',
    description: [
      'Export audit log records as JSONL or JSON with optional SIEM-friendly fields (dsh-audit-log).',
      '',
      'Filters by inclusive time range (from/to, ISO timestamps) and exact event type(s).',
      'SIEM mode flattens each record into ECS-aligned fields (@timestamp, event.action,',
      'event.outcome, event.id, event.sequence, user.name, session.id, tool.name, audit.*).',
      'Records are re-redacted on export. The log hash chain is not changed by export.',
    ].join('\n'),
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        format: { type: 'string', enum: ['jsonl', 'json'], description: 'Output format: jsonl (one event per line, default) or json (pretty array).' },
        from: { type: 'string', description: 'Inclusive lower bound on event ts (ISO 8601, e.g. 2026-12-14T00:00:00Z).' },
        to: { type: 'string', description: 'Inclusive upper bound on event ts (ISO 8601).' },
        type: { type: 'string', description: 'Keep only events whose type equals this value.' },
        types: { type: 'array', items: { type: 'string' }, description: 'Keep only events whose type is in this list.' },
        siem: { type: 'boolean', description: 'Emit flattened SIEM-friendly fields instead of raw records.' },
        limit: { type: 'integer', description: `Maximum events to return (0 = no limit; default ${defaultLimit}); total reports all matches.` },
      },
    },
    output: {
      schema: EXPORT_OUTPUT_SCHEMA,
      render(_args, value) {
        if (typeof value.error === 'string') return [{ type: 'text', text: `audit_log_export failed: ${value.error}` }]
        return [{ type: 'text', text: value.data === '' ? '(no matching events)' : value.data }]
      },
    },
    isConcurrencySafe: () => true,
    async execute(args) {
      try {
        const input = inputObject(args)
        const limit = input.limit !== undefined && input.limit !== null ? input.limit : defaultLimit
        const result = auditLog.export({
          format: input.format !== undefined && input.format !== null ? input.format : 'jsonl',
          from: input.from,
          to: input.to,
          type: input.type,
          types: input.types,
          siem: input.siem === true,
          limit,
        })
        return {
          ok: true,
          format: result.format,
          count: result.count,
          total: result.total,
          truncated: result.truncated,
          siem: result.siem,
          data: result.data,
        }
      } catch (error) {
        return { ok: false, error: errorText(error) }
      }
    },
  }
}

function makeTailTool(auditLog) {
  return {
    name: 'audit_log_tail',
    description: [
      'Read the most recent N events from the local audit log (dsh-audit-log).',
      '',
      'Returns them in chronological order (oldest first) as JSON records including seq,',
      'type, actor, sessionId, tool, target, outcome, detailHash, evidence, prev and hash.',
    ].join('\n'),
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        limit: { type: 'integer', description: 'Number of most recent events to return (1-10000, default 20).' },
      },
    },
    output: {
      schema: TAIL_OUTPUT_SCHEMA,
      render(_args, value) {
        if (typeof value.error === 'string') return [{ type: 'text', text: `audit_log_tail failed: ${value.error}` }]
        const events = Array.isArray(value.events) ? value.events : []
        if (events.length === 0) return [{ type: 'text', text: `audit_log_tail: 0 events (total ${value.total ?? 0})` }]
        return [{ type: 'text', text: events.map((event) => JSON.stringify(event)).join('\n') }]
      },
    },
    isConcurrencySafe: () => true,
    async execute(args) {
      try {
        const input = inputObject(args)
        const options = input.limit !== undefined && input.limit !== null ? { limit: input.limit } : {}
        const result = auditLog.tail(options)
        return { ok: true, count: result.count, total: result.total, events: result.events }
      } catch (error) {
        return { ok: false, error: errorText(error) }
      }
    },
  }
}

// ---------------------------------------------------------------------------
// Cordis plugin entry
// ---------------------------------------------------------------------------

/**
 * Apply the dsh-audit-log bundle row.
 * @param {object} ctx Cordis host plugin context (requires `tools`)
 * @param {object} [config] row config: path?, autoIngest?, cuaIngest?, maxEntries?, retentionDays?, maxEvidenceBytes?, maxDetailBytes?, exportLimit?
 */
export function apply(ctx, config = {}) {
  if (ctx?.fiber?.isDisposed || ctx?.fiber?.signal?.aborted) return
  const settings = normalizeOptions(config)
  const auditLog = createAuditLog(settings)
  // ctx.provide registers a fiber-owned service and removes it on unload.
  ctx.provide('auditLog', auditLog)
  const tools = [
    makeAppendTool(auditLog),
    makeVerifyTool(auditLog),
    makeExportTool(auditLog, settings),
    makeTailTool(auditLog),
  ]
  ctx.effect(() => {
    const disposers = tools.map((tool) => ctx.tools.register(tool))
    return () => {
      for (let i = disposers.length - 1; i >= 0; i--) {
        if (typeof disposers[i] === 'function') disposers[i]()
      }
    }
  }, 'dsh-audit-log: audit_log_* tools')
  if (config?.autoIngest !== false && typeof ctx.on === 'function') {
    const fiberSignal = ctx.fiber?.signal
    ctx.effect(
      () => {
        const disposers = [
          ctx.on('internal/dispatch', createAuditIngestListener(auditLog), { global: true }),
          ctx.on('checkpoint/restore', (payload) => {
            if (ctx?.fiber?.isDisposed || fiberSignal?.aborted) return
            try {
              auditLog.append({
                type: 'checkpoint.restore',
                actor: 'plugin:dsh-checkpoint-rewind',
                target: typeof payload?.cwd === 'string' && payload.cwd !== ''
                  ? payload.cwd
                  : (typeof payload?.workspaceKey === 'string' ? payload.workspaceKey : undefined),
                outcome: 'success',
                evidence: {
                  checkpointId: payload?.checkpointId,
                  provider: payload?.provider,
                  mode: payload?.mode,
                  restored: payload?.restored,
                  pathCount: Array.isArray(payload?.paths) ? payload.paths.length : 0,
                },
              })
            } catch {
              // Never break rewind flow if audit log append fails.
            }
          }),
          ctx.on('research-report/after-seal', (payload) => {
            if (fiberSignal?.aborted) return
            try {
              auditLog.append({
                type: 'research_report.sealed',
                actor: 'plugin:dsh-research-report',
                target: typeof payload?.reportDir === 'string' && payload.reportDir !== ''
                  ? payload.reportDir
                  : (typeof payload?.topic === 'string' ? payload.topic : undefined),
                outcome: 'success',
                evidence: {
                  topic: payload?.topic,
                  sealHash: payload?.sealHash,
                  signed: Boolean(payload?.signed),
                  evidenceCount: typeof payload?.evidenceCount === 'number' ? payload.evidenceCount : 0,
                },
              })
            } catch {
              // Never break report sealing if audit log append fails.
            }
          }),
        ]
        if (config?.cuaIngest !== false) {
          const onCuaOp = createCuaOperationListener(auditLog)
          const onCuaApproval = createCuaApprovalObserver(auditLog)
          // `cua/operation-submit` only carries operation metadata, never input text or screenshots.
          disposers.push(ctx.on('cua/operation-submit', (...args) => {
            if (ctx?.fiber?.isDisposed || ctx?.fiber?.signal?.aborted) return
            return onCuaOp(...args)
          }))
          // Pass-through waterfall observer; prepended so settled answers remain observable.
          disposers.push(ctx.on('user-questions/request', (request, next) => (
            ctx?.fiber?.isDisposed || ctx?.fiber?.signal?.aborted ? next() : onCuaApproval(request, next)
          ), { prepend: true }))
        }
        return () => {
          for (let i = disposers.length - 1; i >= 0; i--) {
            if (typeof disposers[i] === 'function') disposers[i]()
          }
        }
      },
      'dsh-audit-log: session-event and CUA ingest',
    )
  }
}
