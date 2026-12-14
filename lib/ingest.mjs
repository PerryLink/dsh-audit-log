/**
 * Best-effort automatic ingestion of security-relevant session events.
 *
 * The ledger stays the single authoritative store for events emitted by
 * other plugins. On mount (unless `autoIngest: false`) the host's
 * `internal/dispatch` stream is observed and these log-only events are
 * appended:
 * - `permissionRules/decision` (legacy) or `plugin:dsh-permission-rules/decision`
 * - `permissionRules/network` (legacy) or `plugin:dsh-permission-rules/network`
 * - `autoReview/verdict` (legacy) or `plugin:dsh-auto-review/verdict`
 *
 * Only those known types are mapped; unknown session events are ignored.
 * Dedupe is in-memory by `(sessionId, event.seq, eventType)`; a restart does
 * not backfill already-logged events and a replayed event after restart can
 * be appended again. The explicit `audit_log_append` tool and `ctx.auditLog`
 * service remain available for direct writes.
 *
 * @module dsh-audit-log/ingest
 */

/** Normalize plugin-record and historical spellings of the source events. */
export function normalizeEventType(type) {
  const value = String(type ?? '')
  if (value === 'plugin:dsh-permission-rules/decision') return 'permissionRules/decision'
  if (value === 'plugin:dsh-permission-rules/network') return 'permissionRules/network'
  if (value === 'plugin:dsh-auto-review/verdict') return 'autoReview/verdict'
  return value
}

function asObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function nonEmpty(value) {
  return typeof value === 'string' && value.trim() !== '' ? value : null
}

function eventMeta(event) {
  return {
    sourceEvent: normalizeEventType(event.type),
    sourceEventType: String(event.type ?? ''),
    ...(Number.isInteger(event.seq) ? { sourceSeq: event.seq } : {}),
  }
}

/**
 * Map one session event to `audit_log_append` input. Pure; never writes.
 * @param {{id?: string}} session
 * @param {{type?: string, seq?: number, data?: unknown}} event
 * @returns {object | null}
 */
export function eventToAuditInput(session, event) {
  if (!session || !event) return null
  const sessionId = nonEmpty(session.id)
  if (sessionId === null) return null
  const type = normalizeEventType(event.type)
  const data = asObject(event.data)
  if (type === 'permissionRules/decision') {
    const meta = eventMeta(event)
    const outcome = nonEmpty(data.outcome) ?? nonEmpty(data.action)
    return {
      type: 'permission-rules.decision',
      actor: 'dsh-permission-rules',
      sessionId,
      tool: nonEmpty(data.toolName),
      target: nonEmpty(data.ruleId) ?? nonEmpty(data.source),
      outcome,
      detail: {
        ...meta,
        action: nonEmpty(data.action),
        outcome: nonEmpty(data.outcome),
        ruleId: nonEmpty(data.ruleId),
        ruleIndex: Number.isInteger(data.ruleIndex) ? data.ruleIndex : null,
        reason: nonEmpty(data.reason),
        source: nonEmpty(data.source),
        cwd: nonEmpty(data.cwd),
        dryRun: data.dryRun === true,
        passthroughReason: nonEmpty(data.passthroughReason),
      },
    }
  }
  if (type === 'permissionRules/network') {
    const meta = eventMeta(event)
    const port = Number.isInteger(data.port) ? data.port : null
    const target = nonEmpty(data.domain) === null
      ? null
      : port === null ? data.domain : `${data.domain}:${port}`
    return {
      type: 'permission-rules.network',
      actor: 'dsh-permission-rules',
      sessionId,
      tool: nonEmpty(data.tool),
      target,
      outcome: nonEmpty(data.action),
      detail: {
        ...meta,
        kind: nonEmpty(data.kind),
        domain: nonEmpty(data.domain),
        scheme: nonEmpty(data.scheme),
        port,
        mode: nonEmpty(data.mode),
        matched: data.matched === true,
        attributed: data.attributed === true,
        source: nonEmpty(data.source),
        ruleIndex: Number.isInteger(data.ruleIndex) ? data.ruleIndex : null,
        reason: nonEmpty(data.reason),
        time: Number.isFinite(data.time) ? data.time : null,
      },
    }
  }
  if (type === 'autoReview/verdict') {
    const meta = eventMeta(event)
    const outcome = nonEmpty(data.outcome) ?? nonEmpty(data.decision) ?? nonEmpty(data.fallback)
    return {
      type: 'auto-review.verdict',
      actor: 'dsh-auto-review',
      sessionId,
      tool: nonEmpty(data.toolName),
      target: nonEmpty(data.reviewId) ?? nonEmpty(data.approvalId),
      outcome,
      detail: {
        ...meta,
        reviewId: nonEmpty(data.reviewId),
        approvalId: nonEmpty(data.approvalId),
        toolName: nonEmpty(data.toolName),
        decision: nonEmpty(data.decision),
        fallback: nonEmpty(data.fallback),
        riskLevel: nonEmpty(data.riskLevel),
        escalation: nonEmpty(data.escalation),
        outcome: nonEmpty(data.outcome),
      },
    }
  }
  return null
}

/**
 * Create the `internal/dispatch` listener. The listener is silent on
 * malformed events and storage errors so it cannot break console dispatch.
 * @param {{append: (event: object) => unknown}} auditLog
 * @returns {(mode: unknown, eventName: string, args: unknown) => void}
 */
export function createAuditIngestListener(auditLog) {
  const seen = new Set()
  return (_mode, eventName, args) => {
    if (eventName !== 'session/event') return
    try {
      const [session, event] = Array.isArray(args) ? args : []
      if (!session || !event) return
      if (Number.isInteger(event.seq)) {
        const key = `${String(session.id)}:${event.seq}:${String(event.type)}`
        if (seen.has(key)) return
        seen.add(key)
      }
      const input = eventToAuditInput(session, event)
      if (input !== null) auditLog.append(input)
    } catch {
      // Best effort: explicit audit_log_append / ctx.auditLog remain available.
    }
  }
}
