/**
 * CUA evidence bridge for dsh-audit-log.
 *
 * DSH 0.3.0-rc.x exposes two read-only observation points without changing
 * CUA behaviour:
 * - `cua/operation-submit` (emit): emitted when a native CUA operation is
 *   submitted. Its `finished` promise resolves when the request settles.
 *   The event carries no input text, screenshot bytes or clipboard content.
 * - `user-questions/request` (waterfall): CUA's application-access and
 *   explicit-system-input approvals ask the human through this seam. A
 *   pass-through middleware that always calls `next()` can observe the
 *   presentation intent and the final answer without vetoing or changing the
 *   request. Only CUA answer labels are classified; the question text,
 *   detail text and free-text "Other" answers are never stored.
 *
 * The operation event intentionally does not report whether the native
 * request succeeded, failed or was cancelled, and its `finished` promise only
 * reports a window id. The bridge therefore records that the request settled
 * (`outcome: "settled"` by default), never an invented success/failure. If a
 * non-conforming host rejects `finished`, the listener records
 * `outcome: "failed"` instead of crashing or blocking CUA.
 *
 * The approval observer is best effort: it records only requests that pass
 * through `user-questions/request` while this plugin is loaded and that
 * settle while the observer is attached. It is not a veto, not a native
 * durable approval event, and not proof that a human answered.
 *
 * @module dsh-audit-log/cua
 */
import { randomUUID } from 'node:crypto'

/** Question ids used by DSH CUA for application access and system input. */
export const CUA_APPROVAL_QUESTION_IDS = Object.freeze([
  'cua-app-access',
  'cua-system-input',
])

function asObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function nonEmpty(value) {
  return typeof value === 'string' && value.trim() !== '' ? value : null
}

function targetEvidence(target) {
  const value = asObject(target)
  const appId = nonEmpty(value.appId)
  const appName = nonEmpty(value.appName)
  const windowId = nonEmpty(value.windowId)
  if (appId === null && appName === null && windowId === null) return null
  return {
    ...(appId === null ? {} : { appId }),
    ...(appName === null ? {} : { appName }),
    ...(windowId === null ? {} : { windowId }),
  }
}

function targetLabel(target) {
  const app = nonEmpty(target?.appName) ?? nonEmpty(target?.appId)
  if (app === null) return null
  const windowId = nonEmpty(target?.windowId)
  return windowId === null ? app : `${app}@${windowId}`
}

/**
 * Map a settled `cua/operation-submit` event to an audit-log input.
 * Only event metadata is used; the event carries no keyboard/paste text.
 *
 * @param {object} event `cua/operation-submit` event.
 * @param {{ok?: boolean, windowId?: string}} [settled] set `ok:false` when the
 *   finished promise rejected.
 * @returns {object | null} append input, or null for a malformed event.
 */
export function cuaOperationToAuditInput(event, settled = {}) {
  const value = asObject(event)
  const sessionId = nonEmpty(value.sessionId)
  const method = nonEmpty(value.method)
  if (sessionId === null || method === null) return null
  const target = targetEvidence(value.target)
  const label = targetLabel(value.target)
  const ok = settled.ok !== false
  // Only report a window id that the `finished` promise itself reported.
  const windowId = ok ? nonEmpty(settled.windowId) : null
  return {
    type: 'cua.operation',
    actor: 'agent',
    sessionId,
    tool: `cua.${method}`,
    ...(label === null ? {} : { target: label }),
    outcome: ok ? 'settled' : 'failed',
    evidence: {
      method,
      ...(target === null ? {} : { target }),
      ...(typeof value.useSystemInput === 'boolean' ? { useSystemInput: value.useSystemInput } : {}),
      finished: {
        settled: true,
        ok,
        ...(windowId === null ? {} : { windowId }),
      },
    },
  }
}

/**
 * Create the `cua/operation-submit` listener. It never throws and never
 * awaits storage in the CUA path; one record is appended after `finished`
 * settles, whether it resolves or rejects.
 *
 * @param {{append: (event: object) => unknown}} auditLog
 * @returns {(event: object) => void}
 */
export function createCuaOperationListener(auditLog) {
  return (event) => {
    try {
      const finished = event?.finished
      if (finished === null || typeof finished !== 'object' || typeof finished.then !== 'function') return
      const append = (settled) => {
        try {
          const input = cuaOperationToAuditInput(event, settled)
          if (input !== null) auditLog.append(input)
        } catch {
          // Best effort: the ledger API remains available for explicit writes.
        }
      }
      finished.then(
        (result) => append({ ok: true, windowId: nonEmpty(asObject(result).windowId) ?? undefined }),
        () => append({ ok: false }),
      )
    } catch {
      // Best effort: observation must not break the CUA operation path.
    }
  }
}

/**
 * Recognise a CUA approval question without depending on its free-text copy.
 * The model-facing `ask_user_question` tool cannot set `intent`, so a CUA
 * approval is identified by the host question id plus an approval intent.
 * This is observation metadata, not a cryptographic proof of origin.
 *
 * @param {object} request `user-questions/request` payload.
 * @returns {object | null}
 */
export function describeCuaApproval(request) {
  const questions = Array.isArray(request?.questions) ? request.questions : []
  for (const question of questions) {
    if (question === null || typeof question !== 'object') continue
    if (!CUA_APPROVAL_QUESTION_IDS.includes(question.id)) continue
    const intent = asObject(question.intent)
    if (intent.kind !== 'approval') continue
    const approve = nonEmpty(intent.approve)
    const reject = nonEmpty(intent.reject)
    if (approve === null || reject === null) continue
    const subject = asObject(intent.subject)
    const subjectName = nonEmpty(subject.name)
    const remember = asObject(intent.remember)
    return {
      questionId: question.id,
      sessionId: nonEmpty(request?.agent?.session?.id),
      approve,
      reject,
      rememberApprove: nonEmpty(remember.approve),
      rememberReject: nonEmpty(remember.reject),
      intent: {
        kind: 'approval',
        questionId: question.id,
        ...(subjectName === null ? {} : { subject: subjectName }),
        ...(nonEmpty(remember.approve) === null ? {} : { remember: true }),
      },
    }
  }
  return null
}

function approvalAuditInput(observed, requestId, outcome) {
  return {
    type: 'cua.approval',
    actor: 'dsh-cua',
    ...(observed.sessionId === null ? {} : { sessionId: observed.sessionId }),
    target: observed.intent.subject ?? observed.questionId,
    outcome,
    evidence: {
      requestId,
      intent: observed.intent,
    },
  }
}

function classifyApprovalAnswer(observed, answer) {
  const answers = Array.isArray(answer?.answers) ? answer.answers : []
  const item = answers.find((entry) => entry !== null && typeof entry === 'object' && entry.id === observed.questionId)
  const selected = Array.isArray(item?.selected) ? item.selected : []
  const label = selected.length === 1 ? selected[0] : null
  if (label === observed.approve || (observed.rememberApprove !== null && label === observed.rememberApprove)) {
    return 'approved'
  }
  // CUA treats any other selection (including free text) as a refusal.
  return 'rejected'
}

function classifyApprovalError(error) {
  const code = nonEmpty(error?.code)
  if (code === 'ASK_CANCELLED' || code === 'ASK_ABORTED') return 'cancelled'
  if (code === 'ASK_TIMED_OUT') return 'timed_out'
  if (code === 'NO_PROVIDER' || code === 'DELEGATED_CALLER') return 'unavailable'
  if (error?.name === 'AbortError') return 'cancelled'
  return 'error'
}

/**
 * Create a pass-through `user-questions/request` waterfall observer.
 *
 * For non-CUA requests it returns `next()` unchanged. For CUA approval
 * requests it calls `next()` exactly once, records `cua.approval` after the
 * outcome (approved/rejected/cancelled/timed_out/unavailable/error), and
 * returns the original answer or rethrows the original error. Free-text
 * question content and "Other" answers are never copied into the log.
 *
 * @param {{append: (event: object) => unknown}} auditLog
 * @returns {(request: object, next: () => unknown) => unknown}
 */
export function createCuaApprovalObserver(auditLog) {
  return (request, next) => {
    let observed = null
    try {
      observed = describeCuaApproval(request)
    } catch {
      observed = null
    }
    if (observed === null) return next()
    const requestId = randomUUID()
    const record = (outcome) => {
      try {
        auditLog.append(approvalAuditInput(observed, requestId, outcome))
      } catch {
        // Best effort: the original answer path is never interrupted.
      }
    }
    let pending
    try {
      pending = next()
    } catch (error) {
      record(classifyApprovalError(error))
      throw error
    }
    return Promise.resolve(pending).then(
      (answer) => {
        try {
          record(classifyApprovalAnswer(observed, answer))
        } catch {
          // Best effort: return the host's answer unchanged.
        }
        return answer
      },
      (error) => {
        record(classifyApprovalError(error))
        throw error
      },
    )
  }
}
