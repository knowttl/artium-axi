import { z } from 'zod'

export const shodanWriteBodyLimit = 1024 * 1024
export const shodanBulkWriteDeadlineMs = 8 * 60 * 60 * 1000 + 30 * 60 * 1000
export const shodanBulkWriteCommands = ['alert clear', 'alert domain', 'alert import'] as const
export const shodanWriteCommands = {
  'alert create': { positional: 2, grants: ['OP-013'], flags: ['--expires'] }, 'alert update': { positional: 2, grants: ['OP-016'], flags: [] },
  'alert remove': { positional: 1, grants: ['OP-015'], flags: [] }, 'alert enable': { positional: 2, grants: ['OP-019'], flags: [] },
  'alert disable': { positional: 2, grants: ['OP-020'], flags: [] }, 'alert ignore': { positional: 3, grants: ['OP-021'], flags: ['--vulns'] },
  'alert unignore': { positional: 3, grants: ['OP-022'], flags: [] }, 'alert notifier add': { positional: 2, grants: ['OP-023'], flags: [] },
  'alert notifier remove': { positional: 2, grants: ['OP-024'], flags: [] }, 'notifier create': { positional: 0, grants: ['OP-027'], flags: ['--body-file'] },
  'notifier update': { positional: 1, grants: ['OP-030'], flags: ['--body-file'] }, 'notifier remove': { positional: 1, grants: ['OP-028'], flags: [] },
  'org add': { positional: 1, grants: ['OP-037'], flags: ['--silent'] }, 'org remove': { positional: 1, grants: ['OP-038'], flags: [] },
  'alert clear': { positional: 0, grants: ['OP-015'], flags: [] }, 'alert domain': { positional: 1, grants: ['OP-040', 'OP-013', 'OP-019'], flags: ['--triggers'] },
  'alert import': { positional: 1, grants: ['OP-013', 'OP-019', 'OP-021', 'OP-023', 'OP-027'], flags: [] },
} as const
export type ShodanWriteCommand = keyof typeof shodanWriteCommands
/**
 * The operations a run of the confirmed write asks for, all of which the writes list must name: `needs` on every run, and those of `byRequest` that its request names.
 * `alert ignore --vulns` runs an operation of its own, and an `alert import` file always creates alerts and may need the rest.
 */
export function shodanWriteGrants(command: ShodanWriteCommand, vulns = false): { needs: readonly string[]; byRequest: readonly string[] } {
  const grants: readonly string[] = shodanWriteCommands[command].grants
  if (command === 'alert import') return { needs: grants.slice(0, 1), byRequest: grants.slice(1) }
  return { needs: command === 'alert ignore' && vulns ? ['OP-070'] : grants, byRequest: [] }
}

const pObj = <T extends z.ZodRawShape>(s: T) => z.object(s).passthrough()
export const shodanWriteEffect = pObj({ operation: z.string(), method: z.string(), target: z.string(), networks: z.array(z.string()).optional(), notify: z.boolean().optional(), downgrade: z.boolean().optional() })
export const shodanWritePreview = pObj({
  confirm: z.uuid(), instance: z.string().min(1), command: z.enum(Object.keys(shodanWriteCommands) as [ShodanWriteCommand, ...ShodanWriteCommand[]]),
  operation: z.string().min(1), effects: z.array(shodanWriteEffect), queryCreditBudget: z.number().int().positive(),
  maxRequests: z.number().int().positive(), cost: z.literal('unknown'), expiresAt: z.number().int().nonnegative(),
})
const step = pObj({ operation: z.string(), target: z.string(), status: z.enum(['verified', 'acknowledged-unverified', 'failed', 'not-attempted', 'refused', 'not-sent']) })
export const shodanWriteOutcome = z.discriminatedUnion('status', [
  pObj({ status: z.literal('completed'), steps: z.array(step) }),
  pObj({ status: z.literal('OUTCOME_UNKNOWN'), completed: z.array(step), uncertain: step, unsent: z.array(step), steps: z.array(step) }),
  pObj({ status: z.literal('REFUSED'), completed: z.array(step), refused: step, unsent: z.array(step), steps: z.array(step) }),
  pObj({ status: z.literal('NOT_SENT'), completed: z.array(step), notSent: step, unsent: z.array(step), steps: z.array(step) }),
  pObj({ status: z.literal('READBACK_UNVERIFIED'), completed: z.array(step), unsent: z.array(step), steps: z.array(step) }),
])
export const shodanNotifierBody = z.strictObject({
  provider: z.string().min(1).optional(), description: z.string().optional(),
  args: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).refine(a => Object.keys(a).length > 0),
})
