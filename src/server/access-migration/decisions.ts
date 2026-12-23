import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import { shodanAllowedOperations } from '../../shared/shodan-stream.js'
import { stmt } from '../store/db.js'
import { accessModel } from '../store/role-access.js'

export const shodanOperationCategories = ['streams', 'scans', 'writes', 'exports'] as const
export type ShodanOperationCategory = typeof shodanOperationCategories[number]
export type OperationTool = 'kubernetes-axi' | 'shodan-axi'
export type OperationChoice = 'on' | 'off'
/**
 * An admin's choice on one per-operation card. `operation` is a Kubernetes session kind such as `exec`, or a Shodan category and code such as `scans:OP-001`.
 * `on` adds the operation to the tool-wide list, which is a gain chosen by name. `off` accepts the loss. No row means the card still needs a decision, and the operation stays off.
 */
export interface OperationDecision { tool: OperationTool; operation: string; choice: OperationChoice; decidedBy: string | null; decidedAt: number }

export const shodanOperation = (category: ShodanOperationCategory, code: string) => `${category}:${code}`
export function parseShodanOperation(operation: string): { category: ShodanOperationCategory; code: string } | undefined {
  const [category, code, ...rest] = operation.split(':')
  if (rest.length || !code || !shodanOperationCategories.includes(category as ShodanOperationCategory)) return undefined
  return shodanAllowedOperations.safeParse({ [category!]: [code] }).success ? { category: category as ShodanOperationCategory, code } : undefined
}
export const validOperation = (tool: OperationTool, operation: string) => tool === 'kubernetes-axi' ? kubernetesSessionKind.safeParse(operation).success : parseShodanOperation(operation) !== undefined

export function readOperationDecisions(db: Database.Database): OperationDecision[] {
  return (stmt(db, 'SELECT tool, operation, choice, decided_by, decided_at FROM access_migration_decisions ORDER BY tool, operation').all() as { tool: OperationTool; operation: string; choice: OperationChoice; decided_by: string | null; decided_at: number }[])
    .map(r => ({ tool: r.tool, operation: r.operation, choice: r.choice, decidedBy: r.decided_by, decidedAt: r.decided_at }))
}

/** Records or clears (`choice` null) a card decision. Only in shadow, because the rebuild that applies it runs only there. */
export function setOperationDecision(db: Database.Database, tool: OperationTool, operation: string, choice: OperationChoice | null, actor: string | null, now: number): void {
  if (!validOperation(tool, operation)) throw new ArtiumError('INVALID_INPUT')
  db.transaction(() => {
    if (accessModel(db) !== 'shadow') throw new ArtiumError('INVALID_INPUT', 'Migration decisions can change only before the trial starts.', 'Change the tool-wide list on the tool page instead.')
    if (choice === null) stmt(db, 'DELETE FROM access_migration_decisions WHERE tool = ? AND operation = ?').run(tool, operation)
    else stmt(db, 'INSERT INTO access_migration_decisions (tool, operation, choice, decided_by, decided_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(tool, operation) DO UPDATE SET choice = excluded.choice, decided_by = excluded.decided_by, decided_at = excluded.decided_at').run(tool, operation, choice, actor, now)
  }).immediate()
}
