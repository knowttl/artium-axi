import { isDeepStrictEqual } from 'node:util'
import type Database from 'better-sqlite3'
import { nativeSettingsSchemas } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import { stmt } from '../store/db.js'
import { accessModel } from '../store/role-access.js'

export const shodanOperationCategories = ['streams', 'scans', 'writes', 'exports'] as const
export type ShodanOperationCategory = typeof shodanOperationCategories[number]
export type OperationTool = 'kubernetes-axi' | 'shodan-axi'
export type OperationChoice = 'on' | 'off'
/**
 * An admin's choice on one per-operation card. `operation` is a Kubernetes session kind such as `exec`, or a Shodan category and code such as `scans:OP-009`.
 * `on` adds the operation to the tool-wide list, which is a gain chosen by name. `off` accepts the loss. No row means the card still needs a decision, and the operation stays off.
 */
export interface OperationDecision { tool: OperationTool; operation: string; choice: OperationChoice; decidedBy: string | null; decidedAt: number }

export const shodanOperation = (category: ShodanOperationCategory, code: string) => `${category}:${code}`
export function parseShodanOperation(operation: string): { category: ShodanOperationCategory; code: string } | undefined {
  const [category, code, ...rest] = operation.split(':')
  if (rest.length || !code || !shodanOperationCategories.includes(category as ShodanOperationCategory)) return undefined
  return nativeSettingsSchemas['shodan-axi'].shape.allowedOperations.safeParse({ [category!]: [code] }).success ? { category: category as ShodanOperationCategory, code } : undefined
}
export const validOperation = (tool: OperationTool, operation: string) => tool === 'kubernetes-axi' ? kubernetesSessionKind.safeParse(operation).success : parseShodanOperation(operation) !== undefined

export function readOperationDecisions(db: Database.Database): OperationDecision[] {
  return (stmt(db, 'SELECT tool, operation, choice, decided_by, decided_at FROM access_migration_decisions ORDER BY tool, operation').all() as { tool: OperationTool; operation: string; choice: OperationChoice; decided_by: string | null; decided_at: number }[])
    .map(r => ({ tool: r.tool, operation: r.operation, choice: r.choice, decidedBy: r.decided_by, decidedAt: r.decided_at }))
}

/**
 * Records or clears (`choice` null) a card decision. Only in shadow, because the step that starts the trial turns the decisions into the tool-wide lists.
 * `on` is a gain chosen by name, so it needs `confirmName` equal to the operation.
 */
export function setOperationDecision(db: Database.Database, tool: OperationTool, operation: string, choice: OperationChoice | null, actor: string | null, now: number, confirmName?: string): void {
  if (!validOperation(tool, operation)) throw new ArtiumError('INVALID_INPUT')
  if (choice === 'on' && confirmName !== operation) throw new ArtiumError('CONFIRMATION_REQUIRED', `Type ${operation} to turn it on for everyone.`, 'Repeat the request with confirmName set to the exact operation name.')
  db.transaction(() => {
    if (accessModel(db) !== 'shadow') throw new ArtiumError('INVALID_INPUT', 'Migration decisions can change only before the trial starts.', 'Change the tool-wide list on the tool page instead.')
    if (choice === null) stmt(db, 'DELETE FROM access_migration_decisions WHERE tool = ? AND operation = ?').run(tool, operation)
    else stmt(db, 'INSERT INTO access_migration_decisions (tool, operation, choice, decided_by, decided_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(tool, operation) DO UPDATE SET choice = excluded.choice, decided_by = excluded.decided_by, decided_at = excluded.decided_at').run(tool, operation, choice, actor, now)
  }).immediate()
}

/** The tool-wide lists the decisions turn on: Kubernetes `allowedSessionKinds` and Shodan `allowedOperations`, or null for a tool with nothing on. */
export function chosenOperationLists(decisions: readonly OperationDecision[]): { 'kubernetes-axi': string[] | null; 'shodan-axi': Partial<Record<ShodanOperationCategory, string[]>> | null } {
  const on = decisions.filter(d => d.choice === 'on'), shodan: Partial<Record<ShodanOperationCategory, string[]>> = {}
  for (const d of on) { const op = d.tool === 'shodan-axi' ? parseShodanOperation(d.operation) : undefined; if (op) (shodan[op.category] ??= []).push(op.code) }
  for (const k of shodanOperationCategories) shodan[k]?.sort()
  const kubernetes = kubernetesSessionKind.options.filter(k => on.some(d => d.tool === 'kubernetes-axi' && d.operation === k))
  return { 'kubernetes-axi': kubernetes.length ? kubernetes : null, 'shodan-axi': Object.keys(shodan).length ? shodan : null }
}
const listKeys = { 'kubernetes-axi': 'allowedSessionKinds', 'shodan-axi': 'allowedOperations' } as const

/**
 * Writes the chosen lists into the tools' settings, bumping each changed tool's revision. Returns the tools it changed.
 * The rebuild never calls this, because the old model reads `tools`. The report calls it inside its rolled-back transaction, and the step that starts the trial calls it in its own transaction and audits the change.
 */
export function writeChosenOperationLists(db: Database.Database, actor: string | null, now: number): OperationTool[] {
  const lists = chosenOperationLists(readOperationDecisions(db)), changed: OperationTool[] = []
  for (const tool of ['kubernetes-axi', 'shodan-axi'] as const) {
    const row = stmt(db, 'SELECT native_settings FROM tools WHERE name = ?').get(tool) as { native_settings: string } | undefined; if (!row) continue
    const settings = JSON.parse(row.native_settings) as Record<string, unknown>, key = listKeys[tool], value = lists[tool]
    if (isDeepStrictEqual(settings[key], value ?? undefined)) continue
    if (value === null) delete settings[key]; else settings[key] = value
    // "Show secrets" is stored with the settings but is Artium's choice, not one of the tool's settings, so the check leaves it out and the write keeps it.
    const { showSecrets: _, ...checked } = settings; nativeSettingsSchemas[tool].parse(checked)
    stmt(db, 'UPDATE tools SET native_settings = ?, revision = revision + 1, updated_at = ?, updated_by = ? WHERE name = ?').run(JSON.stringify(settings), now, actor, tool); changed.push(tool)
  }
  return changed
}
