import type Database from 'better-sqlite3'
import { roleEffectiveAccess } from '../policy/policy.js'
import type { ToolName } from '../store/credential-store.js'
import { readLaterLevels, type AccessModel } from '../store/role-access.js'
import { kubernetesSessionKind } from '../../shared/kubernetes.js'
import type { AccessGridRole, NewInstanceRole, SessionListProps } from '../../views/pages-tools.js'
import { describe } from './design/status.js'
import { stmt } from './forms.js'
import { roleCell, toolRawChangesOnly } from './person-access.js'

// The parts of the one tool template (proposal section 2.5) that read who has access: the Access grid, the roles column and the Add instance sheet.

export interface ToolTarget { id: string; name: string }
export const toolTargets = (db: Database.Database, tool: ToolName): ToolTarget[] => tool === 'ssh-axi'
  ? stmt(db, 'SELECT id, id AS name FROM ssh_hosts ORDER BY id').all() as ToolTarget[]
  : stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? ORDER BY name').all(tool) as ToolTarget[]

/** Each role that gives any level on a target of the tool, with what it really gives on every target after locks and limits, from `roleEffectiveAccess`. */
export function accessGrid(db: Database.Database, tool: ToolName, targets: readonly ToolTarget[], roleHref: (id: string) => string, environment: NodeJS.ProcessEnv): AccessGridRole[] {
  const roles = stmt(db, 'SELECT id, name FROM roles ORDER BY name, id').all() as { id: string; name: string }[], rawOnly = toolRawChangesOnly(db, tool)
  return roles.flatMap(role => {
    const access = targets.map(t => roleEffectiveAccess(db, role.id, tool, t.id, environment)!), reached = targets.find((_, i) => access[i]!.roleLevel !== 'none')
    if (!reached) return []
    const { people } = stmt(db, 'SELECT COUNT(*) AS people FROM users WHERE role_id = ? AND archived_at IS NULL').get(role.id) as { people: number }
    const member = stmt(db, 'SELECT id FROM users WHERE role_id = ? AND archived_at IS NULL AND disabled = 0 ORDER BY lower(display_name), id LIMIT 1').get(role.id) as { id: string } | undefined
    return [{ name: role.name, href: roleHref(role.id), people, cells: access.map(a => roleCell(a, rawOnly)),
      check: member ? `/admin/users/${encodeURIComponent(member.id)}?check=${encodeURIComponent(`${tool}:${reached.id}`)}#check-a-call` : null }]
  })
}

/**
 * How many roles reach each target, by the model that decides. In shadow that is the old model: a role with the tool and All instances or that instance.
 * The old model gives SSH hosts per person, so there it counts the roles that give the SSH tool.
 */
export function rolesWithAccess(db: Database.Database, tool: ToolName, model: AccessModel): Map<string, number> {
  const rows = model === 'shadow'
    ? tool === 'ssh-axi'
      ? stmt(db, "SELECT h.id AS target, (SELECT COUNT(*) FROM role_tools WHERE tool = 'ssh-axi') AS roles FROM ssh_hosts h").all()
      : stmt(db, `SELECT c.id AS target, COUNT(t.role_id) AS roles FROM credentials c LEFT JOIN role_tools t ON t.tool = c.tool
          AND (t.all_instances = 1 OR EXISTS (SELECT 1 FROM role_tool_instances i WHERE i.role_id = t.role_id AND i.tool = c.tool AND i.credential_id = c.id)) WHERE c.tool = ? GROUP BY c.id`).all(tool)
    : tool === 'ssh-axi'
      ? stmt(db, 'SELECT h.id AS target, COUNT(g.role_id) AS roles FROM ssh_hosts h LEFT JOIN role_ssh_hosts g ON g.host_id = h.id GROUP BY h.id').all()
      : stmt(db, 'SELECT c.id AS target, COUNT(l.role_id) AS roles FROM credentials c LEFT JOIN role_instance_levels l ON l.credential_id = c.id AND l.tool = c.tool WHERE c.tool = ? GROUP BY c.id').all(tool)
  return new Map((rows as { target: string; roles: number }[]).map(r => [r.target, r.roles]))
}

/**
 * The roles a new instance or host is given when it is created, and at what level (proposal section 2.5, Instance management).
 * A new instance starts locked, so Read/write says so. In shadow the old model decides: roles with All instances reach a new instance and SSH hosts need a per-person grant.
 */
export function newInstanceRoles(db: Database.Database, tool: ToolName, model: AccessModel): NewInstanceRole[] {
  if (model === 'shadow') return tool === 'ssh-axi' ? [] : (stmt(db, 'SELECT r.name FROM role_tools t JOIN roles r ON r.id = t.role_id WHERE t.tool = ? AND t.all_instances = 1 ORDER BY r.name, r.id').all(tool) as { name: string }[])
    .map(r => ({ name: r.name, level: 'All instances' }))
  return readLaterLevels(db, tool).map(r => ({ name: r.name, level: r.level === 'read' ? describe('level', 'read').word : tool === 'ssh-axi' ? describe('level', 'write').word : `${describe('level', 'write').word} (starts locked read only)` }))
}

const listed = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
/** The Kubernetes and Shodan tool-wide lists on Safety limits (proposal section 2.1, item 6). They are set in Advanced. */
export function limitLists(tool: ToolName, settings: Record<string, unknown>): SessionListProps | null {
  if (tool === 'kubernetes-axi') {
    const allowed = listed(settings.allowedSessionKinds)
    return { title: 'Sessions', description: 'Which Kubernetes session kinds anyone may start. watch and logs need Read only, the others Read/write. Set this list in Advanced as allowedSessionKinds.',
      items: kubernetesSessionKind.options.map(kind => ({ label: kind, allowed: allowed.includes(kind) ? 'Allowed' : 'Not allowed' })) }
  }
  if (tool === 'shodan-axi') {
    const ops = (settings.allowedOperations ?? {}) as Record<string, unknown>, words = (key: string) => listed(ops[key]).join(', ') || 'None'
    return { title: 'Sessions, scans and exports', description: 'Which Shodan operations anyone may use. Streams need Read only, the others Read/write. Set these lists in Advanced as allowedOperations.',
      items: [['Streams', 'streams'], ['Scans', 'scans'], ['Confirmed changes', 'writes'], ['Exports', 'exports']].map(([label, key]) => ({ label: label!, allowed: words(key!) })) }
  }
  return null
}
