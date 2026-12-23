import type { z } from 'zod'
import type { roleAccessSchema } from '../shared/api.js'

// The one wording of a change to a role's access, shared by the review sheet in the browser and the History tab on the server.

export type RoleAccess = z.infer<typeof roleAccessSchema>
export type Level = 'none' | 'read' | 'write'
export const levelWords: Record<Level, string> = { none: 'No access', read: 'Read only', write: 'Read/write' }
export const levelRank: Record<Level, number> = { none: 0, read: 1, write: 2 }

/** Display names for what a role's access refers to. A missing instance or host was removed since. */
export interface AccessNames { tools: Record<string, string>; instances: Record<string, string>; hosts: Record<string, string> }
export interface RoleAccessChange { key: string; tool: string; subject: string; before: string; after: string; gives: boolean }

const instanceTools = (a: RoleAccess, b: RoleAccess) => [...new Set([...Object.keys(a.tools), ...Object.keys(b.tools)])].sort() as (keyof RoleAccess['tools'])[]
const onOff = (v: boolean, on: string, off: string) => v ? on : off

/** Every field that differs between two versions of a role's access, in tool order. `gives` marks a change that gives more than before. */
export function roleAccessChanges(before: RoleAccess, after: RoleAccess, names: AccessNames): RoleAccessChange[] {
  const changes: RoleAccessChange[] = []
  for (const tool of instanceTools(before, after)) {
    const b = before.tools[tool], a = after.tools[tool], product = names.tools[tool] ?? tool
    for (const id of [...new Set([...Object.keys(b?.instances ?? {}), ...Object.keys(a?.instances ?? {})])].sort((x, y) => (names.instances[x] ?? '').localeCompare(names.instances[y] ?? '') || x.localeCompare(y))) {
      const from: Level = b?.instances[id] ?? 'none', to: Level = a?.instances[id] ?? 'none'
      if (from !== to) changes.push({ key: `level:${tool}:${id}`, tool, subject: `${product} ${names.instances[id] ?? 'removed instance'}`, before: levelWords[from], after: levelWords[to], gives: levelRank[to] > levelRank[from] })
    }
    const laterFrom: Level = b?.laterLevel ?? 'none', laterTo: Level = a?.laterLevel ?? 'none'
    if (laterFrom !== laterTo) changes.push({ key: `later:${tool}`, tool, subject: `${product} instances added later`, before: levelWords[laterFrom], after: levelWords[laterTo], gives: levelRank[laterTo] > levelRank[laterFrom] })
    const rawFrom = b?.rawApi ?? false, rawTo = a?.rawApi ?? false
    if (rawFrom !== rawTo) changes.push({ key: `raw:${tool}`, tool, subject: `${product} raw API calls`, before: onOff(rawFrom, 'Allowed', 'Not allowed'), after: onOff(rawTo, 'Allowed', 'Not allowed'), gives: rawTo })
  }
  for (const id of [...new Set([...Object.keys(before.sshHosts), ...Object.keys(after.sshHosts)])].sort()) {
    const b = before.sshHosts[id], a = after.sshHosts[id], subject = `SSH ${names.hosts[id] ?? 'removed host'}`
    if (Boolean(b) !== Boolean(a)) changes.push({ key: `host:${id}`, tool: 'ssh-axi', subject, before: levelWords[b ? 'write' : 'none'], after: levelWords[a ? 'write' : 'none'], gives: Boolean(a) })
    // Losing the host takes its sudo with it, so that is one change.
    const sudoFrom = b?.sudo ?? false, sudoTo = a?.sudo ?? false
    if (sudoFrom !== sudoTo && a) changes.push({ key: `sudo:${id}`, tool: 'ssh-axi', subject: `${subject} sudo`, before: onOff(sudoFrom, 'On', 'Off'), after: onOff(sudoTo, 'On', 'Off'), gives: sudoTo })
  }
  return changes
}

// What a preview twin answers, as far as the review sheet reads it (admin/access-changes.ts AccessEffect).
interface AnswerShape { level?: Level, namedChanges?: boolean, roleLevel?: Level, decidedBy?: string, rawApi?: { level: Level }, ordinary?: { list: { allowed: boolean }, command: { allowed: boolean } }, sudo?: { command: { allowed: boolean } }, roleSudo?: boolean }
export interface EffectTarget { tool: string, targetName: string, before: AnswerShape | null, after: AnswerShape | null }
export interface EffectGroup { count: number, people: { id: string, username: string, displayName: string }[], role: { before: string | null, after: string | null }, targets: EffectTarget[] }
export interface AccessEffectShape { peopleAffected: number, groups: EffectGroup[], fingerprint: string }
export interface EffectLine { kind: 'gain' | 'lose' | 'note', text: string, write: boolean }

const deciderWords: Record<string, string> = {
  'instance-lock': 'the lock', 'tool-limit': 'the tool’s safety limits', 'instance-off': 'the instance being turned off', 'tool-off': 'the tool being turned off',
  'person-disabled': 'the person being disabled', 'no-sudo-account': 'the host having no sudo account', 'no-ordinary-account': 'the host having no account', 'trial-paused': 'the paused trial',
}
const rank = (l: Level | undefined) => levelRank[l ?? 'none']

/** One line per target whose answer changes for a group of people, in plain words. */
export function effectLines(group: Pick<EffectGroup, 'targets'>, toolNames: Record<string, string>): EffectLine[] {
  return group.targets.map((t): EffectLine => {
    const subject = `${toolNames[t.tool] ?? t.tool} ${t.targetName}`, b = t.before, a = t.after
    if (t.tool === 'ssh-axi') {
      const listed = (x: AnswerShape | null) => x?.ordinary?.list.allowed ?? false, sudo = (x: AnswerShape | null) => x?.sudo?.command.allowed ?? false
      if (listed(a) !== listed(b)) return listed(a) ? { kind: 'gain', text: `gain ${subject}${sudo(a) ? ' with sudo' : ''}`, write: true } : { kind: 'lose', text: `lose ${subject}`, write: false }
      if (sudo(a) !== sudo(b)) return sudo(a) ? { kind: 'gain', text: `gain sudo on ${subject}`, write: true } : { kind: 'lose', text: `lose sudo on ${subject}`, write: false }
      return { kind: 'note', text: `${subject}: what can run there changes${a?.ordinary?.command.allowed === false && a.decidedBy ? `, limited by ${deciderWords[a.decidedBy] ?? a.decidedBy}` : ''}`, write: false }
    }
    const from = b?.level ?? 'none', to = a?.level ?? 'none'
    if (rank(to) > rank(from)) return { kind: 'gain', text: to === 'write' ? `gain read/write on ${subject}` : `gain read access to ${subject}`, write: to === 'write' }
    if (rank(to) < rank(from)) return { kind: 'lose', text: to === 'none' ? `lose access to ${subject}` : `drop to read only on ${subject}`, write: false }
    if (to === 'write' && from === 'write' && !!a?.namedChanges !== !!b?.namedChanges)
      return a?.namedChanges ? { kind: 'gain', text: `gain named changes on ${subject}`, write: true } : { kind: 'lose', text: `lose named changes on ${subject}, only open writes still run`, write: false }
    const rawFrom = b?.rawApi?.level ?? 'none', rawTo = a?.rawApi?.level ?? 'none'
    if (rank(rawTo) > rank(rawFrom)) return { kind: 'gain', text: `gain raw API ${rawTo === 'write' ? 'reads and changes' : 'reads'} on ${subject}`, write: rawTo === 'write' }
    if (rank(rawTo) < rank(rawFrom)) return { kind: 'lose', text: rawTo === 'none' ? `lose raw API calls on ${subject}` : `lose raw API changes on ${subject}`, write: false }
    if (a && (a.roleLevel ?? 'none') !== (b?.roleLevel ?? 'none') && a.decidedBy && a.decidedBy !== 'role')
      return { kind: 'note', text: `the role gives ${levelWords[a.roleLevel ?? 'none']} on ${subject}, still ${levelWords[to]} because of ${deciderWords[a.decidedBy] ?? a.decidedBy}`, write: false }
    return { kind: 'note', text: `what ${subject} allows changes`, write: false }
  })
}
