import type { z } from 'zod'
import type { roleAccessSchema } from '../shared/api.js'
import { esc } from './html.js'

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
interface SshAnswerShape { allowed: boolean, decidedBy?: string }
interface AnswerShape { level?: Level, namedChanges?: boolean, roleLevel?: Level, decidedBy?: string, rawApi?: { level: Level }, ordinary?: { list: SshAnswerShape, command: SshAnswerShape }, sudo?: { connect?: SshAnswerShape, command: SshAnswerShape }, roleSudo?: boolean }
export interface EffectTarget { tool: string, targetName: string, before: AnswerShape | null, after: AnswerShape | null }
export interface LaterEffect { tool: string, before: Level, after: Level }
export interface AccountShape { administrator: boolean, enabled: boolean, breakGlass: boolean }
interface PersonShape { id: string, username: string, displayName: string }
export interface EffectGroup { count: number, people: PersonShape[], account?: { before: AccountShape | null, after: AccountShape } | null, role: { before: string | null, after: string | null }, targets: EffectTarget[], later: LaterEffect[] }
export interface RoleLaterEffect { roleName: string, tool: string, before: Level, after: Level }
export interface OperationEffectShape { tool: string, opened: string[], closed: string[], depends: string[], settingChanges?: string[], notes: Record<string, string>, unavailable?: string, rawApi?: true, holders: { level: 'read' | 'write', roles: string[], targets: { roleId: string, role: string, reaches: { id: string, name: string }[] }[], later: { roleId: string, role: string }[], count: number, people: PersonShape[] }[] }
export interface AccessEffectShape { peopleAffected: number, groups: EffectGroup[], laterInstances: RoleLaterEffect[], operations?: OperationEffectShape[], fingerprint: string }
export interface EffectLine { kind: 'gain' | 'lose' | 'note', text: string, write: boolean }

const deciderWords: Record<string, string> = {
  'instance-lock': 'the lock', 'tool-limit': 'the tool’s safety limits', 'instance-off': 'the instance being turned off', 'tool-off': 'the tool being turned off',
  'person-disabled': 'the person being disabled', 'no-sudo-account': 'the host having no sudo account', 'no-ordinary-account': 'the host having no account',
}
const rank = (l: Level | undefined) => levelRank[l ?? 'none']

const levelLine = (from: Level, to: Level, subject: string, openOnly = false): EffectLine | null =>
  rank(to) > rank(from) ? { kind: 'gain', text: to === 'write' ? `gain read/write on ${subject}${openOnly ? ', only open writes run' : ''}` : `gain read access to ${subject}`, write: to === 'write' }
  : rank(to) < rank(from) ? { kind: 'lose', text: to === 'none' ? `lose access to ${subject}` : `drop to read only on ${subject}`, write: false } : null
const roleDeciders = new Set(['role', 'no-role'])

function sshLines(t: EffectTarget, subject: string): EffectLine[] {
  // A host with no ordinary account is never listed and is reached only with sudo, so reaching it at all is what is gained or lost.
  const b = t.before, a = t.after, sudo = (x: AnswerShape | null) => x?.sudo?.command.allowed ?? false, sudoOnly = (x: AnswerShape | null) => !(x?.ordinary?.list.allowed ?? false) && (x?.sudo?.connect?.allowed ?? false)
  const reached = (x: AnswerShape | null) => (x?.ordinary?.list.allowed ?? false) || sudoOnly(x)
  if (reached(a) !== reached(b)) return [reached(a) ? { kind: 'gain', text: `gain ${subject}${sudo(a) || sudoOnly(a) ? ' with sudo' : ''}`, write: true } : { kind: 'lose', text: `lose ${subject}`, write: false }]
  if (sudo(a) !== sudo(b)) return [sudo(a) ? { kind: 'gain', text: `gain sudo on ${subject}`, write: true } : { kind: 'lose', text: `lose sudo on ${subject}`, write: false }]
  const limitOf = (x: AnswerShape | null) => [x?.ordinary?.command, x?.sudo?.command].find(c => c && !c.allowed && c.decidedBy && !roleDeciders.has(c.decidedBy))?.decidedBy
  if (!a) {
    const limit = limitOf(b)
    return [{ kind: 'note', text: `the role no longer gives ${subject}${limit ? `, which was already No access because of ${deciderWords[limit] ?? limit}` : ''}`, write: false }]
  }
  const limit = limitOf(a)
  return [{ kind: 'note', text: `${subject}: what can run there changes${limit ? `, limited by ${deciderWords[limit] ?? limit}` : ''}`, write: false }]
}

function instanceLines(t: EffectTarget, subject: string): EffectLine[] {
  const b = t.before, a = t.after, from = b?.level ?? 'none', to = a?.level ?? 'none', lines: EffectLine[] = []
  const level = levelLine(from, to, subject, to === 'write' && a?.namedChanges === false); if (level) lines.push(level)
  if (!level && to === 'write' && from === 'write' && !!a?.namedChanges !== !!b?.namedChanges)
    lines.push(a?.namedChanges ? { kind: 'gain', text: `gain named changes on ${subject}`, write: true } : { kind: 'lose', text: `lose named changes on ${subject}, only open writes still run`, write: false })
  const rawFrom = b?.rawApi?.level ?? 'none', rawTo = a?.rawApi?.level ?? 'none'
  if (rank(rawTo) > rank(rawFrom)) lines.push({ kind: 'gain', text: `gain raw API ${rawTo === 'write' ? rawFrom === 'read' ? 'changes' : 'reads and changes' : 'reads'} on ${subject}`, write: rawTo === 'write' })
  if (rank(rawTo) < rank(rawFrom)) lines.push({ kind: 'lose', text: rawTo === 'none' ? `lose raw API calls on ${subject}` : `lose raw API changes on ${subject}`, write: false })
  if (lines.length) return lines
  if (a && (a.roleLevel ?? 'none') !== (b?.roleLevel ?? 'none') && a.decidedBy && a.decidedBy !== 'role')
    return [{ kind: 'note', text: `the role gives ${levelWords[a.roleLevel ?? 'none']} on ${subject}, still ${levelWords[to]} because of ${deciderWords[a.decidedBy] ?? a.decidedBy}`, write: false }]
  if (!a && (b?.roleLevel ?? 'none') !== 'none' && b?.decidedBy && b.decidedBy !== 'role')
    return [{ kind: 'note', text: `the role no longer gives access on ${subject}, which was already ${levelWords[from]} because of ${deciderWords[b.decidedBy] ?? b.decidedBy}`, write: false }]
  return [{ kind: 'note', text: `what ${subject} allows changes`, write: false }]
}

/** Every change in what a group of people can do, in plain words: per target, then per tool's instances added later. */
export function effectLines(group: Pick<EffectGroup, 'targets' | 'later'>, toolNames: Record<string, string>): EffectLine[] {
  return [
    ...group.targets.flatMap(t => { const subject = `${toolNames[t.tool] ?? t.tool} ${t.targetName}`; return t.tool === 'ssh-axi' ? sshLines(t, subject) : instanceLines(t, subject) }),
    ...group.later.flatMap(l => { const line = levelLine(l.before, l.after, `${toolNames[l.tool] ?? l.tool} instances added later`); return line ? [line] : [] }),
  ]
}

/** A person's role changing is a line of its own, for saves that move people off a role without naming the role, such as deleting it. */
export function roleLine(role: EffectGroup['role']): EffectLine[] {
  if (role.before === role.after) return []
  return [{ kind: 'note', text: role.after === null ? 'no longer have a role, so they cannot use any tool' : role.before === null ? 'get a role' : 'move to a different role', write: false }]
}

/** What changes for a person's own account: administrator access, whether it is turned on, and break-glass sign-in. A new account is named only when it is an administrator's. */
export function accountLines(account: EffectGroup['account']): EffectLine[] {
  if (!account) return []
  const { before: b, after: a } = account, line = (on: boolean, text: string): EffectLine => ({ kind: on ? 'gain' : 'lose', text: `${on ? 'gain' : 'lose'} ${text}`, write: false })
  if (!b) return [line(true, 'a new administrator account, which can change every setting and who has access')]
  return [
    ...b.administrator !== a.administrator ? [line(a.administrator, a.administrator ? `administrator access, so they can change every setting and who has access${a.enabled ? '' : ' once their account is turned on'}` : 'administrator access')] : [],
    ...b.enabled !== a.enabled ? [{ kind: 'note' as const, text: `their ${a.administrator ? 'administrator ' : ''}account is turned ${a.enabled ? 'on' : 'off'}`, write: false }] : [],
    ...b.breakGlass !== a.breakGlass ? [line(a.breakGlass, 'break-glass sign-in, the emergency password sign-in')] : [],
  ]
}

/** The "instances added later" level each role gives that changes, which reaches people only when an instance is added. */
export const laterInstanceLines = (later: readonly RoleLaterEffect[], toolNames: Record<string, string>): EffectLine[] => later.map(l => ({
  kind: rank(l.after) > rank(l.before) ? 'gain' : 'lose', write: l.after === 'write' && rank(l.after) > rank(l.before),
  text: `${l.roleName} gives ${levelWords[l.after]} on ${toolNames[l.tool] ?? l.tool} instances added later, instead of ${levelWords[l.before]}`,
}))

export const peopleAffectedText = (n: number) => n === 1 ? '1 person affected' : `${n} people affected`
export const nobodyAffectedText = 'Nobody’s access changes now.'
const peopleHtml = (count: number, people: readonly PersonShape[]) => `<details${count <= 10 ? ' open' : ''}><summary>${count === 1 ? '1 person' : `${count} people`}</summary><ul class="effect-people">${people.map(p => `<li>${esc(p.displayName)} <span class="supporting">${esc(p.username)}</span></li>`).join('')}</ul></details>`
const lineHtml = (l: EffectLine) => `<li class="effect-${l.kind}">${l.kind === 'note' ? '' : `<strong>${l.kind}</strong> `}${esc(l.kind === 'note' ? l.text : l.text.replace(/^(gain|lose) /, ''))}</li>`
export const effectLinesHtml = (lines: readonly EffectLine[]) => `<ul class="effect-lines">${lines.length ? lines.map(lineHtml).join('') : '<li class="effect-note">No tool access changes</li>'}</ul>`

/** The people a change affects, one block per group with what changes for them, or one line saying nobody's access changes. `lines` holds each group's lines in order. */
export function effectSectionHtml(effect: Pick<AccessEffectShape, 'peopleAffected' | 'groups'>, lines: readonly EffectLine[][]): string {
  return `<section class="stack gap-2"><h3>${peopleAffectedText(effect.peopleAffected)}</h3>${effect.groups.length ? effect.groups.map((g, i) => `<div class="effect-group stack gap-1">${effectLinesHtml(lines[i]!)}${peopleHtml(g.count, g.people)}</div>`).join('') : `<p class="supporting">${nobodyAffectedText}</p>`}</section>`
}

// The confirmation names no roles, so groups the server keeps apart by role read as one when their lines are the same.
function mergedGroups(groups: readonly EffectGroup[], toolNames: Record<string, string>): { groups: EffectGroup[], lines: EffectLine[][] } {
  const merged = new Map<string, { group: EffectGroup, lines: EffectLine[] }>()
  for (const g of groups) {
    const lines = [...accountLines(g.account), ...roleLine(g.role), ...effectLines(g, toolNames)], key = JSON.stringify(lines), seen = merged.get(key)
    if (seen) seen.group = { ...seen.group, count: seen.group.count + g.count, people: [...seen.group.people, ...g.people].sort((a, b) => a.displayName.localeCompare(b.displayName)) }
    else merged.set(key, { group: g, lines })
  }
  return { groups: [...merged.values()].map(m => m.group), lines: [...merged.values()].map(m => m.lines) }
}

/** What an access change does, as the shared confirmation shows it: the people affected and what changes for them, then the levels for instances added later. */
const commandNames = (one: string, many: string, names: readonly string[], notes: Readonly<Record<string, string>>) => names.length
  ? `<details${names.length <= 10 ? ' open' : ''}><summary>${names.length === 1 ? one : `${names.length} ${many}`}</summary><ul class="effect-people">${names.map(n => `<li><code>${esc(n)}</code>${notes[n] ? ` <span class="supporting">${esc(notes[n]!)}</span>` : ''}</li>`).join('')}</ul></details>` : ''
const holdersText = ({ level, roles, later, count }: OperationEffectShape['holders'][number], rawApi: boolean, target: string) => {
  const held = `${level === 'read' ? 'Read only or Read/write' : 'Read/write'}${rawApi ? ' with raw API calls allowed' : ''}`, what = level === 'read' ? 'Reads' : 'Writes'
  return roles.length ? `${what}: ${held} is held by ${roles.length === 1 ? 'the role' : 'the roles'} ${roles.map(esc).join(', ')}, ${count === 1 ? '1 person' : `${count} people`}.`
    : later.length ? `${what}: no role holds ${held} on any ${target} now.`
      : `${what}: no role holds ${held} on this tool yet, so the change reaches people once a role gets it.`
}
const laterHoldersHtml = (later: OperationEffectShape['holders'][number]['later'], target: string) => later.length
  ? `<p class="supporting" data-later-holders="">It will also apply to ${target}s added later, through ${later.length === 1 ? 'the role' : 'the roles'} ${later.map(l => esc(l.role)).join(', ')}.</p>` : ''
const targetWord = (tool: string) => tool === 'ssh-axi' ? 'host' : 'instance'
const targetsHtml = (targets: OperationEffectShape['holders'][number]['targets'], target: string) => {
  const count = new Set(targets.flatMap(t => t.reaches.map(r => r.id))).size; if (!count) return ''
  return `<details${count <= 10 ? ' open' : ''}><summary>On ${count} ${target}${count === 1 ? '' : 's'}</summary><ul class="effect-people" data-holder-targets="">${targets.map(t => `<li>${esc(t.role)}: ${t.reaches.map(r => esc(r.name)).join(', ')}</li>`).join('')}</ul></details>`
}
/** The commands or Raw API routes a save opens or closes on a tool, which no instance level shows, the ones whose answer then needs the request, or why they could not be worked out, and the people who hold the level they need. */
export function operationEffectsHtml(operations: readonly OperationEffectShape[], toolNames: Record<string, string>): string {
  return operations.map(o => `<section class="stack gap-2" data-operation-effect="${esc(o.tool)}"><h3>${o.rawApi ? 'Raw API routes' : 'Commands'} on ${esc(toolNames[o.tool] ?? o.tool)}</h3>`
    + (o.unavailable ? `<p class="supporting" data-preview-unavailable="">${esc(o.unavailable)} Treat the change as one that can open any command.</p>` : '')
    + (o.rawApi ? commandNames('1 route opens', 'routes open', o.opened, o.notes) + commandNames('1 route closes', 'routes close', o.closed, o.notes)
      : commandNames('1 command becomes allowed', 'commands become allowed', o.opened, o.notes) + commandNames('1 command becomes refused', 'commands become refused', o.closed, o.notes))
    + commandNames('1 command depends on the request', 'commands depend on the request', o.depends, o.notes)
    + commandNames('1 command keeps its answer, and a setting it needs changes', 'commands keep their answer, and a setting they need changes', o.settingChanges ?? [], o.notes)
    + o.holders.map(h => `<p class="supporting" data-holders="${h.level}">${holdersText(h, !!o.rawApi, targetWord(o.tool))}</p>${targetsHtml(h.targets, targetWord(o.tool))}${h.people.length ? peopleHtml(h.count, h.people) : ''}${laterHoldersHtml(h.later, targetWord(o.tool))}`).join('') + '</section>').join('')
}
export function confirmationEffectHtml(effect: AccessEffectShape, toolNames: Record<string, string>): string {
  const later = laterInstanceLines(effect.laterInstances, toolNames), { groups, lines } = mergedGroups(effect.groups, toolNames), operations = effect.operations ?? []
  return (groups.length ? effectSectionHtml({ peopleAffected: effect.peopleAffected, groups }, lines) : operations.length ? '' : `<p class="supporting">${nobodyAffectedText}</p>`)
    + operationEffectsHtml(operations, toolNames)
    + (later.length ? `<section class="stack gap-2"><h3>Instances added later</h3>${effectLinesHtml(later)}</section>` : '')
}
