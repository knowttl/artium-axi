import { expect, test } from 'vitest'
import proxmox from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import technitium from '../../../tools/inventories/technitium-axi.json' with { type: 'json' }
import { shodanWriteCommands } from '../../shared/shodan-write.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { readEffectLabels, reviewedEffectSets, writeEffectLabels } from '../adapters/reviewed-effects.js'
import { credentialCommands, moreCredentialCommands, secretInputExceptions } from './credential-commands.js'

type Lists = { first: Partial<Record<string, readonly string[]>>; more: Partial<Record<string, Readonly<Record<string, string>>>>; exceptions: Partial<Record<string, Readonly<Record<string, string>>>> }
type Inventory = { [section in 'commands' | 'writeCommands' | 'workflows' | 'managedCommands' | 'streamCommands']?: readonly { command: string; effect?: string; privateResult?: boolean; sensitiveInputs?: readonly string[]; flags?: object }[] } & { writeContracts?: readonly { command: string; secrets: readonly string[] }[] }
/** Not every inventory marks its secret inputs, so a write named after a secret, or with an option that carries one, counts as marked too. */
const secretName = /(?<![a-z\d])(?:secret|password|token|2fa|tfa)s?(?![a-z\d])/i
const secretOption = /(?:passwords?|secrets?|tokens?|keys?|inputs|config|configuration)-(?:file|env)$|password$/i
const sections = ['commands', 'writeCommands', 'workflows', 'managedCommands', 'streamCommands'] as const

/** Every problem with the credential lists against the inventories, as "tool command: problem". */
function credentialListProblems(inventories: Readonly<Record<string, Inventory>>, { first, more, exceptions }: Lists): string[] {
  const problems: string[] = []
  const inventoried = (tool: string) => new Set(sections.flatMap(s => inventories[tool]?.[s] ?? []).map(r => r.command))
  const named = (tool: string, command: string) => first[tool]?.includes(command) || Object.hasOwn(more[tool] ?? {}, command)
  for (const [list, entries] of [['first', Object.entries(first).map(([t, cs]) => [t, cs ?? []] as const)], ['second', Object.entries(more).map(([t, r]) => [t, Object.keys(r ?? {})] as const)], ['exception', Object.entries(exceptions).map(([t, r]) => [t, Object.keys(r ?? {})] as const)]] as const)
    for (const [tool, commands] of entries) for (const command of commands) if (!inventoried(tool).has(command)) problems.push(`${tool} ${command}: in the ${list} list but not inventoried`)
  for (const [tool, commands] of Object.entries(more)) for (const command of Object.keys(commands ?? {})) if (first[tool]?.includes(command)) problems.push(`${tool} ${command}: in both credential lists`)
  for (const [tool, commands] of Object.entries(exceptions)) for (const command of Object.keys(commands ?? {})) if (named(tool, command)) problems.push(`${tool} ${command}: an exception and also in a credential list`)
  const writes = (tool: string, r: { command: string; effect?: string }) => writeEffectLabels.includes(r.effect ?? '') || !readEffectLabels.includes(r.effect ?? '') && reviewedEffectSets[tool]?.writes.has(r.command)
  const marked = (tool: string) => [
    ...sections.flatMap(s => inventories[tool]?.[s] ?? []).filter(r => r.privateResult || r.sensitiveInputs?.length || writes(tool, r) && (secretName.test(r.command) || Object.keys(r.flags ?? {}).some(f => secretOption.test(f)))).map(r => r.command),
    ...(inventories[tool]?.writeContracts ?? []).filter(c => c.secrets.length).map(c => c.command),
  ]
  for (const tool of Object.keys(inventories)) for (const command of new Set(marked(tool))) if (!named(tool, command) && !Object.hasOwn(exceptions[tool] ?? {}, command)) problems.push(`${tool} ${command}: has a private result or a secret input, option or name but is in no credential list or exception`)
  return problems
}

/** Shodan writes run through Artium's own binding, so its inventory keeps them outside the shared sections. */
const shodanWrites = Object.keys(shodanWriteCommands).map(command => ({ command, effect: 'write' }))
const inventories: Record<string, Inventory> = { ...toolManifests, 'shodan-axi': { ...toolManifests['shodan-axi'], writeCommands: shodanWrites }, 'proxmox-axi': proxmox, 'technitium-axi': technitium }
const lists: Lists = { first: credentialCommands, more: moreCredentialCommands, exceptions: secretInputExceptions }

test('every credential command is inventoried, and every command with a private result, secret input or secret name is listed or a reasoned exception', () => {
  expect(credentialListProblems(inventories, lists)).toEqual([])
})

/** The keys of an inventory that hold commands but that the check above does not read. */
const unreadCommandLists = (manifests: Readonly<Record<string, object>>) => Object.entries(manifests).flatMap(([tool, manifest]) => Object.entries(manifest)
  .filter(([key, rows]) => Array.isArray(rows) && rows.some(r => typeof r === 'object' && r !== null && 'command' in r) && !(sections as readonly string[]).includes(key) && key !== 'writeContracts').map(([key]) => `${tool} ${key}`))

test('no inventory keeps commands in a list the check does not read', () => {
  expect(unreadCommandLists({ ...toolManifests, 'proxmox-axi': proxmox, 'technitium-axi': technitium })).toEqual(['shodan-axi confirmedWrites'])
  expect(toolManifests['shodan-axi'].confirmedWrites.filter(w => w.kind === 'write' && !Object.hasOwn(shodanWriteCommands, w.command))).toEqual([])
})

test('a marked command missing from both lists, a stale entry and an overlap each fail the check', () => {
  const { 'set /access/password': _, ...proxmoxRest } = moreCredentialCommands['proxmox-axi']!
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'proxmox-axi': proxmoxRest } })).toEqual(['proxmox-axi set /access/password: has a private result or a secret input, option or name but is in no credential list or exception'])
  const { 'admin ldap set': __, ...technitiumRest } = moreCredentialCommands['technitium-axi']!
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'technitium-axi': technitiumRest } })).toEqual(['technitium-axi admin ldap set: has a private result or a secret input, option or name but is in no credential list or exception'])
  const { 'user 2fa disable': ___, ...withoutDisable } = moreCredentialCommands['technitium-axi']!
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'technitium-axi': withoutDisable, 'gitea-axi': {} } }).sort()).toEqual(['gitea-axi secret set', 'technitium-axi user 2fa disable'].map(c => `${c}: has a private result or a secret input, option or name but is in no credential list or exception`))
  const { 'user create': _4, 'notification-template edit': _5, ...awxRest } = moreCredentialCommands['awx-axi']!, { 'setting syslog set': _6, ...vectraRest } = moreCredentialCommands['vectra-axi']!
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'awx-axi': awxRest, 'vectra-axi': vectraRest } }).sort()).toEqual(['awx-axi notification-template edit', 'awx-axi user create', 'vectra-axi setting syslog set'].map(c => `${c}: has a private result or a secret input, option or name but is in no credential list or exception`))
  expect(credentialListProblems(inventories, { ...lists, exceptions: { ...secretInputExceptions, 'awx-axi': {}, 'gitea-axi': {} } }).sort()).toEqual(['awx-axi job launch', 'awx-axi template launch', 'awx-axi user token-revoke', 'gitea-axi secret delete'].map(c => `${c}: has a private result or a secret input, option or name but is in no credential list or exception`))
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'unifi-axi': { 'hotspot voucher mint': 'x' } } })).toEqual(['unifi-axi hotspot voucher mint: in the second list but not inventoried'])
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'awx-axi': { ...moreCredentialCommands['awx-axi'], 'user token-create': 'x' } } })).toEqual(['awx-axi user token-create: in both credential lists'])
  expect(credentialListProblems(inventories, { ...lists, exceptions: { ...secretInputExceptions, 'proxmox-axi': { ...secretInputExceptions['proxmox-axi'], 'set /access/password': 'x' } } })).toEqual(['proxmox-axi set /access/password: an exception and also in a credential list'])
})
