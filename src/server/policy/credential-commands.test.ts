import { expect, test } from 'vitest'
import proxmox from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import technitium from '../../../tools/inventories/technitium-axi.json' with { type: 'json' }
import { toolManifests } from '../../shared/tool-manifests.js'
import { writeEffectLabels } from '../adapters/reviewed-effects.js'
import { credentialCommands, moreCredentialCommands, secretInputExceptions } from './credential-commands.js'

type Lists = { first: Partial<Record<string, readonly string[]>>; more: Partial<Record<string, Readonly<Record<string, string>>>>; exceptions: Partial<Record<string, Readonly<Record<string, string>>>> }
type Inventory = { [section in 'commands' | 'writeCommands' | 'workflows' | 'managedCommands' | 'streamCommands']?: readonly { command: string; effect?: string; privateResult?: boolean; sensitiveInputs?: readonly string[] }[] } & { writeContracts?: readonly { command: string; secrets: readonly string[] }[] }
/** Not every inventory marks its secret inputs, so a write named after a secret counts as marked too. */
const secretName = /\b(?:secret|password|token|2fa|tfa)\b/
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
  const marked = (tool: string) => [
    ...sections.flatMap(s => inventories[tool]?.[s] ?? []).filter(r => r.privateResult || r.sensitiveInputs?.length || writeEffectLabels.includes(r.effect ?? '') && secretName.test(r.command)).map(r => r.command),
    ...(inventories[tool]?.writeContracts ?? []).filter(c => c.secrets.length).map(c => c.command),
  ]
  for (const tool of Object.keys(inventories)) for (const command of new Set(marked(tool))) if (!named(tool, command) && !Object.hasOwn(exceptions[tool] ?? {}, command)) problems.push(`${tool} ${command}: has a private result, secret input or secret name but is in no credential list or exception`)
  return problems
}

const inventories: Record<string, Inventory> = { ...toolManifests, 'proxmox-axi': proxmox, 'technitium-axi': technitium }
const lists: Lists = { first: credentialCommands, more: moreCredentialCommands, exceptions: secretInputExceptions }

test('every credential command is inventoried, and every command with a private result, secret input or secret name is listed or a reasoned exception', () => {
  expect(credentialListProblems(inventories, lists)).toEqual([])
})

test('a marked command missing from both lists, a stale entry and an overlap each fail the check', () => {
  const { 'set /access/password': _, ...proxmoxRest } = moreCredentialCommands['proxmox-axi']!
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'proxmox-axi': proxmoxRest } })).toEqual(['proxmox-axi set /access/password: has a private result, secret input or secret name but is in no credential list or exception'])
  const { 'admin ldap set': __, ...technitiumRest } = moreCredentialCommands['technitium-axi']!
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'technitium-axi': technitiumRest } })).toEqual(['technitium-axi admin ldap set: has a private result, secret input or secret name but is in no credential list or exception'])
  const { 'user 2fa disable': ___, ...withoutDisable } = moreCredentialCommands['technitium-axi']!
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'technitium-axi': withoutDisable, 'gitea-axi': {} } }).sort()).toEqual(['gitea-axi secret set', 'technitium-axi user 2fa disable'].map(c => `${c}: has a private result, secret input or secret name but is in no credential list or exception`))
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'unifi-axi': { 'hotspot voucher mint': 'x' } } })).toEqual(['unifi-axi hotspot voucher mint: in the second list but not inventoried'])
  expect(credentialListProblems(inventories, { ...lists, more: { ...moreCredentialCommands, 'awx-axi': { 'user token-create': 'x' } } })).toEqual(['awx-axi user token-create: in both credential lists'])
  expect(credentialListProblems(inventories, { ...lists, exceptions: { ...secretInputExceptions, 'proxmox-axi': { ...secretInputExceptions['proxmox-axi'], 'set /access/password': 'x' } } })).toEqual(['proxmox-axi set /access/password: an exception and also in a credential list'])
})
