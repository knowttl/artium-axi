import { expect, test } from 'vitest'
import { accessMigrationAdapters } from '../../../test/fixtures/access-migration.js'
import { kubernetesHostedRoutes } from '../../shared/kubernetes.js'
import { proxmoxHostedRoutes } from '../../shared/proxmox-commands.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { createMgAdapter } from './mg.js'
import { createRestAdapter } from './rest.js'
import { classifiedDifferently, reviewedEffectSets, unresolvedCommandEffects, type EffectAdapter, type EffectManifest } from './reviewed-effects.js'
import { createSshAdapter } from './ssh.js'

const source = { getCredential: async () => ({}) } as never
const adapters = [...await accessMigrationAdapters(), createRestAdapter({} as never, {} as never, {}, source), createSshAdapter({} as never, '/tmp/unused.log')]
const manifests: Record<string, EffectManifest> = { ...toolManifests, 'proxmox-axi': { ...toolManifests['proxmox-axi'], hostedRoutes: proxmoxHostedRoutes }, 'kubernetes-axi': { ...toolManifests['kubernetes-axi'], hostedRoutes: kubernetesHostedRoutes } }
/** A fake adapter that classifies each listed command with the given effect and everything else as an unknown write. */
const fake = (name: string, effects: Record<string, 'read' | 'write'>, extra: Partial<EffectAdapter> = {}): EffectAdapter => ({
  name, sendsCallerData: [], argumentDependentCommands: [], classify: args => { const command = args.join(' '), effect = effects[command]; return effect ? { command, effect } : { command: 'unknown', effect: 'write' } }, ...extra,
})

test('every inventoried and hosted command has a reviewed effect that every adapter classifies the same way', () => {
  expect(adapters.map(a => a.name).sort()).toEqual(Object.keys(toolManifests).sort())
  expect(unresolvedCommandEffects(manifests, adapters)).toEqual([])
})

test('a command missing from the reviewed sets, or in both, fails the check', () => {
  const mg = { commands: [{ command: 'entra directory-role scoped-member show' }, { command: 'entra user list' }] }, { reads, writes } = reviewedEffectSets['mg-axi']!
  const missing = new Set(reads); missing.delete('entra directory-role scoped-member show')
  expect(unresolvedCommandEffects({ 'mg-axi': mg }, [], { 'mg-axi': { reads: missing, writes } })).toContain('mg-axi entra directory-role scoped-member show: no read or write effect and no per-call reason')
  expect(unresolvedCommandEffects({ 'mg-axi': mg }, [], { 'mg-axi': { reads, writes: new Set([...writes, 'entra user list']) } })).toContain('mg-axi entra user list: in both the reviewed read and write sets')
})

test('a per-call command that is also in a reviewed set fails the check', () => {
  const mg = { commands: [{ command: 'mail message export' }] }, { reads, writes } = reviewedEffectSets['mg-axi']!
  expect(unresolvedCommandEffects({ 'mg-axi': mg }, [], { 'mg-axi': { reads, writes: new Set([...writes, 'mail message export']) } })).toContain('mg-axi mail message export: decided per call and also in a reviewed set')
})

test('a write label in a tool reviewed as read only fails the check', () => {
  expect(unresolvedCommandEffects({ 'ldap-axi': { commands: [{ command: 'entry search' }, { command: 'entry modify', effect: 'write' }] } })).toEqual(['ldap-axi entry modify: labelled "write" in a tool reviewed as read only'])
})

test('an unknown or per-call label without a reason fails the check, and a stale reason fails too', () => {
  expect(unresolvedCommandEffects({ 'gh-axi': { commands: [{ command: 'pr list', effect: 'read' }, { command: 'pr merge', effect: 'write' }, { command: 'pr view', effect: 'conditional' }, { command: 'pr diff' }] } }))
    .toEqual(['gh-axi pr view: no read or write effect for label "conditional" and no per-call reason', 'gh-axi pr diff: no read or write effect and no per-call reason'])
  expect(unresolvedCommandEffects({ 'az-axi': { commands: [{ command: 'group list', effect: 'read' }] } })).toEqual(['az-axi api: reviewed but not inventoried'])
})

test('a reviewed entry for an unknown tool fails the check', () => {
  expect(unresolvedCommandEffects({}, [], { 'no-such-axi': { reads: new Set(['x']), writes: new Set() } })).toEqual(['no-such-axi: a reviewed entry names an unknown tool'])
  expect(unresolvedCommandEffects({}, [], {}, ['ado-axi'])).toEqual(expect.arrayContaining(['az-axi: a reviewed entry names an unknown tool', 'hybrid-axi: a reviewed entry names an unknown tool', 'ldap-axi: a reviewed entry names an unknown tool']))
})

test('a read that sends caller data needs a reviewed reason, and a reviewed caller-data read must still send caller data', () => {
  const hybrid = { commands: [{ command: 'quick-scan file', effect: 'read' }, { command: 'quick-scan url', effect: 'read' }] }, reads = { 'quick-scan file': 'read', 'quick-scan url': 'read' } as const
  expect(unresolvedCommandEffects({ 'hybrid-axi': hybrid }, [fake('hybrid-axi', reads, { sendsCallerData: ['quick-scan file', 'quick-scan url'] })])).toEqual([])
  expect(unresolvedCommandEffects({ 'hybrid-axi': hybrid }, [fake('hybrid-axi', reads, { sendsCallerData: ['quick-scan file'] })])).toEqual(['hybrid-axi quick-scan url: reviewed as a caller-data read but the adapter no longer sends caller data'])
  const relabelled = { commands: [{ command: 'quick-scan file', effect: 'write' }, { command: 'quick-scan url', effect: 'read' }] }
  expect(unresolvedCommandEffects({ 'hybrid-axi': relabelled })).toEqual(['hybrid-axi quick-scan file: reviewed as a caller-data read but labelled write'])
  expect(unresolvedCommandEffects({ 'tenable-axi': { commands: [{ command: 'scan list', effect: 'read' }] } }, [fake('tenable-axi', { 'scan list': 'read' }, { sendsCallerData: ['scan list'] })]))
    .toEqual(['tenable-axi scan list: labelled read but sends caller data, with no reviewed reason'])
})

test('a label the adapter classifies differently fails the check, unless the command depends on its arguments', () => {
  const gh = { commands: [{ command: 'pr list', effect: 'read' }, { command: 'pr merge', effect: 'write' }, { command: 'pr view', effect: 'read' }] }
  expect(unresolvedCommandEffects({ 'gh-axi': gh }, [fake('gh-axi', { 'pr list': 'write', 'pr merge': 'write' })])).toEqual(['gh-axi pr list: labelled read but classified write', 'gh-axi pr view: labelled read but classified write as unknown'])
  expect(unresolvedCommandEffects({ 'gh-axi': gh }, [fake('gh-axi', { 'pr list': 'write', 'pr merge': 'write', 'pr view': 'read' }, { argumentDependentCommands: ['pr list'] })])).toEqual([])
  expect(unresolvedCommandEffects({ 'gh-axi': gh }, [fake('gh-axi', {}, { classify: () => { throw new Error('bad') } })])).toContain('gh-axi pr list: labelled read but classified an error (bad)')
})

test('a reviewed difference that no longer differs, or is never compared, fails the check', () => {
  const kubernetes = { commands: [{ command: 'preview', effect: 'read' }] }, differs = { 'kubernetes-axi preview': 'A synthetic reviewed difference.' }
  const check = (adapter: ReturnType<typeof fake>) => unresolvedCommandEffects({ 'kubernetes-axi': kubernetes }, [adapter], undefined, undefined, differs)
  expect(check(fake('kubernetes-axi', { preview: 'write' }))).toEqual([])
  expect(check(fake('kubernetes-axi', { preview: 'read' }))).toEqual(['kubernetes-axi preview: reviewed as classified differently but classified as labelled'])
  expect(check(fake('kubernetes-axi', {}, { classify: () => { throw new Error('bad') } }))).toEqual(['kubernetes-axi preview: labelled read but classified an error (bad)'])
  expect(check(fake('kubernetes-axi', {}, { argumentDependentCommands: ['preview'] }))).toEqual(['kubernetes-axi preview: reviewed as classified differently but decided per call, so never compared'])
})

test('Kubernetes preview is classified as the read it is labelled, and no command is reviewed as classified differently', () => {
  expect(classifiedDifferently).toEqual({})
})

test('the Graph scoped role member show command is a read', () => {
  const mg = createMgAdapter(source, '/tmp/unused.log')
  expect(mg.classify(['entra', 'directory-role', 'scoped-member', 'show'])).toMatchObject({ command: 'entra directory-role scoped-member show', effect: 'read' })
})
