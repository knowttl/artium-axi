import { expect, test } from 'vitest'
import { toolManifests } from '../../shared/tool-manifests.js'
import { createHybridAdapter } from './hybrid.js'
import { createMgAdapter } from './mg.js'
import { mgReadCommands } from './reviewed-reads.js'
import { reviewedEffectSets, unresolvedCommandEffects } from './reviewed-effects.js'

const source = { getCredential: async () => ({}) } as never
const sendsCallerData = { 'hybrid-axi': createHybridAdapter(source, '/tmp/unused.log').sendsCallerData }

test('every inventoried command has a reviewed read or write effect, or a reviewed reason to decide it per call', () => {
  expect(unresolvedCommandEffects(toolManifests, sendsCallerData)).toEqual([])
})

test('a command missing from the reviewed sets, or in both, fails the check', () => {
  const mg = { commands: [{ command: 'entra directory-role scoped-member show' }, { command: 'entra user list' }] }, { reads, writes } = reviewedEffectSets['mg-axi']!
  const missing = new Set(reads); missing.delete('entra directory-role scoped-member show')
  expect(unresolvedCommandEffects({ 'mg-axi': mg }, {}, { 'mg-axi': { reads: missing, writes } })).toContain('mg-axi entra directory-role scoped-member show: no read or write effect and no per-call reason')
  expect(unresolvedCommandEffects({ 'mg-axi': mg }, {}, { 'mg-axi': { reads, writes: new Set([...writes, 'entra user list']) } })).toContain('mg-axi entra user list: in both the reviewed read and write sets')
})

test('an unknown or per-call label without a reason fails the check, and a stale reason fails too', () => {
  expect(unresolvedCommandEffects({ 'gh-axi': { commands: [{ command: 'pr list', effect: 'read' }, { command: 'pr merge', effect: 'write' }, { command: 'pr view', effect: 'conditional' }, { command: 'pr diff' }] } }))
    .toEqual(['gh-axi pr view: no read or write effect for label "conditional" and no per-call reason', 'gh-axi pr diff: no read or write effect and no per-call reason'])
  expect(unresolvedCommandEffects({ 'az-axi': { commands: [{ command: 'group list', effect: 'read' }] } })).toEqual(['az-axi api: reviewed but not inventoried'])
})

test('a read that sends caller data needs a reviewed reason', () => {
  expect(unresolvedCommandEffects({ 'hybrid-axi': { commands: [{ command: 'quick-scan file', effect: 'read' }, { command: 'quick-scan url', effect: 'read' }] } }, sendsCallerData)).toEqual([])
  expect(unresolvedCommandEffects({ 'tenable-axi': { commands: [{ command: 'scan list', effect: 'read' }] } }, { 'tenable-axi': ['scan list'] }))
    .toEqual(['tenable-axi scan list: labelled read but sends caller data, with no reviewed reason'])
})

test('the Graph scoped role member show command is a read', () => {
  const mg = createMgAdapter(source, '/tmp/unused.log')
  expect(mg.classify(['entra', 'directory-role', 'scoped-member', 'show'])).toMatchObject({ command: 'entra directory-role scoped-member show', effect: 'read' })
})
