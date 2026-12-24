import { describe, expect, test } from 'vitest'
import { toolSchema } from '../../shared/cli-api.js'
import { unrestrictedSettings } from '../policy/tool-settings.js'
import { toolWriteCatalogues } from '../policy/policy.js'
import { limitsThatStillApply, permissionNames, restrictMatters } from './restrict-commands.js'

describe('what Restrict commands changes', () => {
  test('every setting it opens is named, including the ones outside a write operations list', () => {
    const opened = permissionNames('falcon-axi', unrestrictedSettings('falcon-axi', {}))
    expect(opened).toContain('rtr.enabled')
    expect(opened.some(n => n.startsWith('rtr.commands '))).toBe(true)
    expect(permissionNames('mg-axi', unrestrictedSettings('mg-axi', {})).some(n => n.startsWith('enabledPacks '))).toBe(true)
    expect(permissionNames('proxmox-axi', unrestrictedSettings('proxmox-axi', {}))).toEqual(expect.arrayContaining(['hostWrites.allowWrites', ...toolWriteCatalogues['proxmox-axi']!]))
    for (const tool of toolSchema.options.filter(t => t !== 'shodan-axi')) expect(restrictMatters(tool), tool).toBe(permissionNames(tool, unrestrictedSettings(tool, {})).length > 0)
    // Shodan opens a category only once its settings object exists.
    expect(permissionNames('shodan-axi', unrestrictedSettings('shodan-axi', {}))).toEqual([])
    expect(restrictMatters('shodan-axi')).toBe(true)
  })

  test('a tool it changes nothing for, and Kubernetes, which keeps its limits, get no switch', () => {
    expect(restrictMatters('ldap-axi')).toBe(false)
    expect(restrictMatters('kubernetes-axi')).toBe(false)
  })

  test('operations the vendor-decided settings never open stay listed as kept, and budgets are not permissions', () => {
    expect(limitsThatStillApply('tenable-axi', { writes: { allowWrites: true, operations: ['raw-write'] } }).keptOperations).toContain('raw-write')
    expect(limitsThatStillApply('checkpoint-axi', { writes: { allowWrites: true, operations: ['event.action.synthetic'] } }).keptOperations).toContain('event.action.synthetic')
    expect(limitsThatStillApply('shodan-axi', {}).keptOperations).toEqual(['allowedOperations.writes OP-027', 'allowedOperations.writes OP-030'])
    // Streams have no settings object, so their stored list stays. Scans have one, so every scan opens.
    const shodan = limitsThatStillApply('shodan-axi', { scans: { grants: {}, maxScanCredits: 10, maxRequests: 10 }, allowedOperations: { streams: ['OP-046'], scans: ['OP-009'] } }).keptOperations
    expect(shodan).toContain('allowedOperations.streams OP-046')
    expect(shodan).not.toContain('allowedOperations.scans OP-009')
    expect(permissionNames('hybrid-axi', { queryCredits: 5, writes: { allowWrites: false, operations: [] } })).toEqual([])
  })

  test('a list or switch under a write or enabled switch that is off gives nothing, so turning the limits off names it as opened', () => {
    expect(permissionNames('hybrid-axi', { writes: { allowWrites: false, operations: ['submitUrl'] } })).toEqual([])
    expect(permissionNames('hybrid-axi', { writes: { allowWrites: true, operations: ['submitUrl'] } })).toEqual(['submitUrl', 'writes.allowWrites'])
    expect(permissionNames('falcon-axi', { rtr: { enabled: false, commands: ['ls'] } })).toEqual([])
    expect(permissionNames('awx-axi', { allowDeletes: true })).toEqual([])
    const op = toolWriteCatalogues['technitium-axi']![0]!
    expect(permissionNames('technitium-axi', { writes: { allowWrites: true, operations: [op] }, hostWrites: { allowWrites: false, operations: [op] } })).toEqual(['writes.allowWrites'])
    expect(permissionNames('technitium-axi', { writes: { allowWrites: true, operations: [op] }, hostWrites: { allowWrites: true, operations: [op] } })).toEqual(['hostWrites.allowWrites', op, 'writes.allowWrites'].sort())
    const pve = toolWriteCatalogues['proxmox-axi']![0]!
    expect(permissionNames('proxmox-axi', { writes: { operations: [] }, hostWrites: { allowWrites: true, operations: [pve] } })).toEqual(['hostWrites.allowWrites'])
    expect(permissionNames('proxmox-axi', { writes: { operations: [pve] }, hostWrites: { allowWrites: true, operations: [pve] } })).toEqual(['hostWrites.allowWrites', pve].sort())
  })

  test('operations every setting allows are not named, and per-person grants are not limits that still apply', () => {
    expect(permissionNames('falcon-axi', unrestrictedSettings('falcon-axi', {}))).not.toContain('raw write')
    expect(permissionNames('mg-axi', unrestrictedSettings('mg-axi', {}))).not.toContain('enabledPacks entra')
    expect(limitsThatStillApply('shodan-axi', { scans: { grants: { 'synthetic-person': ['OP-009'] }, maxScanCredits: 10, maxRequests: 10 } }).keptOperations.filter(o => o.includes('grants'))).toEqual([])
  })

  test('AWX\'s legacy configuration switch is never named, and the SSH write switch says what it allows', () => {
    expect(permissionNames('awx-axi', { allowWrites: true, allowConfigurationWrites: true })).toEqual(['allowWrites'])
    expect(permissionNames('ssh-axi', { allowWrites: true })).toEqual(['allowWrites (closing a delegated connection)'])
  })
})
