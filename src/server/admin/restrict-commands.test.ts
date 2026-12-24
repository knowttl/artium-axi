import { describe, expect, test } from 'vitest'
import { toolSchema } from '../../shared/cli-api.js'
import { unrestrictedSettings } from '../policy/tool-settings.js'
import { limitsThatStillApply, permissionNames, restrictMatters } from './restrict-commands.js'

describe('what Restrict commands changes', () => {
  test('every setting it opens is named, including the ones outside a write operations list', () => {
    const opened = permissionNames(unrestrictedSettings('falcon-axi', {}))
    expect(opened).toContain('rtr.enabled')
    expect(opened.some(n => n.startsWith('rtr.commands '))).toBe(true)
    expect(permissionNames(unrestrictedSettings('mg-axi', {})).some(n => n.startsWith('enabledPacks '))).toBe(true)
    expect(permissionNames(unrestrictedSettings('proxmox-axi', {})).some(n => n.startsWith('hostWrites.operations '))).toBe(true)
    for (const tool of toolSchema.options.filter(t => t !== 'shodan-axi')) expect(restrictMatters(tool), tool).toBe(permissionNames(unrestrictedSettings(tool, {})).length > 0)
    // Shodan opens a category only once its settings object exists.
    expect(permissionNames(unrestrictedSettings('shodan-axi', {}))).toEqual([])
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
    expect(permissionNames({ queryCredits: 5, writes: { allowWrites: false, operations: [] } })).toEqual([])
  })
})
