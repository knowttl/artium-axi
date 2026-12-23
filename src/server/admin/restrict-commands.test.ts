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
    for (const tool of toolSchema.options) expect(restrictMatters(tool), tool).toBe(permissionNames(unrestrictedSettings(tool, {})).length > 0)
  })

  test('a tool it changes nothing for, and Kubernetes, which keeps its limits, get no switch', () => {
    expect(restrictMatters('ldap-axi')).toBe(false)
    expect(restrictMatters('kubernetes-axi')).toBe(false)
  })

  test('operations the vendor-decided settings never open stay listed as kept, and budgets are not permissions', () => {
    expect(limitsThatStillApply('tenable-axi', { writes: { allowWrites: true, operations: ['raw-write'] } }).keptOperations).toContain('raw-write')
    expect(limitsThatStillApply('checkpoint-axi', { writes: { allowWrites: true, operations: ['event.action.synthetic'] } }).keptOperations).toContain('event.action.synthetic')
    expect(limitsThatStillApply('shodan-axi', {}).keptOperations).toEqual(['allowedOperations.writes OP-027', 'allowedOperations.writes OP-030'])
    expect(permissionNames({ queryCredits: 5, writes: { allowWrites: false, operations: [] } })).toEqual([])
  })
})
