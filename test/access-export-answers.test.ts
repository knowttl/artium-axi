import { rmSync } from 'node:fs'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { accessRecords } from './fixtures/access-records.js'
import { accessStore, type AccessStore } from './fixtures/access-store.js'
import { buildAccessExport } from '../src/server/access-migration/restore-review.js'
import type { InstanceTool } from '../src/server/store/role-access.js'

// The exported changes answer from the settings a run of each would get.

let s: AccessStore, db: Database.Database
beforeEach(() => { s = accessStore('artium-export-answers-'); db = s.db })
afterEach(() => { db.close(); rmSync(s.directory, { recursive: true, force: true }) })

/** p4 holds Read/write on one unlocked instance of the tool. Returns the calls the export lists for it with the settings stored. */
function exporter(tool: InstanceTool) {
  const records = accessRecords(db); records.instance('target', tool); records.role('holder'); records.give('holder', tool, { target: 'write' }); records.hold('p4', 'holder')
  return (native: Record<string, unknown>, restricted: boolean, call = 'change') => {
    db.prepare('UPDATE tools SET native_settings = ?, restrict_commands = ? WHERE name = ?').run(JSON.stringify(native), Number(restricted), tool)
    return buildAccessExport(db, {}).access.map(k => k.split('\0')).filter(k => k[0] === 'p4' && k[1] === tool && k[2] === 'target' && k[3] === call).map(k => k[4]!)
  }
}
const only = (operations: readonly string[]) => ({ writes: { allowWrites: true, operations }, hostWrites: { allowWrites: true, operations } })
const stored = (tool: InstanceTool, operations: readonly string[]) => tool === 'proxmox-axi' ? { writes: { operations }, hostWrites: only(operations).hostWrites } : tool === 'technitium-axi' ? only(operations) : { writes: only(operations).writes }

// The write operations that create, return, rotate or set a credential, or that return confidential data, with the command that runs each. Written out by hand from the commands of the pinned tools, so a change to Artium's own list shows here.
const protectedOperations: Partial<Record<InstanceTool, Readonly<Record<string, string>>>> = {
  'gitea-axi': { updateRepoSecret: 'secret set', updateOrgSecret: 'secret set' },
  'unifi-axi': { createVouchers: 'hotspot voucher create', createWifiBroadcast: 'wifi broadcast create', updateWifiBroadcast: 'wifi broadcast update' },
  'beyondtrust-axi': { 'scim.user.create': 'scim user create', 'scim.user.replace': 'scim user replace', 'scim.user.patch': 'scim user patch' },
  'vectra-axi': { 'qux.setting.syslog.set': 'setting syslog set', 'qux.setting.kafka.set': 'setting kafka set', 'rux.notification-destination.create': 'notification destination create', 'rux.notification-destination.edit': 'notification destination edit' },
  'technitium-axi': {
    'OP-003': 'user create-token', 'OP-004': 'user create-single-use-token', 'OP-008': 'user change-password',
    'OP-009': 'user 2fa init', 'OP-010': 'user 2fa enable', 'OP-011': 'user 2fa disable',
    'OP-022': 'zone create', 'OP-035': 'zone dnssec sign', 'OP-043': 'zone dnssec properties add-private-key',
    'OP-047': 'zone dnssec properties rollover-dns-key', 'OP-049': 'zone record add', 'OP-051': 'zone record update',
    'OP-076': 'app config set', 'OP-080': 'settings set', 'OP-085': 'settings restore',
    'OP-099': 'admin session create-token', 'OP-102': 'admin user create', 'OP-104': 'admin user set',
    'OP-115': 'admin sso set', 'OP-121': 'admin cluster primary join', 'OP-124': 'admin cluster primary update-secondary',
    'OP-127': 'admin cluster init-join', 'OP-142': 'admin ldap set', 'OP-143': 'admin ldap test',
  },
  'proxmox-axi': {
    'OP-DELETE-931ab3181e': 'delete /access/tfa/{userid}/{id}', 'OP-POST-daaf2db49a': 'create /access/tfa/{userid}', 'OP-PUT-c8c0c420be': 'set /access/tfa/{userid}/{id}',
    'OP-PUT-58526f2846': 'set /access/password', 'OP-POST-774b7e437e': 'create /access/users/{userid}/token/{tokenid}', 'OP-PUT-cda6ced4ac': 'set /access/users/{userid}/token/{tokenid}',
    'OP-POST-cc95340692': 'create /nodes/{node}/certificates/custom', 'OP-POST-45ae134aef': 'create /nodes/{node}/lxc/{vmid}/mtunnel', 'OP-POST-129daba473': 'create /nodes/{node}/lxc/{vmid}/termproxy',
    'OP-POST-660f98e613': 'create /nodes/{node}/lxc/{vmid}/vncproxy', 'OP-POST-9a334b54b5': 'transfer create /nodes/{node}/lxc/{vmid}/spiceproxy', 'OP-POST-cb6766cea8': 'create /nodes/{node}/qemu/{vmid}/mtunnel',
    'OP-POST-792d5f0b19': 'create /nodes/{node}/qemu/{vmid}/termproxy', 'OP-POST-7b3d9d8def': 'create /nodes/{node}/qemu/{vmid}/vncproxy', 'OP-POST-6807588e8e': 'transfer create /nodes/{node}/qemu/{vmid}/spiceproxy',
    'OP-POST-04add518d5': 'create /nodes/{node}/termproxy', 'OP-POST-9db93dca1d': 'create /nodes/{node}/vncshell', 'OP-POST-3764420a92': 'transfer create /nodes/{node}/spiceshell',
    'OP-PUT-224f55de4f': 'set /nodes/{node}/lxc/{vmid}/config', 'OP-PUT-41cd6542bd': 'set /nodes/{node}/qemu/{vmid}/config',
  },
}
/** One write operation of each tool that handles no credential. */
const ordinaryOperation: Partial<Record<InstanceTool, string>> = { 'gitea-axi': 'issueCreateIssue', 'unifi-axi': 'deleteNetwork', 'beyondtrust-axi': 'group.create', 'vectra-axi': 'qux.group.create', 'technitium-axi': 'OP-119', 'proxmox-axi': 'OP-POST-345014c6ff' }

describe('with "Restrict commands" off', () => {
  test.each(Object.keys(protectedOperations) as InstanceTool[])('%s lists a protected change only when the stored settings allow it', tool => {
    const kept = Object.keys(protectedOperations[tool]!).sort(), ordinary = ordinaryOperation[tool]!, changes = exporter(tool)
    const listedKept = (native: Record<string, unknown>) => { const listed = changes(native, false); expect(listed).toContain(ordinary); return listed.filter(op => kept.includes(op)).sort() }
    expect(listedKept({})).toEqual([]); expect(listedKept(stored(tool, [kept[0]!]))).toEqual([kept[0]]); expect(listedKept(stored(tool, kept))).toEqual(kept)
  })
})

describe.each([true, false])('Shodan with "Restrict commands" %s', restricted => {
  const calls = ['shodan-stream', 'shodan-scan', 'shodan-scan-with-stream', 'shodan-write', 'shodan-export']
  const allowedOperations = { streams: ['OP-046'], scans: ['OP-009'], writes: ['OP-013'], exports: ['CLI-005'] }
  const blocks = { sessions: { maxRequests: 1 }, scans: { maxRequests: 1 }, writes: { maxRequests: 1 }, exports: { maxRequests: 1 } }
  test.each([
    ['none', {}, [[], [], [], [], []]],
    ['sessions', { sessions: blocks.sessions }, [['OP-046'], [], [], [], []]],
    ['scans', { scans: blocks.scans }, [[], ['OP-009'], [], [], []]],
    ['sessions and scans', { sessions: blocks.sessions, scans: blocks.scans }, [['OP-046'], ['OP-009'], ['OP-009+OP-046'], [], []]],
    ['writes', { writes: blocks.writes }, [[], [], [], ['OP-013'], []]],
    ['exports', { exports: blocks.exports }, [[], [], [], [], ['CLI-005']]],
  ])('an operation is listed only where its settings block exists: %s', (_name, present, expected) => {
    const listed = exporter('shodan-axi'), known = new Set(Object.values(allowedOperations).flat().concat('OP-009+OP-046'))
    expect(calls.map(call => listed({ allowedOperations, ...present }, restricted, call).filter(d => known.has(d)))).toEqual(expected)
  })
})
