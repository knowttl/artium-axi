import { rmSync } from 'node:fs'
import type Database from 'better-sqlite3'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { accessRecords } from './fixtures/access-records.js'
import { accessStore, type AccessStore } from './fixtures/access-store.js'
import { buildAccessExport, openRestoreReview, restoreReview, type AccessExport } from '../src/server/access-migration/restore-review.js'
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
/** The ones above that only set a credential and never return one, which follow the vendor with "Restrict commands" off. */
const setOnlyOperations: Partial<Record<InstanceTool, readonly string[]>> = {
  'gitea-axi': ['updateRepoSecret', 'updateOrgSecret'], 'unifi-axi': ['createWifiBroadcast', 'updateWifiBroadcast'], 'beyondtrust-axi': ['scim.user.create', 'scim.user.replace', 'scim.user.patch'], 'vectra-axi': ['qux.setting.syslog.set', 'qux.setting.kafka.set'],
  'technitium-axi': ['OP-022', 'OP-035', 'OP-043', 'OP-047', 'OP-049', 'OP-051', 'OP-102', 'OP-115', 'OP-142'], 'proxmox-axi': ['OP-POST-cc95340692', 'OP-PUT-224f55de4f', 'OP-PUT-41cd6542bd'],
}
/** One write operation of each tool that handles no credential. */
const ordinaryOperation: Partial<Record<InstanceTool, string>> = { 'gitea-axi': 'issueCreateIssue', 'unifi-axi': 'deleteNetwork', 'beyondtrust-axi': 'group.create', 'vectra-axi': 'qux.group.create', 'technitium-axi': 'OP-119', 'proxmox-axi': 'OP-POST-345014c6ff' }

describe('with "Restrict commands" off', () => {
  test.each(Object.keys(protectedOperations) as InstanceTool[])('%s lists a protected change only when the stored settings allow it, except one that only sets a credential', tool => {
    const kept = Object.keys(protectedOperations[tool]!).sort(), ordinary = ordinaryOperation[tool]!, changes = exporter(tool)
    const listedKept = (native: Record<string, unknown>) => { const listed = changes(native, false); expect(listed).toContain(ordinary); return listed.filter(op => kept.includes(op)).sort() }
    const setOnly = setOnlyOperations[tool]!, first = kept.find(op => !setOnly.includes(op)) ?? kept[0]!
    expect(listedKept({})).toEqual([...setOnly].sort()); expect(listedKept(stored(tool, [first]))).toEqual([...new Set([...setOnly, first])].sort()); expect(listedKept(stored(tool, kept))).toEqual(kept)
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

// One operation of each tool that a run asks a second gate about, with the settings that shut the gate and open it. The allow-list names the operation in both.
const list = (...operations: string[]) => ({ allowWrites: true, operations })
const gated: [string, InstanceTool, string, Record<string, unknown>, Record<string, unknown>][] = [
  ['BeyondTrust Allow deletes', 'beyondtrust-axi', 'computer.delete', { writes: list('computer.delete') }, { writes: { ...list('computer.delete'), allowDeletes: true } }],
  ['the operation a BeyondTrust forced delete also needs', 'beyondtrust-axi', 'policy.delete.force', { writes: { ...list('policy.delete.force'), allowDeletes: true } }, { writes: { ...list('policy.delete.force', 'policy.delete'), allowDeletes: true } }],
  ['a Microsoft Graph pack', 'mg-axi', 'mail.rule.create', { enabledPacks: ['entra'], writes: list('mail.rule.create') }, { enabledPacks: ['entra', 'mail'], writes: list('mail.rule.create') }],
  ['the own list of Proxmox', 'proxmox-axi', 'OP-POST-345014c6ff', { hostWrites: list('OP-POST-345014c6ff') }, { hostWrites: list('OP-POST-345014c6ff'), writes: { operations: ['OP-POST-345014c6ff'] } }],
  ['the own list of Technitium', 'technitium-axi', 'OP-119', { hostWrites: list('OP-119') }, { hostWrites: list('OP-119'), writes: list('OP-119') }],
  ['the write switch of that list', 'technitium-axi', 'OP-119', { hostWrites: list('OP-119'), writes: { ...list('OP-119'), allowWrites: false } }, { hostWrites: list('OP-119'), writes: list('OP-119') }],
]
describe('a change behind a second gate', () => {
  test.each(gated)('is listed only while %s is on', (_name, tool, operation, shut, open) => {
    const changes = exporter(tool); expect(changes(shut, true)).not.toContain(operation); expect(changes(open, true)).toContain(operation)
  })

  test.each(gated)('going from Read only to Read/write while %s is off gives no line for it', (_name, tool, operation, shut, open) => {
    const changes = exporter(tool), review = (settings: Record<string, unknown>) => {
      changes(settings, true)
      db.prepare("UPDATE role_instance_levels SET level = 'read'").run(); const before = buildAccessExport(db, {})
      db.prepare("UPDATE role_instance_levels SET level = 'write'").run(); openRestoreReview(db, before)
      return restoreReview(db, {})!.lines.map(l => [l.kind, l.detail])
    }
    expect(review(shut)).not.toContainEqual(['access', operation]); expect(review(open)).toContainEqual(['access', operation])
  })

  // The export of an earlier release named the change whether or not the gate was on, so only the limits can show the gate opening.
  test.each(gated)('%s going on since the export has a limits line, also when the export names the change or has no limits', (_name, tool, operation, shut, open) => {
    const changes = exporter(tool); changes(shut, true); const exported = buildAccessExport(db, {}), key = ['p4', tool, 'target', 'change', operation].join('\0')
    changes(open, true)
    const kinds = (e: AccessExport) => { openRestoreReview(db, e); return restoreReview(db, {})!.lines.map(l => [l.kind, l.tool, l.detail]) }
    const earlier = { ...exported, access: [...exported.access, key] }, noLimits = { ...earlier, tools: earlier.tools.map(({ limits: _l, ...t }) => t) }
    expect(kinds(exported)).toEqual(expect.arrayContaining([['tool-limits', tool, null], ['access', tool, operation]]))
    for (const e of [earlier, noLimits]) expect(kinds(e)).toContainEqual(['tool-limits', tool, null])
  })
})
