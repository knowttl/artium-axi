import { z } from 'zod'
import { userGrantPolicies } from './user-grants.js'

const pos = (max: number) => z.number().int().min(1).max(max), obj = z.strictObject, str = z.string
const grants = (re: RegExp) => z.record(str().min(1).max(128), z.array(str().regex(re)).max(32))
const opCode = /^OP-\d{3}$/, writeOpCode = /^OP-(013|015|016|019|020|021|022|023|024|027|028|030|037|038|040|070)$/, exportOpCode = /^CLI-(005|020)$/
const shodanGrants = userGrantPolicies['shodan-axi']!, opList = (policy: string) => { const ids = shodanGrants[policy]!.operations.map(o => o.id); return z.array(z.enum(ids as [string, ...string[]])).max(ids.length).refine(a => new Set(a).size === a.length).optional() }
export const shodanAllowedOperations = obj({ streams: opList('sessions'), scans: opList('scans'), writes: opList('writes'), exports: opList('exports') })
export const shodanScanPolicy = obj({ grants: grants(opCode), maxScanCredits: pos(1000000), maxRequests: pos(1000) })
export const shodanQueryPolicy = obj({ maxQueryCredits: pos(1000) })
export const shodanWritePolicy = obj({ grants: grants(writeOpCode), maxQueryCredits: pos(1000), maxRequests: pos(1000) })
export const shodanExportPolicy = obj({ grants: grants(exportOpCode), maxQueryCredits: pos(1000), maxRequests: pos(1000), maxRecords: pos(1000000), maxBytes: pos(1024 * 1024 * 1024), retentionSeconds: pos(86400) })
export const shodanScanInput = obj({
  scope: obj({ kind: z.literal('targets'), targets: str().min(1).max(4096), force: z.boolean().default(false) }),
  waitSeconds: z.number().int().min(0).max(3600), limit: pos(10000), maxBytes: pos(1024 * 1024), idleTimeout: pos(3600000),
  scanCreditBudget: pos(1000000), maxRequests: pos(1000), acceptUnknownCost: z.boolean().default(false),
})
export const shodanWriteCommands = ['alert create', 'alert remove', 'alert update', 'alert enable', 'alert disable', 'alert ignore', 'alert unignore',
  'alert notifier add', 'alert notifier remove', 'notifier create', 'notifier remove', 'notifier update', 'org add', 'org remove', 'alert clear', 'alert domain', 'alert import'] as const
const notFlag = (v: string) => !v.startsWith('-'), safeStr = () => str().min(1).max(4096).refine(notFlag)
export const shodanWriteInput = obj({
  command: z.enum(shodanWriteCommands), arguments: z.array(safeStr()).max(3).default([]),
  queryCreditBudget: pos(1000), maxRequests: pos(1000), expires: z.number().int().min(0).max(31536000).optional(),
  vulns: safeStr().optional(), silent: z.boolean().optional(), triggers: safeStr().optional(),
  importBody: z.base64().min(4).max(4 * Math.ceil(1024 * 1024 / 3)).refine(v => v.length / 4 * 3 - (v.endsWith('==') ? 2 : v.endsWith('=') ? 1 : 0) <= 1024 * 1024).optional(),
  allowOperations: z.array(z.enum(['OP-013', 'OP-019', 'OP-021', 'OP-023', 'OP-027'])).min(1).max(5).optional(),
  body: obj({ provider: str().min(1).max(256).optional(), description: str().max(4096).optional(),
    args: z.record(str().min(1).max(128), z.union([str().max(4096), z.number(), z.boolean()])).refine(a => Object.keys(a).length <= 32) }).optional(),
})
const exportBounds = { fields: z.array(str().regex(/^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/)).max(64).default([]), limit: pos(1000000), maxBytes: pos(1024 * 1024 * 1024), queryCreditBudget: pos(1000), maxRequests: pos(1000) }
export const shodanExportInput = z.discriminatedUnion('command', [
  obj({ command: z.literal('download'), query: str().min(1).max(4096), ...exportBounds }),
  obj({ command: z.literal('alert download'), alertId: str().regex(/^[A-Za-z0-9_-]{1,128}$/).optional(), ...exportBounds }),
])
export const shodanStreamPolicy = obj({ grants: grants(opCode), perUser: pos(100), perCredential: pos(100), total: pos(1000), sessionEvents: pos(100000), totalEvents: pos(1000000), sessionBytes: pos(100 * 1024 * 1024), totalBytes: pos(1024 * 1024 * 1024), retentionSeconds: pos(86400), leaseSeconds: pos(3600) })
export const shodanStreamBounds = obj({ events: pos(100000).optional(), bytes: pos(100 * 1024 * 1024).optional(), retentionSeconds: pos(86400).optional(), leaseSeconds: pos(3600).optional() }).default({})
export const shodanWorkerBounds = obj({ limit: pos(10000), maxBytes: pos(1024 * 1024), timeout: pos(3600000), idleTimeout: pos(3600000) })
export const shodanStreamSelector = obj({ flag: str().regex(/^--[a-z][a-z-]*$/).optional(), value: str().min(1).max(2048).optional() }).refine(v => (v.flag === undefined) === (v.value === undefined))
export const shodanStreamStart = obj({ operation: str().regex(/^OP-\d{3}$/), selector: shodanStreamSelector, bounds: shodanWorkerBounds, limits: shodanStreamBounds, acceptUnknownCost: z.literal(true) })
export const shodanStreamRead = obj({ continuation: str().min(1).max(256).optional(), limit: pos(1000).default(100), waitMs: z.number().int().min(0).max(30000).default(0) })
export const shodanStreamExtendPreview = obj({ seconds: pos(3600) })
export const shodanStreamConfirm = obj({ confirm: z.uuid() })
