import { z } from 'zod'
import { shodanAllowedOperations, shodanExportPolicy, shodanQueryPolicy, shodanScanPolicy, shodanStreamPolicy, shodanWritePolicy } from './shodan-stream.js'
import { kubernetesSessionKind, kubernetesSessionPolicy } from './kubernetes.js'
import { shodanWriteCommands } from './shodan-write.js'
import { userGrantPolicies, userGrantPolicyNameSchema } from './user-grants.js'
import { giteaWriteOperations } from './gitea-writes.js'
import { instanceNameSchema } from './instance.js'
import { keyVaultInputSchema, keyVaultSchema } from './key-vault.js'
import { byteLength, delegationScopeSchema, errorCodeEnum, healthSchema, runRequestSchema, sha256Schema, toolSchema, transferIdSchema, transferLimits, transferOwnerIdSchema, transferSaveOutcomeSchema, transferSelectionSchema } from './cli-api.js'
import ghInventory from '../../tools/inventories/gh-axi.json' with { type: 'json' }
import falconInventory from '../../tools/inventories/falcon-axi.json' with { type: 'json' }
import unifiInventory from '../../tools/inventories/unifi-axi.json' with { type: 'json' }
import proxmoxInventory from '../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import technitiumInventory from '../../tools/inventories/technitium-axi.json' with { type: 'json' }
import haInventory from '../../tools/inventories/ha-axi.json' with { type: 'json' }

export * from './cli-api.js'

const obj = z.strictObject, str = z.string, bool = z.boolean, int = () => z.number().int(), posInt = () => int().positive(), nonNegInt = () => int().nonnegative(), accountId = str().min(1)
const nullStr = str().nullable(), nullInt = int().nullable(), emptyInput = obj({}), revInput = obj({ expectedRevision: posInt() }), revokedSchema = obj({ revoked: z.literal(true) })
const uniqueArr = <T extends z.ZodTypeAny>(item: T) => z.array(item).refine(a => new Set(a).size === a.length), revMeta = { revision: posInt(), updatedAt: nullInt, updatedBy: accountId.nullable() }
const adminRoute = <M extends string, P extends string, I, R, A extends string | null>(method: M, path: P, input: I, response: R, auditEvent: A) => ({ method, path, input, response, authorization: 'administrator-and-recent-auth' as const, auditEvent })
const plainRoute = <M extends string, P extends string, I, R>(method: M, path: P, input: I, response: R) => ({ method, path, input, response })
const auditRoute = <M extends string, P extends string, I, R, A extends string | null>(method: M, path: P, input: I, response: R, auditEvent: A) => ({ method, path, input, response, auditEvent })
const writesObj = <T extends z.ZodTypeAny>(operations: T, allowDeletes?: boolean) => obj({ allowWrites: bool(), ...(allowDeletes ? { allowDeletes: bool().optional() } : {}), operations })
const writesSchema = (ops: readonly [string, ...string[]], min = 1) => obj({ writes: writesObj(z.array(z.enum(ops)).min(min).max(ops.length)).optional() })

export const transferAuditSchema = obj({
  transfer_id: transferIdSchema, session_family_id: transferOwnerIdSchema, transfer_operation: z.enum(transferSelectionSchema.options.map(o => o.shape.operation.value)), artifact_type: z.enum(['bin', 'dropped-files', 'memory', 'email', 'original', 'attachment', 'zip', 'mime', 'content', 'yaml']), artifact_selector: str().min(1).max(513),
  requested_target_digest: sha256Schema, archive_bytes: nonNegInt().max(transferLimits.artifactBytes).nullable(), archive_sha256: sha256Schema.nullable(), native_audit_id: z.uuid().nullable(), native_journal_result: z.enum(['SUCCESS', 'FAILED', 'NOT_SENT', 'OUTCOME_UNKNOWN']).nullable(), client_save_outcome: transferSaveOutcomeSchema,
}).refine(f => (f.archive_bytes === null) === (f.archive_sha256 === null)).refine(f => f.transfer_operation.startsWith('mail.') ? sha256Schema.safeParse(f.artifact_selector).success && f.artifact_type === (f.transfer_operation === 'mail.message.export' ? 'mime' : 'attachment') : transferSelectionSchema.safeParse({ operation: f.transfer_operation, type: f.artifact_type, selector: f.artifact_selector }).success)

export const passwordSchema = str().min(1).refine(v => byteLength(v) <= 512, 'Expected at most 512 UTF-8 bytes'), passwordChangeSchema = obj({ newPassword: str(), currentPassword: str().optional() })
export const loginSchema = obj({ username: str(), password: str() }), refreshSchema = obj({ refreshToken: str().min(1) }), reauthSchema = obj({ password: str() })
export const createDelegationSchema = obj({ label: str().trim().min(1).max(100), readOnly: bool(), reusable: bool(), expiresAt: posInt(), scope: delegationScopeSchema.extend({ tools: z.array(delegationScopeSchema.shape.tools.element.extend({ instances: z.array(instanceNameSchema).min(1).max(20).optional() })).min(1).max(36) }) })
export const delegatedExchangeSchema = obj({ token: str().regex(/^artd_[A-Za-z0-9_-]{43}$/) })

export const adminUserSchema = obj({ id: accountId, username: str(), displayName: str(), source: z.enum(['local', 'sso']), enabled: bool(), administrator: bool(), breakGlass: bool(), mustChange: bool(), failedAttempts: nonNegInt(), lockedUntil: nullInt, ...revMeta, roleIds: z.array(accountId), roleGrants: z.array(obj({ roleId: accountId, origin: str().min(1) })), archivedAt: nullInt })
const adminPageQuerySchema = obj({ cursor: accountId.optional(), limit: z.coerce.number().int().min(1).max(100).default(50) })
export const adminUsersQuerySchema = adminPageQuerySchema.extend({ q: str().min(1).max(256).optional(), source: z.enum(['local', 'sso']).optional(), status: z.enum(['enabled', 'disabled']).optional(), role: accountId.optional() })
export const adminUsersResponseSchema = obj({ users: z.array(adminUserSchema), nextCursor: accountId.nullable(), totalCount: nonNegInt() })
export const adminUserDetailSchema = adminUserSchema.extend({ directRoleIds: z.array(accountId), effectiveTools: z.array(obj({ name: toolSchema, enabled: bool(), roleIds: z.array(accountId) })) })
export const adminUserCreateSchema = obj({ username: str().min(1), displayName: str().min(1), temporaryPassword: str(), administrator: bool(), roleIds: uniqueArr(accountId) })
export const adminUserPatchSchema = obj({ displayName: str().min(1).optional(), enabled: bool().optional(), administrator: bool().optional(), breakGlass: bool().optional(), expectedRevision: posInt() }).refine(i => i.displayName !== undefined || i.enabled !== undefined || i.administrator !== undefined || i.breakGlass !== undefined)
export const adminUserUnlockSchema = obj({}), adminUserResetSchema = obj({ temporaryPassword: str() }), adminUserParamsSchema = obj({ id: accountId })
export const userSessionsSchema = obj({ sessions: z.array(obj({ id: accountId, kind: z.enum(['browser', 'cli']), createdAt: int(), lastSeenAt: nullInt, expiresAt: int(), current: bool() })) }), sessionParamsSchema = obj({ id: accountId, sessionId: accountId })
export const accountSessionRoutes = { list: plainRoute('GET', '/v1/account/sessions', emptyInput, userSessionsSchema), revoke: plainRoute('POST', '/v1/account/sessions/:sessionId/revoke', emptyInput, revokedSchema), revokeAll: plainRoute('POST', '/v1/account/sessions/revoke', emptyInput, revokedSchema) } as const
export const adminUserRoutes = {
  sessions: adminRoute('GET', '/v1/admin/users/:id/sessions', emptyInput, userSessionsSchema, null), revokeSession: adminRoute('POST', '/v1/admin/users/:id/sessions/:sessionId/revoke', emptyInput, revokedSchema, 'revoke-user-session'),
  revokeSessions: adminRoute('POST', '/v1/admin/users/:id/sessions/revoke', emptyInput, revokedSchema, 'revoke-user-sessions'), archive: adminRoute('POST', '/v1/admin/users/:id/archive', revInput, adminUserSchema, 'archive-user'),
  list: adminRoute('GET', '/v1/admin/users', adminUsersQuerySchema, adminUsersResponseSchema, null), get: adminRoute('GET', '/v1/admin/users/:id', emptyInput, adminUserDetailSchema, null),
  create: adminRoute('POST', '/v1/admin/users', adminUserCreateSchema, adminUserSchema, 'create-user'), patch: adminRoute('PATCH', '/v1/admin/users/:id', adminUserPatchSchema, adminUserSchema, 'update-user'),
  unlock: adminRoute('POST', '/v1/admin/users/:id/unlock', adminUserUnlockSchema, adminUserSchema, 'unlock-user'), reset: adminRoute('POST', '/v1/admin/users/:id/password-reset', adminUserResetSchema, adminUserSchema, 'reset-user-password'),
  roles: adminRoute('PUT', '/v1/admin/users/:id/roles', obj({ roleIds: uniqueArr(accountId), expectedRevision: posInt() }), adminUserSchema, 'assign-user-roles'),
} as const

const auditCursorSchema = str().max(50).regex(/^\d{1,16}:\d{1,16}:\d{1,16}$/).refine(v => { const [c, t, id] = v.split(':').map(Number) as [number, number, number]; return [c, t, id].every(Number.isSafeInteger) && c > 0 && id > 0 && id <= c && t <= 8_640_000_000_000_000 }), auditStr = str().min(1).max(100).optional()
const auditFiltersSchema = obj({ delegationId: auditStr, requestId: auditStr, failed: z.enum(['0', '1']).optional(), user: str().min(1).max(256).optional(), tool: toolSchema.optional(), instance: instanceNameSchema.optional(), event: auditStr, outcome: auditStr, from: z.iso.datetime().optional(), to: z.iso.datetime().optional(), errorCode: auditStr })
const orderedAuditRange = (i: { from?: string, to?: string }) => !i.from || !i.to || Date.parse(i.from) <= Date.parse(i.to)
export const adminAuditQuerySchema = auditFiltersSchema.extend({ cursor: auditCursorSchema.optional(), limit: z.coerce.number().int().min(1).max(100).default(50) }).refine(orderedAuditRange)
export const adminAuditExportRoute = adminRoute('GET', '/v1/admin/audit/export', auditFiltersSchema.extend({ format: z.enum(['csv', 'jsonl']) }).refine(orderedAuditRange), str(), null)
export const adminAuditRecordSchema = obj({ id: posInt(), occurred_at: int(), event: str(), user_id: nullStr, delegation_id: nullStr, tool: toolSchema.nullable(), arguments: nullStr, request_id: str(), exit_code: nullInt, duration_ms: nullInt, stdout_bytes: nullInt, stderr_bytes: nullInt, client_address: nullStr, outcome: str(), action: nullStr, target_id: nullStr, cutoff: nullInt, deleted_count: nullInt, checked_at: nullInt, credential_revision: nullInt, error_code: nullStr, authentication_method: nullStr, provider_id: nullStr, subject: nullStr, transfer_id: transferIdSchema.nullable(), session_family_id: nullStr, transfer_operation: nullStr, artifact_type: nullStr, artifact_selector: nullStr, requested_target_digest: sha256Schema.nullable(), archive_bytes: nullInt, archive_sha256: sha256Schema.nullable(), native_audit_id: nullStr, native_journal_result: nullStr, client_save_outcome: transferSaveOutcomeSchema.nullable(), credential_id: nullStr, instance: nullStr })
export const adminAuditRoute = adminRoute('GET', '/v1/admin/audit', adminAuditQuerySchema, obj({ records: z.array(adminAuditRecordSchema).max(100), nextCursor: auditCursorSchema.nullable() }), null)

export const falconRtrSettingsSchema = obj({ enabled: bool(), commands: z.array(z.enum(['cat', 'cd', 'csrutil', 'env', 'eventlog', 'filehash', 'getsid', 'ifconfig', 'ipconfig', 'ls', 'mount', 'netstat', 'ps', 'reg query', 'users'])).optional() })
export const ghWriteOperations = ghInventory.commands.filter(r => r.effect === 'write').map(r => r.command), falconWriteOperations = falconInventory.commands.filter(r => r.effect === 'write').map(r => r.command)
export const unifiWriteOperations = unifiInventory.writeOperations, proxmoxWriteOperations = proxmoxInventory.writeOperations, technitiumWriteOperations = technitiumInventory.writeOperations, haWriteOperations = haInventory.writeOperations
const opRegex = /^[a-z][A-Za-z0-9_.-]{0,255}$/
const shodanCataloguePolicy = { streams: 'sessions', scans: 'scans', writes: 'writes', exports: 'exports' } as const
const shodanWriteGrantCodes: ReadonlySet<string> = new Set(Object.values(shodanWriteCommands).flatMap(c => c.grants))
const inShodanCatalogues = (list: z.infer<typeof shodanAllowedOperations>) => Object.entries(shodanCataloguePolicy).every(([category, policy]) => (list[category as keyof typeof shodanCataloguePolicy] ?? []).every(op =>
  userGrantPolicies['shodan-axi']![policy]!.operations.some(o => o.id === op) || (category === 'writes' && shodanWriteGrantCodes.has(op))))
export const nativeSettingsSchemas = {
  'ssh-axi': obj({ allowWrites: bool().optional() }), 'gitea-axi': writesSchema(giteaWriteOperations as [string, ...string[]]), 'kubernetes-axi': obj({ allowWrites: bool().optional(), collectionDelete: bool().optional(), acquireCredential: bool().optional(), sessions: kubernetesSessionPolicy.optional(), allowedSessionKinds: uniqueArr(kubernetesSessionKind).optional() }),
  'unifi-axi': writesSchema(unifiWriteOperations as [string, ...string[]]), 'gh-axi': writesSchema(ghWriteOperations as [string, ...string[]]), 'ha-axi': writesSchema(haWriteOperations as [string, ...string[]]),
  'proxmox-axi': obj({ writes: obj({ operations: z.array(z.enum(proxmoxWriteOperations)).max(proxmoxWriteOperations.length) }).optional(), hostWrites: writesObj(z.array(z.enum(proxmoxWriteOperations)).max(proxmoxWriteOperations.length)).optional() }),
  'beyondtrust-axi': obj({ writes: writesObj(z.array(str().regex(opRegex)), true).optional() }), 'checkpoint-axi': obj({ writes: writesObj(z.array(str().regex(opRegex)).min(1).max(126)).optional() }),
  'hybrid-axi': obj({ writes: writesObj(z.array(str())).optional() }), 'tenable-axi': obj({ writes: writesObj(z.array(str().regex(/^[A-Za-z0-9][A-Za-z0-9_-]*$/)).min(1).max(64)).optional() }),
  'awx-axi': obj({ allowWrites: bool().optional(), allowDeletes: bool().optional(), allowSecurityAdministration: bool().optional(), allowConfigurationWrites: bool().optional() }), 'ldap-axi': obj({}), 'rest-axi': obj({}), 'ado-axi': obj({ allowWrites: bool().optional() }),
  'technitium-axi': obj({ writes: writesObj(z.array(z.enum(technitiumWriteOperations)).max(technitiumWriteOperations.length)).optional(), hostWrites: writesObj(z.array(z.enum(technitiumWriteOperations)).max(technitiumWriteOperations.length)).optional() }),
  'shodan-axi': obj({ sessions: shodanStreamPolicy.optional(), scans: shodanScanPolicy.optional(), writes: shodanWritePolicy.optional(), exports: shodanExportPolicy.optional(), queries: shodanQueryPolicy.optional(), allowedOperations: shodanAllowedOperations.refine(inShodanCatalogues, 'Choose operations from each category\'s catalogue.').optional() }),
  'mg-axi': obj({ enabledPacks: z.array(z.enum(['entra', 'security', 'mail'])).min(1).max(3).refine(p => p.includes('entra') && new Set(p).size === p.length).optional(), preview: bool().optional(), writes: writesObj(z.array(str().min(1).max(256)).min(1).max(64)).optional() }),
  'falcon-axi': obj({ allowWrites: bool().optional(), rtr: falconRtrSettingsSchema.optional(), writes: writesObj(z.array(z.enum(falconWriteOperations)).min(1).max(falconWriteOperations.length)).optional() }),
  'vectra-axi': obj({ writes: writesObj(z.array(str().min(1).refine(v => v.trim().length > 0)).min(1)).optional() }),
  'az-axi': obj({ subscriptions: z.array(str().min(1)).optional(), managementGroup: str().min(1).optional(), workspaces: z.record(str().min(1), z.uuid()).optional(), description: str().optional(), allowWrites: bool().optional(), tlsDestinations: obj({ storageAccounts: z.array(str().regex(/^[a-z0-9]{3,24}$/)).optional(), keyVaults: z.array(str().regex(/^[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]$/).refine(n => !n.includes('--'))).optional(), registries: z.array(str().regex(/^[a-zA-Z0-9]{5,50}$/)).optional() }).optional() }),
} as const

export function tenableWriteSettings(settings: Record<string, unknown>): Record<string, unknown> {
  const writes = settings.writes as { operations?: string[] } | undefined; if (!writes?.operations?.includes('raw-write')) return settings
  const operations = writes.operations.filter(op => op !== 'raw-write'); if (operations.length) return { ...settings, writes: { ...writes, operations } }
  const { writes: _, ...rest } = settings; return rest
}
const writePolicyMode: Partial<Record<z.infer<typeof toolSchema>, 'writes' | 'hostWrites' | 'none' | 'falcon'>> = { 'gitea-axi': 'writes', 'unifi-axi': 'writes', 'ha-axi': 'writes', 'gh-axi': 'writes', 'mg-axi': 'writes', 'vectra-axi': 'writes', 'tenable-axi': 'writes', 'hybrid-axi': 'writes', 'checkpoint-axi': 'writes', 'beyondtrust-axi': 'writes', 'proxmox-axi': 'hostWrites', 'technitium-axi': 'hostWrites', 'ldap-axi': 'none', 'rest-axi': 'none', 'falcon-axi': 'falcon' }
export function toolAllowsWrites(tool: z.infer<typeof toolSchema>, settings: Record<string, unknown>): boolean {
  if (!settings || typeof settings !== 'object') return false
  if (tool === 'tenable-axi') settings = tenableWriteSettings(settings)
  const mode = writePolicyMode[tool]
  if (mode === 'none') return false
  if (mode === 'writes' || mode === 'hostWrites') return (settings[mode] as { allowWrites?: unknown } | undefined)?.allowWrites === true
  return mode === 'falcon' && settings.writes !== undefined ? (settings.writes as { allowWrites?: unknown }).allowWrites === true : settings.allowWrites === true
}
/** Falcon commands that the adapter always lets through outside the write allow-list, so they never count as a named change. */
export const falconOpenOperations: readonly string[] = ['raw write', 'identity graphql']
export const checkpointEventActionOperation = /^event\.action\.[a-z][A-Za-z0-9_-]{0,127}$/
export function toolWriteAllowList(tool: z.infer<typeof toolSchema>, settings: Record<string, unknown>): readonly string[] | null {
  if (tool === 'tenable-axi') settings = tenableWriteSettings(settings)
  const mode = writePolicyMode[tool], key = mode === 'writes' || mode === 'hostWrites' ? mode : mode === 'falcon' && settings.writes !== undefined ? 'writes' : undefined
  if (!key) return null
  const operations = (settings[key] as { operations?: unknown } | undefined)?.operations
  return Array.isArray(operations) ? operations.filter((o): o is string => typeof o === 'string') : []
}

export const toolWriteStateSchema = obj({ capable: bool(), enabled: bool(), reason: nullStr, supportedOperations: z.array(str()).nullable(), allowedOperations: z.array(str()), unlocks: str(), blocked: str() })
export const writeAccessInputSchema = obj({ allowDeletes: bool().optional(), allowSecurityAdministration: bool().optional(), enabled: bool(), operations: uniqueArr(str().min(1).max(256)).refine(a => a.length <= Math.max(126, giteaWriteOperations.length)).optional(), expectedRevision: posInt() })
export const rawApiModeSchema = z.enum(['off', 'read', 'read-writes'])
const rawApiRoutePatterns = z.array(str().min(1).max(256)).max(50)
export const rawApiRoutesSchema = obj({ get: rawApiRoutePatterns, write: rawApiRoutePatterns }), toolRawApiSchema = obj({ mode: rawApiModeSchema, modes: z.array(rawApiModeSchema), writes: bool(), openWrites: bool(), routes: rawApiRoutesSchema })
export const adminToolSchema = obj({ name: toolSchema, enabled: bool(), version: str(), writeAccess: toolWriteStateSchema, rawApi: toolRawApiSchema, readOnly: bool().default(true), restrictCommands: bool().default(true), commandsUnrestricted: bool().default(false), showSecrets: bool().default(false), nativeSettings: z.record(str(), z.unknown()), ...revMeta, health: healthSchema })
export const adminCredentialSchema = obj({ tool: toolSchema, configured: bool(), metadata: z.record(str(), z.unknown()), revision: nonNegInt(), updatedAt: nullInt, updatedBy: accountId.nullable(), normalizations: z.array(obj({ field: str(), reason: str() })).optional() })
export const adminToolParamsSchema = obj({ tool: toolSchema }), adminInstanceParamsSchema = adminToolParamsSchema.extend({ name: instanceNameSchema })
export const adminInstanceSchema = obj({ id: str(), tool: toolSchema, name: instanceNameSchema, description: str().max(500), enabled: bool(), readOnly: bool(), configured: bool(), metadata: z.record(str(), z.unknown()), ...revMeta, health: healthSchema, normalizations: adminCredentialSchema.shape.normalizations })
export const certificateDetailsSchema = obj({ subject: str(), issuer: str(), subjectAlternativeNames: str(), validFrom: str(), expiresAt: str(), fingerprint: str(), matchesHostname: bool(), expired: bool(), notYetValid: bool(), weakKey: bool(), keyType: str(), keyBits: z.number().nullable(), signatureAlgorithm: str(), selfSigned: bool(), ca: bool() })
export const certificateInspectionSchema = obj({ inspectionId: str(), credentialRevision: int(), hostname: str(), endpoint: str(), chain: z.array(certificateDetailsSchema), anchor: certificateDetailsSchema, warnings: z.array(str()), reason: str(), verificationError: nullStr, previousFingerprints: z.array(str()), trustMode: z.enum(['ca', 'pin']).nullable(), rotation: bool(), pinRequired: bool(), nameChange: obj({ certificateName: nullStr, connectAddress: str(), refusalReason: nullStr }).nullable() })
export const trustedCredentialCertificateSchema = obj({ id: str(), endpoint: str(), certificate: certificateDetailsSchema, leaf: certificateDetailsSchema.nullable(), leafFingerprint: nullStr, mode: z.enum(['ca', 'pin']), createdAt: int() })
export const adminCertificateRoutes = {
  list: plainRoute('GET', '/v1/admin/tools/:tool/certificates', emptyInput, obj({ certificates: z.array(trustedCredentialCertificateSchema) })), inspect: plainRoute('POST', '/v1/admin/tools/:tool/certificates/inspect', obj({ endpointIndex: nonNegInt().default(0) }), certificateInspectionSchema),
  trust: plainRoute('POST', '/v1/admin/tools/:tool/certificates/trust', obj({ inspectionId: str(), mode: z.enum(['ca', 'pin']).default('ca'), confirmedFingerprint: str(), fillFields: bool().default(false), replace: bool().default(false) }), obj({ trusted: z.literal(true) })),
  useName: plainRoute('POST', '/v1/admin/tools/:tool/certificates/use-name', obj({ inspectionId: str() }), obj({ updated: z.literal(true) })), remove: plainRoute('DELETE', '/v1/admin/tools/:tool/certificates', obj({ id: str() }), obj({ removed: z.literal(true) })),
} as const
const githubConnectionInput = obj({ connectionId: z.uuid() }), originInput = obj({ origin: str(), expectedRevision: nonNegInt(), expectedToolRevision: posInt(), instance: instanceNameSchema.optional(), expectedId: str().optional() })
export const githubDeviceRoutes = {
  start: plainRoute('POST', '/v1/admin/tools/gh-axi/device', originInput, obj({ connectionId: z.uuid(), userCode: str(), verificationUri: z.url(), expiresAt: int(), interval: posInt() })),
  poll: plainRoute('POST', '/v1/admin/tools/gh-axi/device/poll', githubConnectionInput, z.union([obj({ status: z.literal('pending'), interval: posInt() }), obj({ status: z.literal('connected'), credential: z.union([adminCredentialSchema, adminInstanceSchema]) })])),
  cancel: plainRoute('POST', '/v1/admin/tools/gh-axi/device/cancel', githubConnectionInput, obj({ status: z.literal('cancelled') })),
} as const
export const adminToolRoutes = {
  get: adminRoute('GET', '/v1/admin/tools/:tool', emptyInput, adminToolSchema, null), writeAccess: adminRoute('PATCH', '/v1/admin/tools/:tool/write-access', writeAccessInputSchema, adminToolSchema, 'tool-write-access'),
  userGrants: adminRoute('PUT', '/v1/admin/tools/:tool/user-grants', obj({ policy: userGrantPolicyNameSchema, userId: str().min(1).max(128), operations: z.array(str().min(1).max(32)).max(32), expectedRevision: posInt() }), adminToolSchema, 'update-tool-user-grants'),
  rawApi: adminRoute('PATCH', '/v1/admin/tools/:tool/raw-api', obj({ mode: rawApiModeSchema, expectedRevision: posInt() }), adminToolSchema, null), rawApiRoutes: adminRoute('PUT', '/v1/admin/tools/:tool/raw-api/routes', rawApiRoutesSchema.extend({ expectedRevision: posInt() }), adminToolSchema, 'set-tool-raw-api-routes'),
  restrictCommands: adminRoute('PATCH', '/v1/admin/tools/:tool/restrict-commands', obj({ restrict: bool(), expectedRevision: posInt() }), adminToolSchema, null),
  showSecrets: adminRoute('PATCH', '/v1/admin/tools/:tool/show-secrets', obj({ show: bool(), expectedRevision: posInt() }), adminToolSchema, null),
  list: adminRoute('GET', '/v1/admin/tools', emptyInput, obj({ tools: z.array(adminToolSchema) }), null), patch: adminRoute('PATCH', '/v1/admin/tools/:tool', obj({ enabled: bool().optional(), nativeSettings: z.record(str(), z.unknown()).optional(), expectedRevision: posInt() }).refine(i => i.enabled !== undefined || i.nativeSettings !== undefined), adminToolSchema, 'update-tool'),
  credential: adminRoute('GET', '/v1/admin/tools/:tool/credential', emptyInput, adminCredentialSchema, null), saveOrigin: adminRoute('PUT', '/v1/admin/tools/awx-axi/origin', originInput, z.union([adminCredentialSchema, adminInstanceSchema]), 'save-awx-origin'),
  replace: adminRoute('PUT', '/v1/admin/tools/:tool/credential', obj({ value: z.unknown(), expectedRevision: nonNegInt(), expectedToolRevision: posInt() }), adminCredentialSchema, 'replace-credential'), save: adminRoute('PATCH', '/v1/admin/tools/:tool/credential', obj({ value: z.record(str(), z.unknown()), expectedRevision: nonNegInt(), expectedToolRevision: posInt() }), adminCredentialSchema, 'replace-credential'),
  test: adminRoute('POST', '/v1/admin/tools/:tool/test', emptyInput, healthSchema, 'credential-test'),
} as const
const instanceBase = '/v1/admin/tools/:tool/instances', instanceRevisions = { expectedId: str(), expectedRevision: posInt() }
export const adminInstanceRoutes = {
  list: plainRoute('GET', instanceBase, emptyInput, obj({ instances: z.array(adminInstanceSchema) })), create: auditRoute('POST', instanceBase, obj({ name: instanceNameSchema, description: str().max(500).default(''), value: z.record(str(), z.unknown()), expectedToolRevision: posInt() }), adminInstanceSchema, 'create-instance'),
  get: plainRoute('GET', `${instanceBase}/:name`, emptyInput, adminInstanceSchema), update: plainRoute('PATCH', `${instanceBase}/:name`, obj({ ...instanceRevisions, enabled: bool().optional(), readOnly: bool().optional(), description: str().max(500).optional() }).refine(i => i.enabled !== undefined || i.readOnly !== undefined || i.description !== undefined), adminInstanceSchema),
  remove: auditRoute('DELETE', `${instanceBase}/:name`, obj(instanceRevisions), obj({ removed: z.literal(true) }), 'delete-instance'), replace: auditRoute('PUT', `${instanceBase}/:name/credential`, obj({ ...instanceRevisions, value: z.unknown(), expectedToolRevision: posInt() }), adminInstanceSchema, 'replace-credential'),
  save: auditRoute('PATCH', `${instanceBase}/:name/credential`, obj({ ...instanceRevisions, value: z.record(str(), z.unknown()), expectedToolRevision: posInt() }), adminInstanceSchema, 'replace-credential'), test: plainRoute('POST', `${instanceBase}/:name/test`, emptyInput, healthSchema),
  certificates: Object.fromEntries(Object.entries(adminCertificateRoutes).map(([n, r]) => [n, { ...r, path: r.path.replace('/:tool/', '/:tool/instances/:name/') }])) as typeof adminCertificateRoutes,
} as const
export const oidcIssuerSchema = z.url().refine(v => { const u = new URL(v); return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash })
const providerSettings = { name: str().trim().min(1).max(256) }, entraSettings = obj({ ...providerSettings, kind: z.literal('entra').default('entra'), tenantId: z.uuid() }), oidcSettings = obj({ ...providerSettings, kind: z.literal('oidc'), issuer: oidcIssuerSchema })
const providerFields = { id: accountId, name: str(), issuer: str(), enabled: bool(), revision: posInt(), updatedAt: z.number().nullable(), updatedBy: accountId.nullable() }
export const adminProviderSchema = z.discriminatedUnion('kind', [obj({ ...providerFields, kind: z.literal('entra'), tenantId: z.uuid() }), obj({ ...providerFields, kind: z.literal('oidc') })]), adminProviderCredentialSchema = adminCredentialSchema.omit({ tool: true })
export const adminKeyVaultRoutes = {
  list: auditRoute('GET', '/v1/admin/key-vaults', emptyInput, obj({ vaults: z.array(keyVaultSchema) }), null), save: auditRoute('PUT', '/v1/admin/key-vaults', keyVaultInputSchema.extend({ name: instanceNameSchema, expectedRevision: nonNegInt() }), obj({ status: z.enum(['created', 'updated', 'unchanged']), vault: keyVaultSchema }), 'save-key-vault'),
  remove: auditRoute('DELETE', '/v1/admin/key-vaults/:name', revInput, obj({ removed: z.literal(true) }), 'delete-key-vault'), check: auditRoute('POST', '/v1/admin/key-vaults/:name/check', emptyInput, obj({ status: z.literal('ok') }), 'check-key-vault'),
} as const
export const adminProviderRoutes = {
  list: auditRoute('GET', '/v1/admin/sso/providers', emptyInput, obj({ providers: z.array(adminProviderSchema) }), null), create: auditRoute('POST', '/v1/admin/sso/providers', z.union([entraSettings, oidcSettings]), adminProviderSchema, 'create-provider'),
  patch: auditRoute('PATCH', '/v1/admin/sso/providers/:id', z.union([entraSettings.extend({ expectedRevision: posInt() }), oidcSettings.extend({ expectedRevision: posInt() })]), adminProviderSchema, 'update-provider'), credential: auditRoute('GET', '/v1/admin/sso/providers/:id/credential', emptyInput, adminProviderCredentialSchema, null),
  save: auditRoute('PATCH', '/v1/admin/sso/providers/:id/credential', obj({ value: z.record(str(), z.unknown()), expectedRevision: nonNegInt(), expectedProviderRevision: posInt() }), adminProviderCredentialSchema, 'replace-provider-credential'), activation: auditRoute('PATCH', '/v1/admin/sso/providers/:id/activation', obj({ enabled: bool(), expectedRevision: posInt() }), adminProviderSchema, 'update-local-policy'),
} as const
const roleRuleSettingsSchema = obj({ providerId: accountId, claim: str().min(1).max(256), value: str().trim().min(1).max(256), roleId: accountId })
export const adminRoleRuleSchema = roleRuleSettingsSchema.extend({ id: accountId, revision: posInt(), updatedAt: z.number().nullable(), updatedBy: accountId.nullable() })
export const adminRoleRuleRoutes = {
  list: auditRoute('GET', '/v1/admin/sso/role-rules', obj({ providerId: accountId }), obj({ rules: z.array(adminRoleRuleSchema) }), null), create: auditRoute('POST', '/v1/admin/sso/role-rules', roleRuleSettingsSchema, adminRoleRuleSchema, 'create-role-rule'),
  patch: auditRoute('PATCH', '/v1/admin/sso/role-rules/:id', roleRuleSettingsSchema.extend({ expectedRevision: posInt() }), adminRoleRuleSchema, 'update-role-rule'), delete: auditRoute('DELETE', '/v1/admin/sso/role-rules/:id', revInput, obj({ id: accountId, deleted: z.literal(true) }), 'delete-role-rule'),
} as const
const invitationLifetimeSchema = int().min(1).max(30).default(7)
export const adminInvitationSchema = obj({ id: accountId, providerId: accountId, expectedUsername: str(), displayName: str(), userId: accountId.nullable(), roleIds: z.array(accountId), createdAt: int(), createdBy: accountId, expiresAt: int(), claimedAt: nullInt, revokedAt: nullInt, status: z.enum(['pending', 'expired', 'claimed', 'revoked']), revision: posInt() })
const invitationLinkSchema = obj({ invitation: adminInvitationSchema, claimPath: str().min(1) })
export const adminInvitationRoutes = {
  list: auditRoute('GET', '/v1/admin/sso/invitations', adminPageQuerySchema, obj({ invitations: z.array(adminInvitationSchema), nextCursor: accountId.nullable() }), null), create: auditRoute('POST', '/v1/admin/sso/invitations', obj({ providerId: accountId, expectedUsername: str().trim().min(1).max(256), displayName: str().trim().min(1).max(256), userId: accountId.optional(), roleIds: uniqueArr(accountId).refine(a => a.length <= 100), expiresInDays: invitationLifetimeSchema }), invitationLinkSchema, 'invite-create'),
  resend: auditRoute('POST', '/v1/admin/sso/invitations/:id/resend', obj({ expectedRevision: posInt(), expiresInDays: invitationLifetimeSchema }), invitationLinkSchema, 'invite-resend'), revoke: auditRoute('POST', '/v1/admin/sso/invitations/:id/revoke', revInput, adminInvitationSchema, 'invite-revoke'),
} as const
export const adminRoleSchema = obj({ id: accountId, name: str().min(1), tools: z.array(toolSchema), instanceGrants: z.array(obj({ tool: toolSchema, instances: z.array(instanceNameSchema) })), rawApiTools: z.array(toolSchema), writeTools: z.array(toolSchema), ...revMeta }), adminRolesResponseSchema = obj({ roles: z.array(adminRoleSchema), nextCursor: accountId.nullable() })
const toggleRev = obj({ enabled: bool(), expectedRevision: posInt() })
export const adminRoleRoutes = {
  list: adminRoute('GET', '/v1/admin/roles', adminPageQuerySchema, adminRolesResponseSchema, null), get: adminRoute('GET', '/v1/admin/roles/:id', emptyInput, adminRoleSchema, null), members: adminRoute('GET', '/v1/admin/roles/:id/members', adminPageQuerySchema, adminUsersResponseSchema, null),
  delete: adminRoute('DELETE', '/v1/admin/roles/:id', revInput, obj({ id: accountId, deleted: z.literal(true) }), 'delete-role'), create: adminRoute('POST', '/v1/admin/roles', obj({ name: str().min(1) }), adminRoleSchema, 'create-role'), patch: adminRoute('PATCH', '/v1/admin/roles/:id', obj({ name: str().min(1), expectedRevision: posInt() }), adminRoleSchema, 'rename-role'),
  tools: adminRoute('PUT', '/v1/admin/roles/:id/tools', obj({ tools: uniqueArr(toolSchema), expectedRevision: posInt() }), adminRoleSchema, 'replace-role-tools'), instances: adminRoute('PUT', '/v1/admin/roles/:id/tools/:tool/instances', obj({ scope: z.enum(['all', 'selected']), instances: uniqueArr(instanceNameSchema).default([]), expectedRevision: posInt() }).refine(i => i.scope === 'all' || i.instances.length > 0), adminRoleSchema, 'replace-role-tool-instances'),
  rawApi: adminRoute('PUT', '/v1/admin/roles/:id/tools/:tool/raw-api', toggleRev, adminRoleSchema, null), writes: adminRoute('PUT', '/v1/admin/roles/:id/tools/:tool/writes', toggleRev, adminRoleSchema, null),
} as const
export const adminRoleToolParamsSchema = adminUserParamsSchema.extend({ tool: toolSchema })

export const accessLevels = ['none', 'read', 'write'] as const
export const roleToolAccessSchema = obj({ laterLevel: z.enum(accessLevels), rawApi: bool(), instances: z.record(accountId, z.enum(['read', 'write'])) })
/** A role's whole access. Instances are keyed by credential id and hosts by SSH host id. A missing instance or host means No access, and a host entry means Read/write. */
export const roleAccessSchema = obj({ tools: z.partialRecord(toolSchema.exclude(['ssh-axi']), roleToolAccessSchema), sshHosts: z.record(accountId, obj({ sudo: bool() })) })
const roleAccessVersionSchema = obj({ revision: posInt(), actor: accountId.nullable(), savedAt: int(), access: roleAccessSchema })
export const effectiveAccessTargetSchema = obj({ tool: toolSchema, targetId: accountId, targetName: str(), access: z.record(str(), z.unknown()) })
const accessDeciderSchema = z.enum(['role', 'instance-lock', 'tool-limit', 'instance-off', 'tool-off', 'no-role', 'person-disabled', 'no-sudo-account', 'no-ordinary-account', 'trial-paused'])
export const accessCheckKinds = ['read', 'change', 'raw-read', 'raw-change'] as const, sshAccessCheckKinds = ['list', 'connect', 'command', 'sudo-command'] as const
/** The four answers of "Check a call" (proposal section 2.2). `decidedBy` is set where the gate that answers names it. */
export const accessCheckAnswerSchema = z.discriminatedUnion('answer', [
  obj({ answer: z.literal('denied'), title: z.literal('Denied'), decidedBy: accessDeciderSchema.optional(), reason: obj({ code: errorCodeEnum, message: str(), next: str() }) }),
  obj({ answer: z.literal('allowed'), title: z.literal('Allowed'), decidedBy: z.literal('role'), command: str().optional(), effect: z.enum(['read', 'write']).optional(), route: str().nullable().optional(), note: str().optional() }),
  obj({ answer: z.literal('allowed-for-listed-actions'), title: z.literal('Allowed for listed actions'), decidedBy: z.literal('tool-limit'), safetyLimits: str() }),
  obj({ answer: z.literal('allowed-for-listed-routes'), title: z.literal('Allowed for listed routes'), decidedBy: z.literal('tool-limit'), safetyLimits: str(), routes: z.array(str()) }),
  obj({ answer: z.literal('depends-on-the-request'), title: z.literal('Depends on the request'), dependsOn: str().min(1) }),
])
const rawMethods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'] as const
/** A kind of call, the exact command with its input, or a raw method and path. Nothing is run. */
export const accessCheckCallSchema = z.union([obj({ kind: z.enum([...accessCheckKinds, ...sshAccessCheckKinds]) }), runRequestSchema.omit({ instance: true }), obj({ method: z.enum(rawMethods), path: str().min(1).max(4096) })])
export const adminAccessCheckRoute = adminRoute('POST', '/v1/admin/access-check', obj({ userId: accountId, tool: toolSchema, target: accountId, call: accessCheckCallSchema }), obj({
  accessModel: z.enum(['shadow', 'trial', 'trial-paused', 'final']), answeredBy: z.enum(['old-model', 'role-model']), result: accessCheckAnswerSchema, roleGives: accessCheckAnswerSchema.optional(),
}), null)
const accessModelSchema = z.enum(['shadow', 'trial', 'trial-paused', 'final']), accessMoveSchema = z.enum(['trial', 'pause', 'resume', 'finish'])
const moveInput = obj({ accessFingerprint: str().regex(/^[A-Za-z0-9_-]{43}$/) })
const moveChangeSchema = obj({ tool: toolSchema, target: accountId.nullable(), targetName: nullStr, call: str(), detail: str() })
/** What a move between access models would do (proposal section 7.3). `effect` lists who loses access on going back, and who gets it back on resuming. */
export const accessMovePreviewSchema = obj({
  move: accessMoveSchema, from: accessModelSchema, to: accessModelSchema, allowed: bool(), blockers: z.array(obj({ code: z.enum(['decisions', 'gains', 'backup-directory', 'backup-unavailable', 'copy']), message: str() })),
  report: obj({ fingerprint: str(), summary: obj({ gains: nonNegInt(), losses: nonNegInt(), later: nonNegInt(), chosen: nonNegInt() }) }).nullable(),
  effect: obj({ direction: z.enum(['lose', 'regain']), peopleAffected: nonNegInt(), people: z.array(obj({ id: accountId, username: str(), changes: z.array(moveChangeSchema) })) }),
  backupDirectory: nullStr, backupRequired: bool(), fingerprint: str(),
})
const accessBackupSchema = obj({ file: str(), manifest: str(), sha256: sha256Schema, bytes: posInt(), keyId: str(), accessModel: accessModelSchema })
const accessMoveResultSchema = obj({ accessModel: accessModelSchema, revision: posInt(), backup: accessBackupSchema.nullable(), copyChecked: bool(), startedOver: nonNegInt() })
export const accessMigrationStateSchema = obj({
  accessModel: accessModelSchema, revision: posInt(), backupDirectory: nullStr, backupDirectoryProblem: nullStr, held: z.enum(['trial', 'finish']).nullable(), moves: z.array(accessMoveSchema),
  restoreReview: obj({ mode: z.enum(['export', 'no-export']), startedAt: int() }).nullable(),
})
/** The access migration state machine. Each move has a preview twin, `POST <path>/preview/post`, that takes no input and answers with `accessMovePreviewSchema`. */
export const adminAccessMigrationRoutes = {
  state: adminRoute('GET', '/v1/admin/access-migration/state', emptyInput, accessMigrationStateSchema, null),
  backupDirectory: adminRoute('PUT', '/v1/admin/access-migration/backup-directory', obj({ directory: str().min(2).max(4096).nullable(), expectedRevision: posInt() }), accessMigrationStateSchema, 'set-access-backup-directory'),
  decision: adminRoute('PUT', '/v1/admin/access-migration/decisions', obj({ tool: z.enum(['kubernetes-axi', 'shodan-axi']), operation: str().min(1).max(64), choice: z.enum(['on', 'off']).nullable(), confirmName: str().max(64).optional() }), obj({ tool: z.enum(['kubernetes-axi', 'shodan-axi']), operation: str(), choice: z.enum(['on', 'off']).nullable() }), 'set-access-migration-decision'),
  trial: adminRoute('POST', '/v1/admin/access-migration/trial', moveInput, accessMoveResultSchema, 'access-trial-start'),
  pause: adminRoute('POST', '/v1/admin/access-migration/pause', moveInput, accessMoveResultSchema, 'access-trial-pause'),
  resume: adminRoute('POST', '/v1/admin/access-migration/resume', moveInput, accessMoveResultSchema, 'access-trial-resume'),
  finish: adminRoute('POST', '/v1/admin/access-migration/finish', moveInput, accessMoveResultSchema, 'access-trial-finish'),
} as const
const restoreLineSchema = obj({
  key: str(), kind: z.enum(['tool-on', 'target-on', 'target-unlocked', 'person-enabled', 'administrator', 'invitation-open', 'access', 'role-members']),
  reduction: z.enum(['turn-off-tool', 'turn-off-target', 'lock-target', 'disable-person', 'demote-administrator', 'revoke-invitation', 'remove-role']).nullable(), confirmName: str(), subject: str(),
  tool: toolSchema.nullable(), target: nullStr, call: nullStr, detail: nullStr, members: z.array(str()).optional(),
})
const restoreReviewSchema = obj({ open: bool(), mode: z.enum(['export', 'no-export']).nullable(), startedAt: nullInt, lines: z.array(restoreLineSchema) })
/** The restore review of proposal section 7.3. While it is open only administrators are let in. It closes when its last line is resolved, or by `close` when it started empty. */
export const adminAccessRestoreRoutes = {
  review: adminRoute('GET', '/v1/admin/access-restore/review', emptyInput, restoreReviewSchema, null),
  resolve: adminRoute('POST', '/v1/admin/access-restore/review/resolve', obj({ line: str().min(1).max(2000), action: z.enum(['reduce', 'accept', 'confirm']), confirmName: str().max(512).optional() }), restoreReviewSchema, 'resolve-access-restore-line'),
  close: adminRoute('POST', '/v1/admin/access-restore/review/close', emptyInput, restoreReviewSchema, 'close-access-restore-review'),
} as const
/** The role model's own routes. All but `effectiveAccess` are refused while `access_model` is `shadow`. */
export const adminRoleAccessRoutes = {
  access: adminRoute('PUT', '/v1/admin/roles/:id/access', obj({ access: roleAccessSchema, expectedRevision: posInt() }), obj({ roleId: accountId, revision: posInt(), version: posInt(), access: roleAccessSchema }), 'replace-role-access'),
  members: adminRoute('PUT', '/v1/admin/roles/:id/members', obj({ add: uniqueArr(accountId).refine(a => a.length <= 1000), remove: uniqueArr(accountId).refine(a => a.length <= 1000), expectedRevision: posInt() }).refine(i => i.add.length + i.remove.length > 0 && !i.add.some(id => i.remove.includes(id))), obj({ roleId: accountId, revision: posInt(), memberCount: nonNegInt() }), 'replace-role-members'),
  history: adminRoute('GET', '/v1/admin/roles/:id/history', obj({ beforeRevision: z.coerce.number().int().positive().optional(), limit: z.coerce.number().int().min(1).max(100).default(20) }), obj({ versions: z.array(roleAccessVersionSchema), nextBeforeRevision: posInt().nullable() }), null),
  personRole: adminRoute('PUT', '/v1/admin/users/:id/role', obj({ roleId: accountId.nullable(), expectedRevision: posInt() }), obj({ userId: accountId, roleId: accountId.nullable(), roleRuleId: accountId.nullable(), revision: posInt() }), 'set-user-role'),
  effectiveAccess: adminRoute('GET', '/v1/admin/users/:id/effective-access', emptyInput, obj({
    accessModel: z.enum(['shadow', 'trial', 'trial-paused', 'final']), answeredBy: z.literal('role-model'), enforcedBy: z.enum(['old-model', 'role-model']),
    role: obj({ id: accountId, name: str(), roleRuleId: accountId.nullable() }).nullable(), targets: z.array(effectiveAccessTargetSchema),
  }), null),
} as const
