import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { adminToolParamsSchema, adminUserParamsSchema, nativeSettingsSchemas } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import { userGrantPolicies } from '../../shared/user-grants.js'
import type { CredentialProfile } from '../adapters/credential-profile.js'
import { matchesClaim } from '../auth/role-claims.js'
import type { BrowserShell } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import { credentialEditor, editorProfile } from './credential-form.js'
import { getAdminReaders, parseParam, stmt } from './forms.js'
import { computeAdminOverview } from './overview.js'
import { providerCredentialProfile } from './providers.js'

const pemSecretFields = new Set(['privateKey', 'certificatePem'])

export interface ToolSchemaField {
  name: string
  label: string
  type: 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'object'
  required: boolean
  enum?: readonly unknown[]
  default?: unknown
  clearable?: boolean
  help: string
}

export interface ToolSchemaSecretField {
  name: string
  label: string
  type: 'string' | 'object'
  required: boolean
  ephemeral: boolean
  pem: boolean
  help: string
}

export interface ToolSchemaResponse {
  tool: ToolName
  fields: ToolSchemaField[]
  secretFields: ToolSchemaSecretField[]
  writePolicy: {
    capable: boolean
    supportedOperations: string[] | null
    supportsAllowDeletes: boolean
    supportsAllowSecurityAdministration: boolean
    unlocks: string
    blocked: string
  }
  userGrantPolicies: Record<string, {
    title: string
    description: string
    operations: readonly { id: string, label: string }[]
  }>
  rawApiModes: string[]
  nativeSettingsKeys: string[]
}

export function buildToolSchema(
  tool: ToolName,
  profile: CredentialProfile,
  readers: ReturnType<typeof getAdminReaders>,
): ToolSchemaResponse {
  const editor = credentialEditor(tool, profile, {}, false)
  const rawFields = new Map(profile.fields().map(f => [f.name, f]))
  const fields: ToolSchemaField[] = []
  const secretFields: ToolSchemaSecretField[] = []

  for (const control of editor.controls) {
    const raw = rawFields.get(control.name)
    const schema = raw?.schema ?? {}
    if (control.secret) {
      secretFields.push({
        name: control.name,
        label: control.label,
        type: (schema.type === 'object' || control.dataType === 'json') ? 'object' : 'string',
        required: Boolean(raw?.required),
        ephemeral: Boolean(control.ephemeral),
        pem: pemSecretFields.has(control.name),
        help: control.help,
      })
    } else {
      const fieldType = (
        schema.type === 'number'
        || schema.type === 'integer'
        || schema.type === 'boolean'
        || schema.type === 'array'
        || schema.type === 'object'
      ) ? schema.type : 'string'
      const enumValues = Array.isArray(schema.enum)
        ? (tool === 'gh-axi' && control.name === 'auth' ? schema.enum.filter((v: unknown) => v !== 'device') : schema.enum)
        : undefined
      fields.push({
        name: control.name,
        label: control.label,
        type: fieldType,
        required: Boolean(raw?.required),
        ...(enumValues ? { enum: enumValues } : {}),
        ...(Object.hasOwn(schema, 'default') ? { default: schema.default } : {}),
        ...(control.clearable ? { clearable: true } : {}),
        help: control.help,
      })
    }
  }

  if ((tool === 'az-axi' || tool === 'mg-axi') && !secretFields.some(f => f.name === 'certificatePem')) {
    secretFields.push({
      name: 'certificatePem',
      label: 'Combined certificate and private key (PEM)',
      type: 'string',
      required: false,
      ephemeral: false,
      pem: true,
      help: 'Combined PEM containing one certificate and its matching unencrypted private key. Derives privateKey and thumbprint automatically when auth is certificate.',
    })
  }

  const adminTool = readers.readTool(tool)
  const grants = userGrantPolicies[tool] ?? {}

  return {
    tool,
    fields,
    secretFields,
    writePolicy: {
      capable: adminTool.writeAccess.capable,
      supportedOperations: adminTool.writeAccess.supportedOperations,
      supportsAllowDeletes: tool === 'awx-axi' || tool === 'beyondtrust-axi',
      supportsAllowSecurityAdministration: tool === 'awx-axi',
      unlocks: adminTool.writeAccess.unlocks,
      blocked: adminTool.writeAccess.blocked,
    },
    userGrantPolicies: Object.fromEntries(
      Object.entries(grants).map(([name, policy]) => [name, {
        title: policy.title,
        description: policy.description,
        operations: policy.operations,
      }]),
    ),
    rawApiModes: [...adminTool.rawApi.modes],
    nativeSettingsKeys: Object.keys(nativeSettingsSchemas[tool].shape),
  }
}

export interface SsoProviderKindSchema {
  kind: 'entra' | 'oidc'
  fields: ToolSchemaField[]
  secretFields: ToolSchemaSecretField[]
}

export interface SsoProvidersSchemaResponse {
  providers: Record<'entra' | 'oidc', SsoProviderKindSchema>
}

export interface TokenSettingsResponse {
  mintingEnabled: boolean
  maxLifetimeMs: number
  ssoWindowMs: number
}

export interface RoleRuleMatchesResponse {
  ruleId: string
  providerId: string
  claim: string
  value: string
  roleId: string
  matches: { id: string, username: string, claimsAt: string }[]
}

export function buildSsoProviderKindSchema(kind: 'entra' | 'oidc'): SsoProviderKindSchema {
  const profile = providerCredentialProfile(kind)
  const editor = credentialEditor(undefined, profile, {}, false)
  const rawFields = new Map(profile.fields().map(f => [f.name, f]))
  const fields: ToolSchemaField[] = []
  const secretFields: ToolSchemaSecretField[] = []

  for (const control of editor.controls) {
    const raw = rawFields.get(control.name)
    const schema = raw?.schema ?? {}
    if (control.secret) {
      secretFields.push({
        name: control.name,
        label: control.label,
        type: (schema.type === 'object' || control.dataType === 'json') ? 'object' : 'string',
        required: Boolean(raw?.required),
        ephemeral: Boolean(control.ephemeral),
        pem: pemSecretFields.has(control.name),
        help: control.help,
      })
    } else {
      const fieldType = (
        schema.type === 'number'
        || schema.type === 'integer'
        || schema.type === 'boolean'
        || schema.type === 'array'
        || schema.type === 'object'
      ) ? schema.type : 'string'
      const enumValues = Array.isArray(schema.enum) ? schema.enum : undefined
      fields.push({
        name: control.name,
        label: control.label,
        type: fieldType,
        required: Boolean(raw?.required),
        ...(enumValues ? { enum: enumValues } : {}),
        ...(Object.hasOwn(schema, 'default') ? { default: schema.default } : {}),
        ...(control.clearable ? { clearable: true } : {}),
        help: control.help,
      })
    }
  }

  if (!secretFields.some(f => f.name === 'certificatePem')) {
    secretFields.push({
      name: 'certificatePem',
      label: 'Combined certificate and private key (PEM)',
      type: 'string',
      required: false,
      ephemeral: false,
      pem: true,
      help: 'Combined PEM containing one certificate and its matching unencrypted private key. Derives privateKey and thumbprint automatically when auth is certificate.',
    })
  }

  return { kind, fields, secretFields }
}

export function registerAdminParityApi(
  shell: BrowserShell,
  db: Database.Database,
  authorize: (request: FastifyRequest) => string,
  credentialProfiles: Partial<Record<ToolName, CredentialProfile>> = {},
): void {
  const { app } = shell
  app.get('/v1/admin/overview', async request => {
    authorize(request)
    return computeAdminOverview(db, getAdminReaders(app).listTools())
  })
  app.get('/v1/admin/tools/:tool/schema', async request => {
    authorize(request)
    const { tool } = parseParam(adminToolParamsSchema, { tool: (request.params as { tool?: unknown }).tool })
    const profile = editorProfile(tool, credentialProfiles[tool])
    return buildToolSchema(tool, profile, getAdminReaders(app))
  })
  app.get('/v1/admin/token-settings', async request => {
    authorize(request)
    const row = stmt(db, 'SELECT minting_enabled, max_lifetime_ms, sso_window_ms FROM delegation_settings WHERE id = 1').get() as { minting_enabled: number, max_lifetime_ms: number, sso_window_ms: number }
    return {
      mintingEnabled: Boolean(row.minting_enabled),
      maxLifetimeMs: row.max_lifetime_ms,
      ssoWindowMs: row.sso_window_ms,
    } satisfies TokenSettingsResponse
  })
  app.get('/v1/admin/sso/providers/schema', async request => {
    authorize(request)
    return {
      providers: {
        entra: buildSsoProviderKindSchema('entra'),
        oidc: buildSsoProviderKindSchema('oidc'),
      },
    } satisfies SsoProvidersSchemaResponse
  })
  app.get('/v1/admin/sso/role-rules/:id/matches', async request => {
    authorize(request)
    const { id } = parseParam(adminUserParamsSchema, request.params)
    const rule = stmt(db, 'SELECT id, provider_id AS providerId, claim, value, role_id AS roleId FROM role_rules WHERE id = ?').get(id) as { id: string, providerId: string, claim: string, value: string, roleId: string } | undefined
    if (!rule) throw new ArtiumError('NOT_FOUND')
    const provider = stmt(db, 'SELECT issuer FROM sso_providers WHERE id = ?').get(rule.providerId) as { issuer: string } | undefined
    if (!provider) throw new ArtiumError('NOT_FOUND')
    const rows = stmt(db, 'SELECT users.id, users.username, identities.claim_values, identities.claims_at FROM identities JOIN users ON users.id = identities.user_id WHERE identities.provider_id = ? AND identities.issuer = ? AND identities.claims_at IS NOT NULL AND users.disabled = 0 AND users.archived_at IS NULL ORDER BY users.username, users.id').all(rule.providerId, provider.issuer) as { id: string, username: string, claim_values: string, claims_at: number }[]
    const matches = rows
      .filter(row => matchesClaim(JSON.parse(row.claim_values), rule))
      .map(row => ({ id: row.id, username: row.username, claimsAt: new Date(row.claims_at).toISOString() }))
    return {
      ruleId: rule.id,
      providerId: rule.providerId,
      claim: rule.claim,
      value: rule.value,
      roleId: rule.roleId,
      matches,
    } satisfies RoleRuleMatchesResponse
  })
}
