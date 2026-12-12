import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { adminToolParamsSchema, nativeSettingsSchemas } from '../../shared/api.js'
import { userGrantPolicies } from '../../shared/user-grants.js'
import type { CredentialProfile } from '../adapters/credential-profile.js'
import type { BrowserShell } from '../shell.js'
import type { ToolName } from '../store/credential-store.js'
import { credentialEditor, editorProfile } from './credential-form.js'
import { getAdminReaders, parseParam } from './forms.js'
import { computeAdminOverview } from './overview.js'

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

function buildToolSchema(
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
}
