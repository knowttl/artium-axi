import { readFileSync } from 'node:fs'
import { isAbsolute } from 'node:path'
import { Ajv, type ValidateFunction } from 'ajv'
import { Ajv2020 } from 'ajv/dist/2020.js'
import addFormats, { type FormatName } from 'ajv-formats'
import { z } from 'zod'
import { structuredCredentialFields } from '../../shared/credential-fields.js'
import { ArtiumError } from '../../shared/errors.js'
import { toolCredentialSchemaPaths } from '../config.js'
import { callShowsSecrets } from '../policy/call-settings.js'
import type { ToolName } from '../store/credential-store.js'
import type { SecretSource } from '../store/secret-source.js'
import type { RunnerInput } from '../runner/input.js'
import type { Adapter, PreparedCall } from './types.js'
import { nativeSettingsSchemas, toolAllowsWrites, falconRtrSettingsSchema, falconWriteOperations, haWriteOperations, proxmoxWriteOperations, technitiumWriteOperations } from '../../shared/api.js'
import { CredentialInput, credentialFormats, standardCredentialFormats } from './credential-input.js'
import applicationMode from '../../shared/mg-application-mode.json' with { type: 'json' }
import { kubernetesSessionPolicy } from '../../shared/kubernetes.js'
import { writeGrantsApply } from '../../shared/write-grants.js'
import { shodanAllowedOperations, shodanExportPolicy, shodanQueryPolicy, shodanScanPolicy, shodanStreamPolicy, shodanWritePolicy } from '../../shared/shodan-stream.js'
export { isCanonicalHttpsOrigin } from './credential-input.js'

type Schema = Record<string, any>
export interface ProfileField { name: string, schema: Schema, required: boolean }

let activeSecrets: Set<string> | undefined
const sharedAjv: { draft07?: Ajv, draft2020?: Ajv } = {}
function getSharedAjv(is2020: boolean): Ajv {
  const key = is2020 ? 'draft2020' : 'draft07'
  if (!sharedAjv[key]) {
    const opts = { strict: false, validateFormats: true, allErrors: true }, ajv = is2020 ? new Ajv2020(opts) : new Ajv(opts)
    addFormats.default(ajv, { formats: Object.keys(standardCredentialFormats) as FormatName[] })
    for (const [n, f] of Object.entries(credentialFormats)) ajv.addFormat(n, { type: 'string', validate: f.validate })
    ajv.addKeyword({ keyword: 'x-secret', schemaType: 'boolean', errors: false, validate: (sec: boolean, v: unknown, _s: unknown, ctx?: { instancePath: string }) => { if (activeSecrets && sec && typeof v === 'string' && ctx) activeSecrets.add(ctx.instancePath); return true } })
    sharedAjv[key] = ajv
  }
  return sharedAjv[key]!
}

const hostWritesSchema = (ops: readonly string[]) => ({ type: 'object', additionalProperties: false, required: ['allowWrites', 'operations'], properties: { allowWrites: { type: 'boolean' }, operations: { type: 'array', maxItems: ops.length, items: { type: 'string', enum: ops } } } })
const canonicalOrigin = { type: 'string', format: 'canonical-https-origin' }
const noWriteLogTools = new Set<ToolName>(['ldap-axi', 'awx-axi', 'unifi-axi', 'proxmox-axi', 'technitium-axi', 'shodan-axi', 'gitea-axi', 'ha-axi', 'kubernetes-axi'])
const dlDesc = 'Artium manages download permissions. This value does not enable downloads. Use artium-axi download. While Restrict commands is on, it needs Allow writes and the exact download operation selected.'

interface ToolProfilePatch { patch?: (s: Schema) => void; strip?: readonly string[]; extraEnv?: Record<string, string>; caFile?: { field: string, file: string, value: string, always?: boolean }; appendTrustedCaAt?: readonly string[]; refuseOnSave?: (value: Record<string, unknown>) => string | undefined }
const toolProfilePatches: Partial<Record<ToolName, ToolProfilePatch>> = {
  'kubernetes-axi': { strip: ['allowWrites', 'collectionDelete', 'tlsServerName', 'sessions', 'acquireCredential', 'allowedSessionKinds'], appendTrustedCaAt: ['profiles', 'artium', 'certificateAuthority'], patch: s => {
    Object.assign(s.properties, { allowWrites: { type: 'boolean', title: 'Allow Kubernetes mutation workflows' }, acquireCredential: { type: 'boolean', title: 'Allow private Kubernetes token acquisition' }, sessions: z.toJSONSchema(kubernetesSessionPolicy), allowedSessionKinds: z.toJSONSchema(nativeSettingsSchemas['kubernetes-axi'].shape.allowedSessionKinds),
      collectionDelete: { type: 'boolean', title: 'Allow Kubernetes bulk deletion', description: 'Requires Allow writes and native frozen-target confirmation. Off by default.' },
      tlsServerName: { type: 'string', format: 'hostname', description: 'Certificate DNS name verified by the managed relay. Requires a saved exact certificate pin for this endpoint.' } })
    delete s.properties.showSecrets; s.properties.origin.format = 'canonical-https-origin'
    s.properties.certificateAuthority.description = 'Paste the cluster issuing CA PEM. Managed tokens and client certificates also support strict leaf pins for reads and mutation workflows. Hosted byte sessions require issuing CA trust.'
    s.properties.clientCertificate.description = 'Paste the client certificate PEM for certificate authentication. Changing it requires a new private key.'
  } },
  'technitium-axi': { strip: ['hostWrites'], caFile: { field: 'caFile', file: 'technitium-axi/technitium-ca.pem', value: 'technitium-ca.pem' }, patch: s => {
    s.required = ['origin', 'auth', 'tokenKind', 'token']; s.properties.origin.format = 'canonical-https-origin'
    s.properties.caFile = { type: 'string', minLength: 1, title: 'Trusted CA PEM', description: 'PEM certificate contents, not a file path.' }
    s.properties.writes.properties.operations.items.enum = technitiumWriteOperations; s.properties.writes.properties.operations.maxItems = technitiumWriteOperations.length; s.properties.hostWrites = hostWritesSchema(technitiumWriteOperations)
  } },
  'shodan-axi': { strip: ['sessions', 'scans', 'writes', 'exports', 'queries', 'allowedOperations'], patch: s => {
    Object.assign(s.properties, { sessions: z.toJSONSchema(shodanStreamPolicy), scans: z.toJSONSchema(shodanScanPolicy), writes: z.toJSONSchema(shodanWritePolicy), exports: z.toJSONSchema(shodanExportPolicy), queries: z.toJSONSchema(shodanQueryPolicy), allowedOperations: z.toJSONSchema(shodanAllowedOperations), auth: { const: 'api-key' }, origin: { type: 'string', const: 'https://api.shodan.io' } })
    s.required = ['auth', 'origin', 'apiKey']; delete s.properties.streamOrigin; delete s.properties.showSecrets
  } },
  'gitea-axi': { patch: s => {
    delete s.properties.allowInsecureHttp; delete s.if; delete s.then; s.properties.origin = { ...canonicalOrigin }; s.properties.tokenOrigin = { ...canonicalOrigin }
    // 0.2 allows a write setting without an operation list and shows vendor secrets on request. Saved values keep the 0.1 rules.
    delete s.properties.showSecrets; s.properties.writes = { type: 'object', additionalProperties: false, required: ['allowWrites', 'operations'], properties: { allowWrites: { type: 'boolean' }, operations: { type: 'array', uniqueItems: true, items: { type: 'string', minLength: 1 } } } }
  } },
  'ha-axi': { patch: s => {
    s.required = ['origin', 'token']; s.properties.origin.format = 'canonical-https-origin'; s.properties.token.pattern = '^[\\x21-\\x7e]+$'
    // The tool also has grants for integrations and shows vendor secrets on request. Artium offers neither.
    delete s.properties.showSecrets; s.properties.writes.properties.operations.items.enum = s.properties.writes.properties.operations.items.enum.filter((o: string) => haWriteOperations.includes(o))
  } },
  'unifi-axi': { patch: s => {
    s.properties.origin = { ...canonicalOrigin }; s.required = ['origin', 'apiKey']; delete s.properties.allowSecretExport; delete s.properties.showSecrets; delete s.properties.internalApi
    const w = s.properties.writes; w.required = ['allowWrites', 'operations']; delete w.description; delete w.properties.allowWrites.description; delete w.properties.operations.description
  } },
  'proxmox-axi': { strip: ['hostWrites'], caFile: { field: 'caBundle', file: 'proxmox-axi/ca.pem', value: '/proc/self/cwd/proxmox-axi/ca.pem' }, patch: s => {
    s.properties.origin = { ...canonicalOrigin }; s.properties.writes.properties.operations.items.enum = proxmoxWriteOperations; s.properties.writes.properties.operations.maxItems = proxmoxWriteOperations.length
    s.properties.hostWrites = hostWritesSchema(proxmoxWriteOperations); s.properties.auth = { enum: ['api-token', 'password'] }; s.required = ['origin', 'auth']
    s.oneOf = [{ ...s.oneOf[0], required: ['tokenId', 'token'] }, { ...s.oneOf[2], required: ['userId', 'password'] }]
    for (const n of ['ticket', 'csrfPreventionToken', 'otp']) delete s.properties[n]
    s.properties.caBundle.description = 'Trusted CA certificate PEM contents, materialized privately for each call. Do not enter a server file path.'
  } },
  'gh-axi': { patch: s => { s.properties.token.not = { pattern: '^(gho_|ghu_|ghs_|ghr_)' } } },
  'beyondtrust-axi': { extraEnv: { BEYONDTRUST_AXI_CONFIG: '/proc/self/cwd/beyondtrust-axi/config.json' }, patch: s => {
    s.required = ['host', 'clientId', 'clientSecret']; s.properties.clientSecret.description = 'Enter the API account client secret itself. Leave blank to keep a stored secret for the same identity.'
    s.properties.downloads.description = dlDesc; s.properties.writes.description = 'Use Allow writes and select exact operations to permit writes and managed downloads. Deletes also require Allow deletes. These settings decide ' + writeGrantsApply + '.'
    s.properties.downloads.default = { allow: false }; s.properties.writes.required = ['allowWrites', 'operations']; s.properties.writes.default = { allowWrites: false, operations: [], allowDeletes: false }
    s.properties.writes.properties.allowDeletes.default = false; delete s.properties.showSecrets
  } },
  'checkpoint-axi': { patch: s => {
    s.required = ['region', 'clientId', 'clientSecret']; s.properties.clientSecret.title = 'Client secret'; s.properties.clientSecret.description = 'Enter the API client secret itself. Leave blank to keep a stored secret for the same identity.'; s.properties.downloads.description = dlDesc
    s.properties.downloads.default = { allow: false }; s.properties.downloads.properties.allow.description = 'Set true to permit download commands; each command still requires a new private output file.'
    const w = s.properties.writes; w.required = ['allowWrites', 'operations']; w.default = { allowWrites: false, operations: [] }
    w.description = 'File-profile write opt-in and exact operation allow-list. If omitted, writes are disabled with no allowed operations. Forced read-only always wins.'
    w.properties.allowWrites.description = 'Set true to permit listed operations, subject to preview, exact confirmation and durable redacted intent.'
    w.properties.operations.description = 'Exact operation names to allow, such as email.quarantine. An empty list permits no writes.'
    s.properties.scope.description = 'Download scope supplied by your tenant administrator or Check Point support. Use printable ASCII with no spaces (characters ! through ~); comma-separated values are sent verbatim. Email downloads require this value as the scopes header. Attachment downloads use it as the scope query when set, and omit that query when unset. Artium uses this stored value for hosted transfers; there is no per-download scope override. Tenant scope authorization and the relationship between these selectors remain unverified; do not guess a value.'
  } },
  'mg-axi': { patch: s => {
    delete s.properties.rawWrites; delete s.properties.rawBatch; delete s.properties.showSecrets; delete s.properties.preview?.description; s.properties.sensitiveAreas = { ...structuredCredentialFields['mg-axi'].sensitiveAreas, default: [] }; s.properties.writes.required = ['allowWrites', 'operations']; s.properties.writes.properties.operations.minItems = 1
    delete s.properties.enabledPacks?.description
    s.properties.enabledPacks = { ...s.properties.enabledPacks, items: { enum: ['entra', 'security', 'mail'] }, minItems: 1, maxItems: 3, contains: { const: 'entra' } }
    s.allOf = [...s.allOf ?? [], { if: { required: ['enabledPacks'], properties: { enabledPacks: { contains: { const: 'mail' } } } }, then: applicationMode }]
  } },
  'hybrid-axi': { patch: s => {
    s.required = ['apiKey']; s.properties.apiKey = { ...s.properties.apiKey, pattern: '^[^;=,\\s\\p{Cc}]+$', title: 'API key' }
    s.properties.writes.required = ['allowWrites', 'operations']; s.properties.writes.default = { allowWrites: false, operations: [] }; delete s.properties.allowDownloads; delete s.properties.showSecrets
  } },
  'tenable-axi': { patch: s => {
    s.required = ['accessKey', 'secretKey']; for (const n of ['accessKey', 'secretKey']) s.properties[n] = { ...s.properties[n], pattern: '^[^;=,\\s\\p{Cc}]+$' }
    delete s.properties.showSecrets
    const w = s.properties.writes; w.required = ['allowWrites', 'operations']; w.default = { allowWrites: false, operations: [] }
    delete w.description; delete w.properties.allowWrites.description; delete w.properties.operations.description
  } },
  // The tool's own rules now follow Artium's settings, so the 0.1 ones stay here: showSecrets is unknown, writes are off unless allowed, and allowing them needs subscriptions.
  'az-axi': { patch: s => {
    delete s.properties.showSecrets; s.properties.allowWrites = { type: 'boolean', default: false }
    s.allOf = [{ if: { properties: { allowWrites: { const: true } }, required: ['allowWrites'] }, then: { required: ['subscriptions'], properties: { subscriptions: { minItems: 1 } } } }, ...s.allOf ?? []]
  } },
  'awx-axi': { strip: ['allowWrites', 'allowConfigurationWrites', 'allowDeletes', 'allowSecurityAdministration'], patch: s => {
    s.required = ['origin']
    Object.assign(s.properties, {
      origin: { ...canonicalOrigin, title: 'Controller origin' }, token: { ...s.properties.token, title: 'Personal access token', description: 'Paste an existing personal access token. Leave blank to keep the stored token.' },
      signIn: { type: 'string', enum: ['token', 'password'], title: 'Sign-in', description: 'Choose password to sign in with a username and password. Artium mints one personal access token and stores only that token. Choose token, or leave this blank, to paste or keep a token.' },
      username: { type: 'string', minLength: 1, title: 'Username', description: 'Controller username. Used once to mint a token and not stored.' },
      password: { type: 'string', minLength: 1, pattern: '\\S', 'x-secret': true, 'x-ephemeral': true, title: 'Password', description: 'Controller password. Used once to mint a token, then discarded. It is not stored or logged.' },
      allowWrites: { type: 'boolean', title: 'Allow AWX writes' },
      allowDeletes: { type: 'boolean', title: 'Allow destructive deletes', description: 'Deletes and bulk host operations need this and Allow writes while Restrict commands is on. Preview with --dry-run, then repeat with --confirm.' },
      allowSecurityAdministration: { type: 'boolean', title: 'Allow security administration', description: 'Security administration needs this and Allow writes ' + writeGrantsApply + '. Preview with --dry-run, then repeat with --confirm. Resource deletes also need Allow destructive deletes while Restrict commands is on.' },
      allowConfigurationWrites: { type: 'boolean', deprecated: true, description: 'Legacy setting, ignored. It grants no access.' },
    })
    delete s.properties.verifySsl; delete s.properties.allowHttp; delete s.properties.showSecrets; delete s.if; delete s.else
    s.allOf = [...s.allOf ?? [], { if: { required: ['signIn'], properties: { signIn: { const: 'password' } } }, then: { required: ['username', 'password'], not: { anyOf: [{ required: ['token'] }] } }, else: { required: ['token'], not: { anyOf: [{ required: ['username'] }, { required: ['password'] }] } } }]
  } },
  'falcon-axi': { strip: ['allowWrites', 'writes'], patch: s => {
    s.required = ['clientId', 'clientSecret', 'region']; s.properties.allowWrites = { type: 'boolean', title: 'Allow RTR execution' }
    s.properties.writes = { type: 'object', additionalProperties: false, required: ['allowWrites', 'operations'], properties: { allowWrites: { type: 'boolean' }, operations: { type: 'array', minItems: 1, maxItems: falconWriteOperations.length, items: { enum: falconWriteOperations } } } }
    delete s.properties.showSecrets
    // 2.0 lets RTR be on by default and adds write commands. A saved setting keeps its switch and the read commands.
    const { rtr } = s.properties; if (rtr) { rtr.required = ['enabled']; rtr.properties.enabled.default = false; rtr.properties.commands.items.enum = falconRtrSettingsSchema.shape.commands.unwrap().element.options }
  } },
  'ldap-axi': { caFile: { field: 'caFile', file: 'ldap-axi/ldap-ca.pem', value: '/proc/self/cwd/ldap-axi/ldap-ca.pem', always: true },
    // Stored addresses with these characters still run, so only a save refuses them.
    refuseOnSave: v => typeof v.url === 'string' && /[\s\p{Cc}@]/u.test(v.url) ? 'url must not contain white space, control characters or an @ sign. Enter it as ldaps://host or ldap://host with StartTLS.' : undefined, patch: s => {
    s.required = [...new Set([...s.required ?? [], 'auth', 'bindDn', 'bindPassword'])]; s.properties.auth = { const: 'simple', title: 'Authentication' }; s.properties.url = { ...s.properties.url, format: 'ldap-url' }
    s.properties.caFile = { type: 'string', minLength: 1, description: 'Trusted CA PEM contents, not a server file path' }
    for (const n of ['gssapiService', 'gssapiProtection', 'flavor', 'showSecrets']) delete s.properties[n]
    s.allOf = [...s.allOf ?? [], { if: { properties: { url: { pattern: '^[Ll][Dd][Aa][Pp]://' } } }, then: { required: ['startTls'], properties: { startTls: { const: true } } } }, { if: { properties: { url: { pattern: '^[Ll][Dd][Aa][Pp][Ss]://' } } }, then: { properties: { startTls: { const: false } } } }]
  } },
  'vectra-axi': { caFile: { field: 'caBundle', file: 'vectra-axi/vectra-ca.pem', value: 'vectra-ca.pem' }, patch: s => {
    delete s.properties?.showSecrets; const w = s.properties?.writes
    if (w) { delete w.description; w.required = ['allowWrites', 'operations']; w.properties.operations.minItems = 1 }
    if (s.properties?.origin) s.properties.origin = { ...s.properties.origin, allOf: [...(s.properties.origin.allOf ?? []), { format: 'canonical-https-origin' }] }
  } },
}

export function withCredentialProfile<Credential>(adapter: Adapter<Credential>, source: SecretSource, writeLog: string, profile: CredentialProfile | undefined,
  argumentsForCall: (args: readonly string[], input?: RunnerInput) => Pick<PreparedCall, 'args' | 'fileArguments' | 'invocation'>, limits: PreparedCall['limits'] = { timeoutMs: adapter.timeoutMs }): Adapter<unknown> {
  if (!profile) return adapter
  return { ...adapter, credentialSchema: profile.credentialSchema, credentialProfile: profile, async prepare(args, reference, input) {
    adapter.validateArgs(args, input); const norm = argumentsForCall(args, input)
    if (reference.tool !== adapter.name) throw new ArtiumError('CREDENTIAL_INVALID')
    const val = await source.getCredential(reference)
    return { executable: adapter.executable, ...norm, ...profile.prepare(adapter.name, val, writeLog, !toolAllowsWrites(adapter.name, val as Record<string, unknown>)), limits }
  } }
}

export function loadCredentialProfile(tool: ToolName, file: string | undefined = toolCredentialSchemaPaths[tool]): CredentialProfile | undefined {
  if (file === undefined) return
  let content: string; try { content = readFileSync(file, 'utf8') } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return; throw new ArtiumError('CREDENTIAL_INVALID') }
  try { return new CredentialProfile(JSON.parse(content), tool) } catch { throw new ArtiumError('CREDENTIAL_INVALID') }
}

const unescPtr = (s: string) => s.replace(/~1/g, '/').replace(/~0/g, '~')
// ldap-axi 1.0 refuses the characters the URL parser drops, which addresses stored before the save check may hold.
const parserUrl = (s: string) => s.replace(/^[\0-\x20]+|[\0-\x20]+$/g, '').replace(/[\t\n\r]/g, '').replace(/^(ldaps?:\/\/):?@/, '$1')

export class CredentialProfile {
  readonly credentialSchema: z.ZodType<Record<string, unknown>>
  readonly inputSchema: Schema
  private readonly is2020: boolean
  private readonly refuseOnSave: ToolProfilePatch['refuseOnSave']
  private readonly input: CredentialInput
  private readonly validatedObjects = new WeakMap<object, string[]>()
  private readonly profileCache = new Map<string, { paths: string[], valid: boolean }>()
  private _validateProfile: ValidateFunction | undefined

  constructor(readonly schema: Schema, tool?: ToolName) {
    if (!schema || typeof schema !== 'object' || Array.isArray(schema)) throw new Error('Expected a profile schema')
    this.is2020 = String(schema.$schema).includes('2020-12'); this.inputSchema = this.hostSchema(schema)
    if (tool) toolProfilePatches[tool]?.patch?.(this.inputSchema)
    this.refuseOnSave = tool ? toolProfilePatches[tool]?.refuseOnSave : undefined
    for (const [sel, kind, field] of [['auth', 'token', 'token'], ['auth', 'oauth', 'clientSecret'], ['auth', 'client-secret', 'clientSecret'], ['auth', 'certificate', 'privateKey'], ['auth', 'federated', 'token'], ['mode', 'delegated', 'token']]) {
      if (schema.properties?.[field]?.['x-secret'] !== true) continue
      this.inputSchema.allOf = [...(this.inputSchema.allOf ?? []), { if: { required: [sel], properties: { [sel]: { const: kind } } }, then: { required: [field], ...(sel === 'auth' && kind === 'token' ? { properties: { [field]: { not: { pattern: '\\s' } } } } : {}) } }]
    }
    this.input = new CredentialInput(this.inputSchema, () => getSharedAjv(this.is2020))
    this.credentialSchema = z.custom<Record<string, unknown>>(v => Boolean(v && typeof v === 'object' && !Array.isArray(v)), 'Invalid credential profile').superRefine((value, ctx) => {
      if (tool === 'gitea-axi' && value.origin !== value.tokenOrigin) ctx.addIssue({ code: 'custom', path: ['tokenOrigin'], message: 'tokenOrigin must match origin.' })
      const secrets = new Set<string>(), prev = activeSecrets; activeSecrets = secrets; let valid: boolean
      try { valid = this.input.validate(value) } finally { activeSecrets = prev }
      if (valid) { this.validatedObjects.set(value, [...secrets]); return }
      for (const issue of this.input.reasons(value)) ctx.addIssue({ code: 'custom', ...issue })
    })
  }

  /** Whether the installed tool has a `showSecrets` setting, read from the credential schema its package publishes, so a version that adds one needs no list here. */
  get knowsShowSecrets(): boolean { return this.schema.properties?.showSecrets !== undefined }

  private get validateProfile(): ValidateFunction {
    if (!this._validateProfile) { const { $id: _, id: __, ...body } = this.schema; this._validateProfile = getSharedAjv(this.is2020).compile(body) }
    return this._validateProfile
  }

  normalizeInput(v: Record<string, unknown>) {
    const norm = this.input.normalize(v), refusal = this.refuseOnSave?.(norm.value)
    if (refusal) throw new ArtiumError('INVALID_INPUT', refusal)
    return norm
  }
  parseInput(v: Record<string, unknown>) {
    const norm = this.normalizeInput(v), res = this.credentialSchema.safeParse(norm.value)
    if (!res.success) throw new ArtiumError('INVALID_INPUT', res.error.issues.map(i => i.message).join(' '))
    return { value: res.data, normalizations: norm.normalizations }
  }

  private hostSchema(s: Schema, secProps: Schema = s?.properties ?? {}): Schema {
    if (typeof s !== 'object' || s === null) return s
    if (s['x-secret'] === true) return { type: 'string', minLength: 1, pattern: '\\S', 'x-secret': true, title: s.title, description: s.description }
    const out = { ...s }
    for (const k of ['properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas', 'dependencies']) if (s[k]) out[k] = Object.fromEntries(Object.entries(s[k]).map(([n, v]) => {
      if (Array.isArray(v)) return [n, v]
      const f = k === 'properties' && secProps[n]?.['x-secret'] === true ? { ...(v as Schema), 'x-secret': true } : v as Schema
      return [n, this.hostSchema(f, ['dependentSchemas', 'dependencies'].includes(k) ? { ...f?.properties, ...secProps } : undefined)]
    }))
    for (const k of ['oneOf', 'anyOf', 'allOf', 'prefixItems']) if (s[k]) out[k] = s[k].map((v: Schema) => this.hostSchema(v, k === 'prefixItems' ? v?.properties ?? {} : { ...v.properties, ...secProps }))
    for (const k of ['items', 'additionalProperties', 'additionalItems', 'unevaluatedProperties', 'contains', 'not', 'if', 'then', 'else', 'propertyNames']) if (s[k] !== undefined) out[k] = Array.isArray(s[k]) ? s[k].map((v: Schema) => this.hostSchema(v)) : this.hostSchema(s[k], ['not', 'if', 'then', 'else'].includes(k) ? { ...s[k]?.properties, ...secProps } : s[k]?.properties ?? {})
    return out
  }

  private parsed(value: unknown): { value: Record<string, unknown>, paths: string[] } {
    if (value && typeof value === 'object' && !Array.isArray(value)) { const c = this.validatedObjects.get(value); if (c) return { value: structuredClone(value as Record<string, unknown>), paths: c } }
    const p = this.credentialSchema.safeParse(value); if (!p.success) throw new ArtiumError('CREDENTIAL_INVALID')
    return { value: structuredClone(p.data), paths: this.validatedObjects.get(p.data) ?? [] }
  }

  private location(v: Record<string, unknown>, ptr: string) { const keys = ptr.slice(1).split('/').map(unescPtr), key = keys.pop()!; return { parent: keys.reduce((p: any, k) => p[k], v), key } }
  metadata(value: unknown): Record<string, unknown> {
    const p = this.credentialSchema.safeParse(value); if (!p.success) return {}
    const m = structuredClone(p.data); for (const path of this.validatedObjects.get(p.data) ?? []) { const { parent, key } = this.location(m, path); delete parent[key] }
    return m
  }

  /** `defaults` are settings the tool needs explicitly but a saved value may leave out. They apply after the saved-value check, only where the value has none. */
  prepare(tool: ToolName, value: unknown, writeLog: string | undefined, readOnly: boolean, hostFields: Record<string, unknown> = {}, defaults: Record<string, unknown> = {}): Pick<PreparedCall, 'environment' | 'files' | 'secrets'> {
    if (!noWriteLogTools.has(tool) && (!writeLog || !isAbsolute(writeLog))) throw new TypeError('Native write log path must be absolute')
    const showSecrets = this.knowsShowSecrets && callShowsSecrets(tool)
    const patch = toolProfilePatches[tool], ck = value && typeof value === 'object' && !Array.isArray(value) ? JSON.stringify([tool, value, hostFields, showSecrets]) : undefined
    const cached = ck ? this.profileCache.get(ck) : undefined, parsed = cached ? { value: structuredClone(value as Record<string, unknown>), paths: cached.paths } : this.parsed(value)
    for (const f of patch?.strip ?? []) delete parsed.value[f]
    Object.assign(parsed.value, hostFields)
    // The one place a tool is told to show secrets. Otherwise the setting is left out and never false, because some tools hide less with an explicit false than with no setting.
    if (showSecrets) parsed.value.showSecrets = true
    if (tool === 'ldap-axi') parsed.value.url = parserUrl(parsed.value.url as string)
    const environment: Record<string, string> = { ...patch?.extraEnv }, secrets: string[] = []
    for (const path of parsed.paths) { const { parent, key } = this.location(parsed.value, path), n = `ARTIUM_SECRET_${secrets.length}`, sec = parent[key] as string; secrets.push(sec); environment[n] = sec; parent[key] = { env: n } }
    // The check sees the CA file path the tool reads, not the stored PEM.
    const files: PreparedCall['files'] = []
    if (patch?.caFile && (patch.caFile.always || typeof parsed.value[patch.caFile.field] === 'string')) {
      files.push({ name: patch.caFile.file, content: typeof parsed.value[patch.caFile.field] === 'string' ? parsed.value[patch.caFile.field] as string : '', appendTrustedCa: true })
      parsed.value[patch.caFile.field] = patch.caFile.value
    }
    if (!cached?.valid) { if (!this.validateProfile(parsed.value)) throw new ArtiumError('CREDENTIAL_INVALID'); if (ck) { if (this.profileCache.size >= 256) this.profileCache.clear(); this.profileCache.set(ck, { paths: parsed.paths, valid: true }) } }
    for (const [key, setting] of Object.entries(defaults)) parsed.value[key] ??= structuredClone(setting)
    if (tool !== 'ldap-axi') { const pre = tool.toUpperCase().replaceAll('-', '_'); environment[`${pre}_READ_ONLY`] = String(readOnly); if (writeLog) environment[`${pre}_WRITE_LOG`] = writeLog }
    return { environment, secrets, files: [...files, { name: `${tool}/config.json`, ...(patch?.appendTrustedCaAt ? { appendTrustedCaAt: patch.appendTrustedCaAt } : {}), content: JSON.stringify({ version: 1, defaultProfile: 'artium', profiles: { artium: parsed.value } }) }] }
  }

  proxmoxTicket(prepared: Pick<PreparedCall, 'environment' | 'files' | 'secrets'>, ticket: string, csrf: string): void {
    const file = prepared.files.find(f => f.name === 'proxmox-axi/config.json')!, cfg = JSON.parse(String(file.content)), prof = cfg.profiles.artium
    if (prof.auth !== 'password') throw new ArtiumError('CREDENTIAL_INVALID')
    const ref = prof.password; prof.auth = 'ticket'; prof.ticket = ref; prof.csrfPreventionToken = { env: 'ARTIUM_SECRET_1' }; delete prof.password
    if (!this.validateProfile(prof)) throw new ArtiumError('CREDENTIAL_INVALID')
    prepared.environment[ref.env] = ticket; prepared.environment.ARTIUM_SECRET_1 = csrf; prepared.secrets.push(ticket, csrf); file.content = JSON.stringify(cfg)
  }

  fields(): ProfileField[] {
    const fields = new Map<string, ProfileField>(), seen = new Set<Schema>(), resRef = (ref: string) => ref.slice(2).split('/').reduce((n: any, k: string) => n?.[unescPtr(k)], this.inputSchema)
    const visit = (s: Schema) => {
      if (!s || typeof s !== 'object' || seen.has(s)) return
      seen.add(s); if (s.$ref?.startsWith('#/')) visit(resRef(s.$ref))
      for (const [n, val] of Object.entries(s.properties ?? {})) {
        const ex = fields.get(n), raw = val as Schema, f = raw.$ref?.startsWith('#/') ? { ...resRef(raw.$ref), ...raw } : raw
        const choices = [...new Set([...(ex?.schema.enum ?? []), ...(f.enum ?? []), ...(Object.hasOwn(f, 'const') ? [f.const] : [])])]
        fields.set(n, { name: n, required: false, schema: { ...ex?.schema, ...f, ...(choices.length ? { enum: choices } : {}) } })
      }
      for (const k of ['allOf', 'oneOf', 'anyOf']) for (const b of s[k] ?? []) visit(b)
      for (const k of ['then', 'else']) visit(s[k])
    }
    visit(this.inputSchema)
    return [...fields.values()].map(f => ({ ...f, required: this.inputSchema.required?.includes(f.name) ?? false }))
  }
}
