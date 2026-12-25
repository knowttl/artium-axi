import { readFileSync } from 'node:fs'
import { z } from 'zod'
import type { ToolSchemaField, ToolSchemaResponse, ToolSchemaSecretField } from '../../server/admin/parity-api.js'
import { credentialFields, type StructuredField, structuredCredentialFields } from '../../shared/credential-fields.js'
import { credentialTlsSettings, tlsCredentialRoots } from '../../shared/credential-tls-settings.js'
import { ArtiumError } from '../../shared/errors.js'
import { createRestInstanceConfigSchema } from '../../shared/rest-axi.js'
import { type AdminOutputGuard, isSecretKeyName, readSecrets, type SecretFieldSpec, type SecretInputOptions, secretSources, shownSecretKey } from '../secrets.js'
import type { FlagKind, ParsedCommandArgs, PlannedChange, SecretMarker } from './plan.js'

export const credentialInputFlags: Readonly<Record<string, FlagKind>> = {
  '--field': 'repeatable',
  '--config-json': 'string',
  '--config-json-file': 'string',
  '--secret-file': 'repeatable',
  '--secrets-json-file': 'string',
  '--secret-stdin': 'string',
  '--secrets-json-stdin': 'boolean',
  '--secret-fd': 'repeatable',
  '--prompt-secrets': 'boolean',
  '--raw-secret': 'boolean',
}

export interface AssembledCredentialInput {
  nonSecretFields: Record<string, unknown>
  secretFields: Record<string, unknown>
  payload: Record<string, unknown>
  secretMarkers: Record<string, SecretMarker>
}

function parseFieldAssignment(entry: string): [string, string] {
  const sep = entry.indexOf('=')
  if (sep <= 0) {
    throw new ArtiumError('INVALID_INPUT', `Expected --field <key>=<value>.`, 'Use --field <key>=<value>.')
  }
  return [entry.slice(0, sep), entry.slice(sep + 1)]
}

/** The non-secret flags, read once. What was checked is what is shown and sent, even when the config file changes meanwhile. */
export interface NonSecretInput {
  rawFields: [string, string][]
  configObject: Record<string, unknown>
}

const checkKnownField = (known: readonly string[], key: string, flag: string) => {
  if (!known.includes(key)) throw new ArtiumError('INVALID_INPUT', `${flag} names a field that is unknown here or holds a secret. Nothing was sent.`, `Valid fields: ${known.join(', ') || 'none'}. Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.`)
}
export function checkKnownFields({ rawFields, configObject }: NonSecretInput, known: readonly string[]): void {
  for (const [key] of rawFields) checkKnownField(known, key, '--field')
  for (const key of Object.keys(configObject)) checkKnownField(known, key, 'Config JSON')
}

/** Reads the non-secret flags without a request. A name outside `known` is refused without repeating it or its value, because a secret can be typed as either. */
export function parseOfflineNonSecretInput(parsed: ParsedCommandArgs, known?: readonly string[]): NonSecretInput {
  const rawFields: [string, string][] = []
  const seen = new Set<string>()
  for (const entry of parsed.repeatables.get('--field') ?? []) {
    const [key, value] = parseFieldAssignment(entry)
    if (isSecretKeyName(key)) {
      throw new ArtiumError(
        'INVALID_INPUT',
        `Inline secret value for --field${shownSecretKey(key)} is refused.`,
        'Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.',
      )
    }
    if (known) checkKnownField(known, key, '--field')
    if (seen.has(key)) {
      throw new ArtiumError('INVALID_INPUT', 'Duplicate --field.', 'Supply each field once.')
    }
    seen.add(key)
    rawFields.push([key, value])
  }

  const configJson = parsed.strings.get('--config-json')
  const configFile = parsed.strings.get('--config-json-file')
  if (configJson !== undefined && configFile !== undefined) {
    throw new ArtiumError('INVALID_INPUT', '--config-json and --config-json-file cannot be combined.', 'Choose one JSON input flag.')
  }

  let configObject: Record<string, unknown> = {}
  if (configJson !== undefined || configFile !== undefined) {
    let raw: string
    if (configFile !== undefined) {
      try { raw = readFileSync(configFile, 'utf8') }
      catch { throw new ArtiumError('INVALID_INPUT', `Could not read config JSON file ${JSON.stringify(configFile)}.`, 'Verify the file exists and is readable.') }
    } else {
      raw = configJson!
    }
    let decoded: unknown
    try { decoded = JSON.parse(raw) }
    catch { throw new ArtiumError('INVALID_INPUT', 'Config JSON must be valid JSON.', 'Provide a valid JSON object.') }
    if (decoded === null || typeof decoded !== 'object' || Array.isArray(decoded)) {
      throw new ArtiumError('INVALID_INPUT', 'Config JSON must be a JSON object.', 'Provide a JSON object of non-secret fields.')
    }
    for (const key of Object.keys(decoded)) {
      if (isSecretKeyName(key)) {
        throw new ArtiumError(
          'INVALID_INPUT',
          `Secret field${shownSecretKey(key)} is not allowed in --config-json.`,
          'Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.',
        )
      }
      if (known) checkKnownField(known, key, configFile !== undefined ? '--config-json-file' : '--config-json')
    }
    configObject = decoded as Record<string, unknown>
  }

  return { rawFields, configObject }
}

export const refuseValue = (name: string, reason: string) => new ArtiumError('INVALID_INPUT', `${name} was refused: ${reason} Nothing was sent.`, 'Correct the value. Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.')

/** Refuses an address that could hold a login, without repeating it. No tool accepts one with these characters. */
export function checkAddress(name: string, address: string): void {
  if (/[@?#]/.test(address)) throw refuseValue(name, 'It must not contain a login, a query or a fragment.')
}
const addressFields = ['origin', 'tokenOrigin', 'url', 'host', 'org', 'tlsServerName']

// The server decides whether http is allowed, so only what every server refuses is refused here.
const restFields = createRestInstanceConfigSchema({ allowInsecureHttp: true }).shape
const restFieldTypes = { baseUrl: 'string', defaultHeaders: 'object', allowPatterns: 'array', denyPatterns: 'array', docsUrls: 'array', openApiUrl: 'string', skill: 'string', timeoutMs: 'integer', maxResponseBytes: 'integer' } as const
/** The fields that hold a JSON object or a list, with their type. */
export const jsonFields: ReadonlyMap<string, 'object' | 'array'> = new Map([
  ...Object.values(structuredCredentialFields).flatMap(fields => Object.entries(fields as Record<string, StructuredField>).map(([name, { type }]) => [name, type] as const)),
  ...Object.entries(restFieldTypes).flatMap(([name, type]) => type === 'object' || type === 'array' ? [[name, type] as const] : []),
])
const holdsLogin = (url: string) => { const { username, password } = new URL(url); return username !== '' || password !== '' }

const isObject = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value)
const trimmed = (value: unknown): unknown => typeof value === 'string' ? value.trim() : Array.isArray(value) ? value.map(trimmed) : isObject(value) ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, trimmed(v)])) : value
// A save fills in the members a certificate setting leaves out, and null removes the whole setting.
const tlsFields = ['tls', 'certificatePin']
// The fields that hold certificate trust. The server's field list leaves them out, and null removes each of them.
const trustFields = new Set((Object.keys(credentialTlsSettings) as (keyof typeof credentialTlsSettings)[]).flatMap(tlsCredentialRoots))

function checkStructured(tool: string, key: string, schema: StructuredField, value: unknown, clears: boolean): void {
  const tls = tlsFields.includes(key)
  if (tls && value === null) return
  // The connection address is the only member a save clears by itself.
  const given = key === 'tls' && clears && isObject(value) ? Object.fromEntries(Object.entries(value).filter(([k, v]) => k !== 'connectAddress' || v !== null)) : value
  // zod reads maxItems only next to items.
  const rule = z.fromJSONSchema({ ...schema, ...(schema.type === 'array' ? { items: schema.items ?? {} } : {}), ...(tls ? { required: [] } : {}) } as Parameters<typeof z.fromJSONSchema>[0])
  // The reasons of the schema can repeat a key of the value, so they are left out.
  if (!rule.safeParse(trimmed(given)).success) throw refuseValue(key, `It must match the field's description in artium-axi admin tools schema ${tool} --json.`)
}

export function checkSingleValue(key: string, value: unknown): void {
  if (value !== null && typeof value === 'object') throw refuseValue(key, 'It must be a single value, not an object or a list.')
  // JSON such as 1e999 parses to Infinity, which is sent as null.
  if (typeof value === 'number' && !Number.isFinite(value)) throw refuseValue(key, 'The number is out of range.')
}
const refuseNull = (key: string) => refuseValue(key, 'It must not be null, because this save has no saved value to clear.')

function checkValue(tool: keyof typeof credentialFields, key: string, value: unknown, flagText: boolean, clears: boolean): void {
  if (!clears && (value === null || (flagText && value === 'null' && trustFields.has(key)))) throw refuseNull(key)
  if (addressFields.includes(key) && value !== null) {
    if (typeof value !== 'string') throw refuseValue(key, 'It must be text.')
    return checkAddress(key, value)
  }
  const structured = (structuredCredentialFields as Record<string, Record<string, StructuredField>>)[tool]?.[key]
  if (structured) return checkStructured(tool, key, structured, flagText ? coerceFieldValue({ type: structured.type, clearable: tlsFields.includes(key) }, key, value as string) : value, clears)
  if (tool !== 'rest-axi') return checkSingleValue(key, value)
  const name = key as keyof typeof restFieldTypes, typed = flagText ? coerceFieldValue({ type: restFieldTypes[name], clearable: name !== 'baseUrl' }, key, value as string) : value
  if (typed === null && name !== 'baseUrl') {
    if (!clears) throw refuseNull(key)
    return
  }
  const checked = restFields[name].safeParse(typed)
  if (!checked.success) throw refuseValue(key, checked.error.issues.map(i => i.message).join(' '))
  if ((name === 'docsUrls' || name === 'openApiUrl') && [checked.data].flat().some(url => holdsLogin(url as string))) throw refuseValue(key, 'URL must not contain embedded credentials.')
}

/** Checks the non-secret flags of an instance credential before any request, because a dry run shows them and sends none of them for the server to check. Only a save that `clears` saved fields takes a null. */
export function checkOfflineCredentialInput(tool: keyof typeof credentialFields, parsed: ParsedCommandArgs, { clears }: { clears: boolean }): NonSecretInput {
  const input = parseOfflineNonSecretInput(parsed, credentialFields[tool])
  for (const [key, value] of input.rawFields) checkValue(tool, key, value, true, clears)
  for (const [key, value] of Object.entries(input.configObject)) checkValue(tool, key, value, false, clears)
  return input
}

// A server still accepts a login in a REST documentation address, so a stored one can hold it.
function withoutLogins(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withoutLogins)
  if (typeof value !== 'string' || !URL.canParse(value) || !holdsLogin(value)) return value
  const { protocol, host, pathname, search, hash } = new URL(value)
  return `${protocol}//[redacted]@${host}${pathname}${search}${hash}`
}
/** The changes as a dry run shows them: default headers by name without their values, and addresses without a login. */
export const hideSecretValues = (changes: readonly PlannedChange[]): PlannedChange[] => {
  const names = (headers: unknown) => headers !== null && typeof headers === 'object' ? Object.keys(headers) : headers
  return changes.map(c => c.field === 'defaultHeaders' ? { ...c, before: names(c.before), after: names(c.after) } : { ...c, before: withoutLogins(c.before), after: withoutLogins(c.after) })
}

function coerceFieldValue(field: Pick<ToolSchemaField, 'type' | 'clearable'> | undefined, key: string, rawValue: string): unknown {
  if (rawValue === 'null' && field?.clearable) return null
  if (!field || field.type === 'string') return rawValue
  if (field.type === 'boolean') {
    if (rawValue === 'true') return true
    if (rawValue === 'false') return false
    throw new ArtiumError('INVALID_INPUT', `Field ${JSON.stringify(key)} expects a boolean (true or false).`, `Pass --field ${key}=true or --field ${key}=false.`)
  }
  if (field.type === 'integer') {
    if (!/^-?\d+$/.test(rawValue)) {
      throw new ArtiumError('INVALID_INPUT', `Field ${JSON.stringify(key)} expects an integer.`, `Pass an integer for --field ${key}=<n>.`)
    }
    const num = Number(rawValue)
    if (!Number.isSafeInteger(num)) {
      throw new ArtiumError('INVALID_INPUT', `Field ${JSON.stringify(key)} integer is out of range.`, `Pass a valid integer for --field ${key}.`)
    }
    return num
  }
  if (field.type === 'number') {
    const num = Number(rawValue)
    if (!Number.isFinite(num)) {
      throw new ArtiumError('INVALID_INPUT', `Field ${JSON.stringify(key)} expects a number.`, `Pass a finite number for --field ${key}.`)
    }
    return num
  }
  if (field.type === 'array' || field.type === 'object') {
    let parsed: unknown
    try { parsed = JSON.parse(rawValue) }
    catch {
      if (field.type === 'array') return rawValue.split(',').map(item => item.trim()).filter(Boolean)
      throw new ArtiumError('INVALID_INPUT', `Field ${JSON.stringify(key)} expects valid JSON.`, `Pass a JSON ${field.type} for --field ${key}.`)
    }
    if (field.type === 'array' && !Array.isArray(parsed)) {
      throw new ArtiumError('INVALID_INPUT', `Field ${JSON.stringify(key)} expects a JSON array.`, `Pass a JSON array for --field ${key}.`)
    }
    if (field.type === 'object' && (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed))) {
      throw new ArtiumError('INVALID_INPUT', `Field ${JSON.stringify(key)} expects a JSON object.`, `Pass a JSON object for --field ${key}.`)
    }
    return parsed
  }
  return rawValue
}

function toSecretSpecs(secretFields: readonly ToolSchemaSecretField[]): SecretFieldSpec[] {
  return secretFields.map(field => ({
    name: field.name,
    label: field.label,
    required: field.required,
    type: field.type,
    pem: field.pem,
  }))
}

type CredentialMode = { mode: 'create' | 'patch' | 'replace', configured?: boolean }

/** The non-secret fields of the flags, checked against the schema. A secret is refused here, so it never travels as a field. */
function nonSecretInput(schema: Pick<ToolSchemaResponse, 'fields' | 'secretFields'>, { rawFields, configObject }: NonSecretInput): Record<string, unknown> {
  const fieldByName = new Map(schema.fields.map(field => [field.name, field]))
  const secretNames = new Set(schema.secretFields.map(field => field.name))

  const nonSecretFields: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(configObject)) {
    if (secretNames.has(key)) {
      throw new ArtiumError(
        'INVALID_INPUT',
        `Secret field ${JSON.stringify(key)} is not allowed in --config-json.`,
        'Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.',
      )
    }
    nonSecretFields[key] = value
  }

  for (const [key, rawValue] of rawFields) {
    if (secretNames.has(key)) {
      throw new ArtiumError(
        'INVALID_INPUT',
        `Inline secret value for --field ${JSON.stringify(key)} is refused.`,
        'Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.',
      )
    }
    nonSecretFields[key] = coerceFieldValue(fieldByName.get(key) ?? { type: jsonFields.get(key) ?? 'string', clearable: trustFields.has(key) }, key, rawValue)
  }
  return nonSecretFields
}

/** What the save sends for each secret field. A field a JSON source can supply is marked `[if in JSON]` when the source was not read. */
function secretMarkersFor(secretFields: readonly ToolSchemaSecretField[], supplied: (field: ToolSchemaSecretField) => boolean, json: boolean, options: CredentialMode): Record<string, SecretMarker> {
  const secretMarkers: Record<string, SecretMarker> = {}
  const retainedPossible = options.mode === 'patch' && options.configured === true
  for (const field of secretFields) {
    if (supplied(field)) {
      secretMarkers[field.name] = '[provided]'
    } else if (json) {
      secretMarkers[field.name] = '[if in JSON]'
    } else if (field.required) {
      secretMarkers[field.name] = retainedPossible ? '[unchanged]' : '[required]'
    } else if (retainedPossible && !field.ephemeral) {
      secretMarkers[field.name] = '[unchanged]'
    }
  }
  return secretMarkers
}

export const secretInputOptions = (parsed: ParsedCommandArgs): SecretInputOptions => ({
  secretFiles: parsed.repeatables.get('--secret-file'),
  secretsJsonFile: parsed.strings.get('--secrets-json-file'),
  secretStdin: parsed.strings.get('--secret-stdin'),
  secretsJsonStdin: parsed.booleans.has('--secrets-json-stdin'),
  secretFds: parsed.repeatables.get('--secret-fd'),
  promptSecrets: parsed.booleans.has('--prompt-secrets'),
  rawSecret: parsed.booleans.has('--raw-secret'),
})

/** The checked non-secret fields and the secret markers of a dry run, from the flags and the schema alone. No secret source is read and no prompt is shown. */
export function previewCredentialInput(schema: Pick<ToolSchemaResponse, 'fields' | 'secretFields'>, input: NonSecretInput, parsed: ParsedCommandArgs, options: CredentialMode): Pick<AssembledCredentialInput, 'nonSecretFields' | 'secretMarkers'> {
  const nonSecretFields = nonSecretInput(schema, input)
  const sources = secretSources(toSecretSpecs(schema.secretFields), secretInputOptions(parsed))
  return { nonSecretFields, secretMarkers: secretMarkersFor(schema.secretFields, field => sources.named.has(field.name) || (sources.prompts && field.required !== false), sources.json, options) }
}

export async function assembleCredentialInput(
  schema: Pick<ToolSchemaResponse, 'fields' | 'secretFields'>,
  input: NonSecretInput,
  parsed: ParsedCommandArgs,
  guard: AdminOutputGuard,
  options: CredentialMode & {
    secretOptions?: Partial<SecretInputOptions>
  },
): Promise<AssembledCredentialInput> {
  const nonSecretFields = nonSecretInput(schema, input)
  const secretResult = await readSecrets(toSecretSpecs(schema.secretFields), {
    ...secretInputOptions(parsed),
    ...options.secretOptions,
  })
  guard.addSecrets(secretResult.rawSecrets)
  const secretMarkers = secretMarkersFor(schema.secretFields, field => Object.hasOwn(secretResult.values, field.name), false, options)

  return {
    nonSecretFields,
    secretFields: secretResult.values,
    payload: { ...nonSecretFields, ...secretResult.values },
    secretMarkers,
  }
}
