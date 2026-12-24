import { readFileSync } from 'node:fs'
import type { ToolSchemaField, ToolSchemaResponse, ToolSchemaSecretField } from '../../server/admin/parity-api.js'
import { ArtiumError } from '../../shared/errors.js'
import { type AdminOutputGuard, isSecretKeyName, readSecrets, type SecretFieldSpec, type SecretInputOptions, secretSources, shownSecretKey } from '../secrets.js'
import type { FlagKind, ParsedCommandArgs, SecretMarker } from './plan.js'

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

/** Reads the non-secret flags without a request. A name outside `known` is refused without repeating it or its value, because a secret can be typed as either. */
export function parseOfflineNonSecretInput(parsed: ParsedCommandArgs, known?: readonly string[]): {
  rawFields: [string, string][]
  configObject: Record<string, unknown>
} {
  const checkKnown = (key: string, flag: string) => {
    if (known && !known.includes(key)) throw new ArtiumError('INVALID_INPUT', `${flag} names a field that is unknown here or holds a secret. Nothing was sent.`, `Valid fields: ${known.join(', ') || 'none'}. Pass secrets via --secret-file, --secrets-json-file, --secret-stdin, --secret-fd, or --prompt-secrets.`)
  }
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
    checkKnown(key, '--field')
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
      checkKnown(key, configFile !== undefined ? '--config-json-file' : '--config-json')
    }
    configObject = decoded as Record<string, unknown>
  }

  return { rawFields, configObject }
}

function coerceFieldValue(field: ToolSchemaField | undefined, key: string, rawValue: string): unknown {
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
function nonSecretInput(schema: Pick<ToolSchemaResponse, 'fields' | 'secretFields'>, parsed: ParsedCommandArgs): Record<string, unknown> {
  const { rawFields, configObject } = parseOfflineNonSecretInput(parsed)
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
    const spec = fieldByName.get(key)
    nonSecretFields[key] = coerceFieldValue(spec, key, rawValue)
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
export function previewCredentialInput(schema: Pick<ToolSchemaResponse, 'fields' | 'secretFields'>, parsed: ParsedCommandArgs, options: CredentialMode): Pick<AssembledCredentialInput, 'nonSecretFields' | 'secretMarkers'> {
  const nonSecretFields = nonSecretInput(schema, parsed)
  const sources = secretSources(toSecretSpecs(schema.secretFields), secretInputOptions(parsed))
  return { nonSecretFields, secretMarkers: secretMarkersFor(schema.secretFields, field => sources.named.has(field.name) || (sources.prompts && field.required !== false), sources.json, options) }
}

export async function assembleCredentialInput(
  schema: Pick<ToolSchemaResponse, 'fields' | 'secretFields'>,
  parsed: ParsedCommandArgs,
  guard: AdminOutputGuard,
  options: CredentialMode & {
    dryRun?: boolean
    secretOptions?: Partial<SecretInputOptions>
  },
): Promise<AssembledCredentialInput> {
  const nonSecretFields = nonSecretInput(schema, parsed)
  const secretResult = await readSecrets(toSecretSpecs(schema.secretFields), {
    ...secretInputOptions(parsed),
    dryRun: options.dryRun,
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
