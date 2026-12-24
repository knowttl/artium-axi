import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { assembleCredentialInput, credentialInputFlags, parseOfflineNonSecretInput, previewCredentialInput } from '../src/cli/admin/fields.js'
import { parseCommandArgs } from '../src/cli/admin/plan.js'
import { createAdminOutputGuard } from '../src/cli/secrets.js'
import type { ToolSchemaResponse } from '../src/server/admin/parity-api.js'
import { ArtiumError, errors } from '../src/shared/errors.js'

let directory: string

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-fields-'))
})

afterEach(() => {
  rmSync(directory, { recursive: true, force: true })
})

const restSchema: ToolSchemaResponse = {
  tool: 'rest-axi',
  fields: [
    { name: 'baseUrl', label: 'Base URL', type: 'string', required: true, help: '' },
    { name: 'openApiUrl', label: 'OpenAPI URL', type: 'string', required: false, clearable: true, help: '' },
    { name: 'timeoutMs', label: 'Timeout', type: 'integer', required: false, clearable: true, help: '' },
    { name: 'tokenUrl', label: 'Token URL', type: 'string', required: false, help: '' },
  ],
  secretFields: [
    { name: 'auth', label: 'Auth', type: 'object', required: true, ephemeral: false, pem: false, help: '' },
    { name: 'customCredentialBlob', label: 'Custom', type: 'string', required: false, ephemeral: false, pem: false, help: '' },
  ],
  writePolicy: { capable: false, supportedOperations: null, supportsAllowDeletes: false, supportsAllowSecurityAdministration: false, unlocks: '', blocked: '' },
  rawApiModes: [],
  nativeSettingsKeys: [],
}

test('assembles --field, --config-json, clearable null, non-secret tokenUrl, and rest-axi JSON object secret', async () => {
  const canaryToken = 'CANARY-rest-bearer-token-999'
  const authFile = join(directory, 'auth.json')
  writeFileSync(authFile, JSON.stringify({ type: 'bearer', token: canaryToken }), { mode: 0o600 })
  chmodSync(authFile, 0o600)

  const parsed = parseCommandArgs([
    '--field', 'baseUrl=https://api.example.test',
    '--field', 'openApiUrl=null',
    '--field', 'timeoutMs=15000',
    '--field', 'tokenUrl=https://auth.example.test/token',
    '--secret-file', `auth=${authFile}`,
  ], { flags: credentialInputFlags, usage: 'test' })

  const guard = createAdminOutputGuard([], () => {})
  const assembled = await assembleCredentialInput(restSchema, parseOfflineNonSecretInput(parsed), parsed, guard, { mode: 'create' })

  expect(assembled.nonSecretFields).toEqual({
    baseUrl: 'https://api.example.test',
    openApiUrl: null,
    timeoutMs: 15000,
    tokenUrl: 'https://auth.example.test/token',
  })
  expect(assembled.secretFields).toEqual({ auth: { type: 'bearer', token: canaryToken } })
  expect(assembled.secretMarkers.auth).toBe('[provided]')
  expect(guard.containsSecret(canaryToken)).toBe(true)
})

test('rejects static secret keys offline and schema-only secret keys without echoing canary', async () => {
  const canary = 'CANARY-inline-field-secret-never-echoed'

  let staticErr: unknown
  try {
    parseCommandArgs(['--field', `clientSecret=${canary}`], { flags: credentialInputFlags, usage: 'test' })
  } catch (err) { staticErr = err }
  expect(staticErr).toBeInstanceOf(ArtiumError)
  expect(errors[(staticErr as ArtiumError).code].exitCode).toBe(2)
  expect((staticErr as ArtiumError).message).not.toContain(canary)

  const parsed = parseCommandArgs(['--field', `customCredentialBlob=${canary}`], { flags: credentialInputFlags, usage: 'test' })
  expect(() => parseOfflineNonSecretInput(parsed)).not.toThrow()

  const guard = createAdminOutputGuard([], () => {})
  let schemaErr: unknown
  try {
    await assembleCredentialInput(restSchema, parseOfflineNonSecretInput(parsed), parsed, guard, { mode: 'create' })
  } catch (err) { schemaErr = err }
  expect(schemaErr).toBeInstanceOf(ArtiumError)
  expect(errors[(schemaErr as ArtiumError).code].exitCode).toBe(2)
  expect((schemaErr as ArtiumError).message).not.toContain(canary)
})

// The markers follow docs/agent-config-design.md: supplied secrets are [provided], retained ones [unchanged] and omitted required ones [required].
// Every source here would fail if it were read: the file does not exist, the descriptor is not open and stdin is never written.
test('a dry run checks the non-secret fields and marks the secrets from the flags alone, reading no secret source', () => {
  const missing = join(directory, 'never-written.json')
  const preview = (args: string[], mode: 'create' | 'patch' = 'create') => {
    const parsed = parseCommandArgs(['--field', 'baseUrl=https://api.example.test', ...args], { flags: credentialInputFlags, usage: 'test' })
    return previewCredentialInput(restSchema, parseOfflineNonSecretInput(parsed), parsed, { mode, configured: true })
  }
  expect(preview(['--field', 'timeoutMs=15000', '--secret-file', `auth=${missing}`])).toEqual({ nonSecretFields: { baseUrl: 'https://api.example.test', timeoutMs: 15000 }, secretMarkers: { auth: '[provided]' } })
  expect(preview(['--secret-fd', 'customCredentialBlob=97', '--secret-stdin', 'auth']).secretMarkers).toEqual({ auth: '[provided]', customCredentialBlob: '[provided]' })
  expect(preview([]).secretMarkers).toEqual({ auth: '[required]' })
  expect(preview(['--prompt-secrets']).secretMarkers).toEqual({ auth: '[provided]' })
  expect(preview(['--secrets-json-file', missing]).secretMarkers).toEqual({ auth: '[if in JSON]', customCredentialBlob: '[if in JSON]' })
  expect(preview([], 'patch').secretMarkers).toEqual({ auth: '[unchanged]', customCredentialBlob: '[unchanged]' })
  expect(() => preview(['--field', 'timeoutMs=soon'])).toThrow('expects an integer')
  expect(() => preview(['--field', 'customCredentialBlob=CANARY-inline'])).toThrow('is refused')
  expect(() => preview(['--secret-file', `unknown=${missing}`])).toThrow('Unknown secret field')
  expect(() => preview(['--secret-file', `auth=${missing}`, '--secret-stdin', 'auth'])).toThrow('Duplicate secret input')
})
