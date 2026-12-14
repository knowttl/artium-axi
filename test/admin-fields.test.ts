import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { assembleCredentialInput, credentialInputFlags, parseOfflineNonSecretInput } from '../src/cli/admin/fields.js'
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
  userGrantPolicies: {},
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
  const assembled = await assembleCredentialInput(restSchema, parsed, guard, { mode: 'create' })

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
    await assembleCredentialInput(restSchema, parsed, guard, { mode: 'create' })
  } catch (err) { schemaErr = err }
  expect(schemaErr).toBeInstanceOf(ArtiumError)
  expect(errors[(schemaErr as ArtiumError).code].exitCode).toBe(2)
  expect((schemaErr as ArtiumError).message).not.toContain(canary)
})
