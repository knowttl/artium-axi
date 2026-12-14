import { expect, test } from 'vitest'
import { errorDiagnostic } from '../src/server/error-diagnostic.js'
import { readTestResponse } from '../src/shared/diagnostic.js'

const validSuccessHealth = { status: 'ok', checkedAt: 1_700_000_000_000, credentialRevision: 1, errorCode: null }

test.each([Number.MAX_SAFE_INTEGER, -Number.MAX_SAFE_INTEGER])('connection success rejects an unformattable timestamp %s', async checkedAt => {
  const response = Response.json({ ...validSuccessHealth, checkedAt })
  await expect(readTestResponse(response)).rejects.toThrow()
})

test.each([
  ['checkedAt', '1700000000000'],
  ['checkedAt', Number.MAX_SAFE_INTEGER],
  ['credentialRevision', null],
  ['credentialRevision', '1'],
  ['errorCode', 'TOOL_FAILED'],
  ['errorCode', undefined],
] as const)('connection success rejects invalid %s value %s', async (field, value) => {
  const payload = { ...validSuccessHealth, [field]: value }
  await expect(readTestResponse(Response.json(payload))).rejects.toThrow()
})

test.each([8_640_000_000_000_000, -8_640_000_000_000_000])('connection success accepts the date boundary %s', async checkedAt => {
  const health = { status: 'ok', checkedAt, credentialRevision: 1, errorCode: null }
  await expect(readTestResponse(Response.json(health))).resolves.toEqual({ health })
})

test('a connection failure retains its diagnostic when the timestamp cannot be displayed', async () => {
  const response = Response.json({ error: { code: 'TOOL_FAILED', source: 'artium-axi', requestId: 'synthetic-request',
    message: 'The tool exited unsuccessfully.', next: 'Inspect the test diagnostic.',
    diagnostic: { stage: 'tool run', message: 'Details unavailable.', checkedAt: Number.MAX_SAFE_INTEGER, credentialRevision: 1 },
  } }, { status: 503 })
  await expect(readTestResponse(response)).resolves.toMatchObject({ health: {
    status: 'error', checkedAt: null, errorCode: 'TOOL_FAILED', diagnostic: { stage: 'tool run', credentialRevision: 1 },
  } })
})

test('a stale browser test request gives reload guidance without replacing health', async () => {
  const response = Response.json({ error: { code: 'CSRF_INVALID', source: 'artium-axi', requestId: 'synthetic-request',
    message: 'Synthetic request rejection.', next: 'Retry.' } }, { status: 403 })
  await expect(readTestResponse(response)).resolves.toEqual({ error: {
    code: 'CSRF_INVALID', message: 'The form token or request origin is invalid.', next: 'Reload the form on this server and submit it again.',
  } })
})

test('diagnostics bound frames and exclude messages, function names and paths outside application code', () => {
  const error = Object.assign(new Error('CANARY-message'), { code: 'ERR_SYNTHETIC' })
  error.stack = `Error: CANARY-message\n    at CANARY-function (${process.cwd()}/dist/src/server/app.js:3:8)\n    at /private/CANARY.js:2:8\n` +
    Array.from({ length: 8 }, (_, index) => `    at file://${process.cwd()}/node_modules/package/index.js:${index + 10}:9`).join('\n')
  expect(errorDiagnostic(error)).toEqual({ frames: [
    'dist/src/server/app.js:3', 'node_modules/package/index.js:10', 'node_modules/package/index.js:11',
    'node_modules/package/index.js:12', 'node_modules/package/index.js:13',
  ] })
  expect(JSON.stringify(errorDiagnostic(error))).not.toContain('CANARY')
})

test.each(['CANARY-secret', 'ENOENT\nCANARY-secret', 'E' + 'A'.repeat(100)])('diagnostics omit unsafe code %s', code => {
  const error = Object.assign(new Error('CANARY-message'), { code, stack: 'CANARY-stack' })
  expect(errorDiagnostic(error)).toEqual({})
})
