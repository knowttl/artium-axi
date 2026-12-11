import { expect, test } from 'vitest'
import { computeChanges, computeListDelta, emitDryRun, emitNoOp, parseCommandArgs } from '../src/cli/admin/plan.js'
import { createAdminOutputGuard } from '../src/cli/secrets.js'
import { ArtiumError, errors } from '../src/shared/errors.js'

test('computeChanges redacts secret markers and detects field diffs cleanly', () => {
  const changes = computeChanges(
    { displayName: 'Alice', enabled: true },
    { displayName: 'Alice Smith', enabled: true },
    { temporaryPassword: '[provided]', apiKey: '[required]' },
  )
  expect(changes).toEqual([
    { field: 'displayName', before: 'Alice', after: 'Alice Smith' },
    { field: 'temporaryPassword', before: '[redacted]', after: '[provided]' },
    { field: 'apiKey', before: '[redacted]', after: '[required]' },
  ])
})

test('emitDryRun and emitNoOp produce structured TOON and JSON without leaking secrets', () => {
  const canary = 'CANARY-plan-secret-123'
  let out = ''
  const guard = createAdminOutputGuard([canary], (_s, text) => { out += text })
  emitDryRun(guard, {
    action: 'create-user',
    target: 'alice',
    changes: [{ field: 'temporaryPassword', before: '[redacted]', after: '[provided]' }],
    next: 'artium-axi admin users create --username alice',
    json: false,
  })
  expect(out).toContain('status: dry-run')
  expect(out).toContain('[provided]')
  expect(out).toContain('next: artium-axi admin users create --username alice')
  expect(out).not.toContain(canary)

  let noOpOut = ''
  const guard2 = createAdminOutputGuard([canary], (_s, text) => { noOpOut += text })
  emitNoOp(guard2, { action: 'assign-user-roles', target: 'alice', message: 'Unchanged.', json: true })
  expect(JSON.parse(noOpOut)).toEqual({
    status: 'no-op',
    action: 'assign-user-roles',
    target: 'alice',
    message: 'Unchanged.',
  })
})

test('computeListDelta supports additive --add, --remove, --set, no-op detection, and rejects conflicts', () => {
  expect(computeListDelta(['viewer'], { add: ['soc-analyst'] })).toEqual({ next: ['soc-analyst', 'viewer'], changed: true })
  expect(computeListDelta(['soc-analyst', 'viewer'], { add: ['soc-analyst'] })).toEqual({ next: ['soc-analyst', 'viewer'], changed: false })
  expect(computeListDelta(['soc-analyst', 'viewer'], { remove: ['viewer'] })).toEqual({ next: ['soc-analyst'], changed: true })
  expect(computeListDelta(['viewer'], { set: ['admin'] })).toEqual({ next: ['admin'], changed: true })
  expect(() => computeListDelta(['viewer'], { add: ['a'], set: ['b'] })).toThrowError(ArtiumError)
  expect(() => computeListDelta(['viewer'], {})).toThrowError(ArtiumError)
})

test('parseCommandArgs rejects unknown flags, duplicate flags, and inline secrets with exit 2', () => {
  const canary = 'CANARY-flag-secret'
  let caught: unknown
  try {
    parseCommandArgs(['--bogus=val'], { flags: { '--name': 'string' }, usage: 'test' })
  } catch (error) {
    caught = error
  }
  expect(caught).toBeInstanceOf(ArtiumError)
  expect((caught as ArtiumError).code).toBe('INVALID_INPUT')
  expect(errors[(caught as ArtiumError).code].exitCode).toBe(2)
  expect((caught as ArtiumError).message).not.toContain('val')
  expect((caught as ArtiumError).next).toContain('--name')

  expect(() => parseCommandArgs([`--password=${canary}`], { flags: {}, usage: 'test' })).toThrowError(ArtiumError)
  expect(() => parseCommandArgs(['--name', 'a', '--name', 'b'], { flags: { '--name': 'string' }, usage: 'test' })).toThrowError(ArtiumError)
})
