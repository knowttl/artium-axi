import { execFileSync } from 'node:child_process'
import { chmodSync, closeSync, existsSync, mkdtempSync, openSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { afterEach, beforeEach, expect, test } from 'vitest'
import {
  createAdminOutputGuard,
  readPrivateSecretFile,
  readSecretFromFd,
  readSecrets,
  rejectArgvSecrets,
} from '../src/cli/secrets.js'
import { ArtiumError, errors } from '../src/shared/errors.js'

let directory: string

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'artium-admin-secrets-'))
})

afterEach(() => {
  rmSync(directory, { recursive: true, force: true })
})

function writeSecret(name: string, content: string, mode = 0o600): string {
  const path = join(directory, name)
  writeFileSync(path, content, { mode })
  chmodSync(path, mode)
  return path
}

test('readPrivateSecretFile reads valid 0600 file, trims one trailing newline, and never unlinks it', () => {
  const canary = 'CANARY-secret-value-123'
  const file = writeSecret('secret.txt', `${canary}\n`)
  expect(readPrivateSecretFile(file)).toBe(canary)
  expect(readPrivateSecretFile(file, { raw: true })).toBe(`${canary}\n`)
  expect(existsSync(file)).toBe(true)
})

test('readPrivateSecretFile rejects symlink, FIFO, wrong owner, mode 0644, and oversize files with exit 2', () => {
  const canary = 'CANARY-never-read-999'
  const target = writeSecret('real.txt', canary, 0o600)
  const link = join(directory, 'link.txt')
  symlinkSync(target, link)

  const fifo = join(directory, 'fifo.pipe')
  execFileSync('mkfifo', ['-m', '0600', fifo])

  const loose = writeSecret('loose.txt', canary, 0o644)
  const oversized = writeSecret('big.txt', 'a'.repeat(65 * 1024), 0o600)
  const pemSized = writeSecret('pem.txt', 'b'.repeat(128 * 1024), 0o600)

  const cases: { name: string, run: () => string, message: RegExp }[] = [
    { name: 'symlink', run: () => readPrivateSecretFile(link), message: /symbolic link/i },
    { name: 'fifo', run: () => readPrivateSecretFile(fifo), message: /regular file/i },
    { name: 'wrong owner', run: () => readPrivateSecretFile(target, { ownerUid: (process.getuid?.() ?? 0) + 1 }), message: /owned by/i },
    { name: 'mode 0644', run: () => readPrivateSecretFile(loose), message: /0600/i },
    { name: 'oversize', run: () => readPrivateSecretFile(oversized), message: /maximum size/i },
  ]

  for (const item of cases) {
    let caught: unknown
    try { item.run() } catch (error) { caught = error }
    expect(caught, item.name).toBeInstanceOf(ArtiumError)
    const err = caught as ArtiumError
    expect(err.code, item.name).toBe('INVALID_INPUT')
    expect(errors[err.code].exitCode, item.name).toBe(2)
    expect(err.message, item.name).toMatch(item.message)
    expect(err.message, item.name).not.toContain(canary)
    expect(err.next, item.name).not.toContain(canary)
  }

  expect(readPrivateSecretFile(pemSized, { maxBytes: 256 * 1024 })).toHaveLength(128 * 1024)
  expect(existsSync(target)).toBe(true)
  expect(existsSync(loose)).toBe(true)
})

test('readSecrets supports --secret-file, --secrets-json-file, --secret-stdin, --secrets-json-stdin, --secret-fd, object JSON, and --prompt-secrets', async () => {
  const canaryA = 'CANARY-secret-alpha'
  const canaryB = 'CANARY-secret-beta'
  const fileA = writeSecret('a.txt', `${canaryA}\n`)
  const jsonFile = writeSecret('multi.json', JSON.stringify({ clientSecret: canaryA, auth: { token: canaryB } }))

  const fromFile = await readSecrets([{ name: 'clientSecret' }], { secretFiles: [`clientSecret=${fileA}`] })
  expect(fromFile.values).toEqual({ clientSecret: canaryA })
  expect(fromFile.rawSecrets).toContain(canaryA)

  const fromJson = await readSecrets([{ name: 'clientSecret' }, { name: 'auth', type: 'object' }], { secretsJsonFile: jsonFile })
  expect(fromJson.values).toEqual({ clientSecret: canaryA, auth: { token: canaryB } })
  expect(fromJson.rawSecrets).toContain(canaryA)
  expect(fromJson.rawSecrets).toContain(canaryB)

  const objectFile = writeSecret('auth.json', JSON.stringify({ bearer: canaryB }))
  const fromObjectFile = await readSecrets([{ name: 'auth', type: 'object' }], { secretFiles: [`auth=${objectFile}`] })
  expect(fromObjectFile.values).toEqual({ auth: { bearer: canaryB } })

  const pipe = new PassThrough()
  pipe.end(`${canaryA}\n`)
  const fromStdin = await readSecrets([{ name: 'password' }], { secretStdin: 'password', stdin: pipe })
  expect(fromStdin.values).toEqual({ password: canaryA })

  const jsonPipe = new PassThrough()
  jsonPipe.end(JSON.stringify({ password: canaryB }))
  const fromJsonStdin = await readSecrets([{ name: 'password' }], { secretsJsonStdin: true, stdin: jsonPipe })
  expect(fromJsonStdin.values).toEqual({ password: canaryB })

  const fd = openSync(fileA, 'r')
  try {
    expect(fd).toBeGreaterThanOrEqual(3)
    const fromFd = await readSecrets([{ name: 'clientSecret' }], { secretFds: [`clientSecret=${fd}`] })
    expect(fromFd.values).toEqual({ clientSecret: canaryA })
  } finally {
    closeSync(fd)
  }

  await expect(readSecretFromFd('2')).rejects.toMatchObject({ code: 'INVALID_INPUT' })

  const ttyPipe = Object.assign(new PassThrough(), { isTTY: true })
  await expect(readSecrets([{ name: 'password' }], { secretStdin: 'password', stdin: ttyPipe })).rejects.toMatchObject({ code: 'INVALID_INPUT' })

  const stalledPipe = new PassThrough()
  await expect(readSecrets([{ name: 'password' }], { secretStdin: 'password', stdin: stalledPipe, stdinTimeoutMs: 30 })).rejects.toMatchObject({ code: 'INVALID_INPUT' })
  stalledPipe.end()

  const dryPrompt = await readSecrets([{ name: 'password', required: true }], { promptSecrets: true, dryRun: true, stdin: new PassThrough(), stderr: new PassThrough() })
  expect(dryPrompt.values).toEqual({})

  const fakeStdin = Object.assign(new PassThrough(), { isTTY: true, setRawMode: () => {} })
  const fakeStderr = Object.assign(new PassThrough(), { isTTY: true })
  let stderrText = ''
  fakeStderr.on('data', chunk => { stderrText += chunk.toString('utf8') })
  const promptPromise = readSecrets([{ name: 'password', label: 'Password', required: true }], {
    promptSecrets: true,
    stdin: fakeStdin,
    stderr: fakeStderr,
  })
  fakeStdin.write(`${canaryA}\r`)
  const prompted = await promptPromise
  expect(prompted.values).toEqual({ password: canaryA })
  expect(stderrText).toContain('Password: ')
  expect(stderrText).not.toContain(canaryA)
})

test('rejectArgvSecrets refuses inline secret flags and --field secret keys without echoing canary', () => {
  const canary = 'CANARY-argv-secret-777'
  const badArgvs = [
    ['users', 'create', `--password=${canary}`],
    ['instances', 'create', 'falcon-axi', 'prod', `--client-secret=${canary}`],
    ['instances', 'create', 'falcon-axi', 'prod', '--field', `clientSecret=${canary}`],
    ['instances', 'create', 'falcon-axi', 'prod', `--field=password=${canary}`],
    ['instances', 'create', 'falcon-axi', 'prod', `--api-key=${canary}`],
    ['instances', 'create', 'falcon-axi', 'prod', `--private-key=${canary}`],
  ]

  for (const argv of badArgvs) {
    let caught: unknown
    try { rejectArgvSecrets(argv) } catch (error) { caught = error }
    expect(caught, argv.join(' ')).toBeInstanceOf(ArtiumError)
    const err = caught as ArtiumError
    expect(err.code).toBe('INVALID_INPUT')
    expect(errors[err.code].exitCode).toBe(2)
    expect(err.message).not.toContain(canary)
    expect(err.next).not.toContain(canary)
  }

  expect(() => rejectArgvSecrets([
    'instances', 'create', 'rest-axi', 'demo',
    '--field', 'tokenUrl=https://example.invalid/token',
    '--field', 'clientId=demo-client',
    '--secret-file', 'clientSecret=/tmp/secret',
    '--prompt-secrets',
  ])).not.toThrow()
})

test('createAdminOutputGuard fails closed with SECRET_IN_OUTPUT before writing seeded secrets to stdout or stderr', () => {
  const canarySecret = 'CANARY-guard-secret-555'
  const canaryToken = 'CANARY-access-token-888'
  const canaryTicket = 'CANARY-reauth-ticket-999'
  const written: { stream: string, text: string }[] = []
  const guard = createAdminOutputGuard([canarySecret, canaryToken], (stream, text) => written.push({ stream, text }))
  guard.addSecrets([canaryTicket])

  guard.write('stdout', 'status: ok\n')
  expect(written).toEqual([{ stream: 'stdout', text: 'status: ok\n' }])

  expect(() => guard.write('stdout', `leaked: ${canarySecret}\n`)).toThrowError(ArtiumError)
  expect(() => guard.write('stderr', `ticket: ${canaryTicket}\n`)).toThrowError(ArtiumError)
  expect(() => guard.write('stdout', `encoded: ${Buffer.from(canaryToken).toString('base64')}\n`)).toThrowError(ArtiumError)

  const allWritten = written.map(entry => entry.text).join('')
  expect(allWritten).not.toContain(canarySecret)
  expect(allWritten).not.toContain(canaryToken)
  expect(allWritten).not.toContain(canaryTicket)
})
