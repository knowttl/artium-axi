import { spawn } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'

const imageName = 'ghcr.io/knowttl/artium-axi'
const oldDigest = `sha256:${'a'.repeat(64)}`
const newDigest = `sha256:${'b'.repeat(64)}`
const commit = 'c'.repeat(40)
const newRef = `${imageName}@${newDigest}`
const oldRef = `${imageName}@${oldDigest}`
const updater = resolve('scripts/host-update/update.mjs')

type Fault = 'health' | 'version' | 'backup' | 'attestation'

let root: string
let url: string
let server: Server
let world: {
  running: string
  up: boolean
  faults: Set<Fault>
  published: boolean
  startFails: boolean
  calls: string[][]
  hold?: { command: string, reached: () => void, released: Promise<void> }
}

const path = (...parts: string[]) => join(root, ...parts)
const versionOf = (ref: string) => ref === newRef ? '0.0.2' : '0.0.1'

function docker(args: string[]): { status?: number, stdout?: string } {
  const override = path('compose', 'compose.override.yaml')
  const content = existsSync(override) ? readFileSync(override, 'utf8') : ''
  const configured = content.startsWith('{') ? JSON.parse(content).services.artium.image : 'artium-axi:local'
  const [first, second] = args
  if (first === 'compose' && second === 'ps') return { stdout: 'container-1\n' }
  if (first === 'compose' && second === 'config') return { stdout: JSON.stringify({ services: { artium: { image: configured } } }) }
  if (first === 'compose' && second === 'stop') { world.up = false; return {} }
  if (first === 'compose' && second === 'up') {
    if (world.startFails) return { status: 1 }
    world.running = configured
    world.up = true
    return {}
  }
  if (first === 'inspect' && args[2] === '{{.Config.Image}}') return { stdout: world.running }
  if (first === 'inspect') return { stdout: args[2] === '{{.Image}}' ? `sha256:${(world.running === newRef ? 'e' : 'd').repeat(64)}` : '10001' }
  if (first === 'image' && second === 'inspect') {
    if (args[3] === '{{json .RepoDigests}}') return { stdout: JSON.stringify([world.running]) }
    return { stdout: JSON.stringify({ 'org.opencontainers.image.version': '0.0.2',
      'org.opencontainers.image.source': 'https://github.com/knowttl/artium-axi', 'org.opencontainers.image.revision': commit }) }
  }
  if (first === 'buildx') return { stdout: `${newDigest}\n` }
  if (first === 'pull') return {}
  if (first === 'run') {
    if (world.faults.has('backup')) return { status: 1 }
    const target = args.at(-1)!.replace('/backups/', '')
    writeFileSync(path('backups', target), `${world.up ? 'live' : 'stopped'}:${readFileSync(path('volume', 'artium.db'), 'utf8')}`)
    return { stdout: 'backup:\n  status: completed\n  key_id: "0123abcd"\n' }
  }
  return { status: 64 }
}

async function handle(request: IncomingMessage, response: ServerResponse) {
  const send = (status: number, body: unknown, headers: Record<string, string> = {}) =>
    response.writeHead(status, headers).end(typeof body === 'string' ? body : JSON.stringify(body))
  if (request.url === '/exec') {
    let body = ''
    for await (const chunk of request) body += chunk
    const [command, ...args] = JSON.parse(body) as string[]
    world.calls.push([command!, ...args])
    const result = command === 'gh' ? { status: world.faults.has('attestation') ? 1 : 0 } : docker(args)
    const hold = world.hold
    if (hold && args.slice(0, 2).join(' ').startsWith(hold.command)) {
      world.hold = undefined
      hold.reached()
      await hold.released
    }
    return send(200, { status: result.status ?? 0, stdout: result.stdout ?? '' })
  }
  if (request.url === '/api/releases/latest') {
    return send(200, { tag_name: 'v0.0.2',
      assets: world.published ? [{ name: 'image.json', browser_download_url: `${url}/image.json` }] : [] })
  }
  if (request.url === '/api/commits/v0.0.2') return send(200, { sha: commit })
  if (request.url === '/image.json') return send(200, { image: imageName, tag: 'v0.0.2', digest: newDigest, revision: commit })
  const unhealthy = !world.up || world.running === newRef && world.faults.has('health')
  if (request.url === '/health/ready') return send(unhealthy ? 503 : 200, { status: 'ok' })
  if (request.url === '/cli/artium-axi.mjs.sha256') {
    if (!world.up) return send(503, '')
    const version = world.faults.has('version') && world.running === newRef ? '0.0.1' : versionOf(world.running)
    return send(200, '', { 'x-artium-cli-version': version })
  }
  return send(404, '')
}

beforeEach(async () => {
  root = mkdtempSync(join(tmpdir(), 'artium-host-update-'))
  for (const directory of ['bin', 'compose', 'backups', 'volume']) mkdirSync(path(directory))
  writeFileSync(path('volume', 'artium.db'), 'synthetic settings')
  for (const command of ['docker', 'gh']) {
    writeFileSync(path('bin', command), `#!/usr/bin/env node
fetch(process.env.FAKE_URL + '/exec', { method: 'POST', body: JSON.stringify(['${command}', ...process.argv.slice(2)]) })
  .then(response => response.json()).then(({ status, stdout }) => { process.stdout.write(stdout); process.exitCode = status })
`)
    chmodSync(path('bin', command), 0o755)
  }
  world = { running: oldRef, up: true, faults: new Set(), published: true, startFails: false, calls: [] }
  server = createServer((request, response) => { void handle(request, response) })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  writeFileSync(path('update.env'), [
    `ARTIUM_UPDATE_COMPOSE_DIR=${path('compose')}`,
    'ARTIUM_UPDATE_SERVICE=artium',
    `ARTIUM_UPDATE_HEALTH_URL=${url}/health/ready`,
    `ARTIUM_UPDATE_NOTIFY_COMMAND="printf '%s\\n' >>${path('notified')}"`,
    `ARTIUM_UPDATE_STATE_DIR=${path('state')}`,
    `ARTIUM_UPDATE_BACKUP_DIR=${path('backups')}`,
    `ARTIUM_UPDATE_RELEASE_API_URL=${url}/api`,
    'ARTIUM_UPDATE_HEALTH_TIMEOUT_SECONDS=1',
  ].join('\n'))
})

afterEach(async () => {
  server.closeAllConnections()
  await new Promise(done => server.close(done))
  rmSync(root, { recursive: true, force: true })
})

function start() {
  const child = spawn(process.execPath, [updater, '--config', path('update.env')], {
    env: { ...process.env, PATH: `${path('bin')}:${process.env.PATH}`, FAKE_URL: url }, stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr.on('data', chunk => { stderr += chunk })
  const finished = new Promise<{ status: number | null, stderr: string }>(done => child.on('close', status => done({ status, stderr })))
  return { child, finished }
}

function holdAt(command: string) {
  let reached!: () => void
  let release!: () => void
  const arrived = new Promise<void>(done => { reached = done })
  world.hold = { command, reached, released: new Promise<void>(done => { release = done }) }
  return { arrived, release }
}

const events = () => readFileSync(path('state', 'deploy.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line))
const notified = () => existsSync(path('notified')) ? readFileSync(path('notified'), 'utf8').trim().split('\n') : []
const pinned = () => JSON.parse(readFileSync(path('compose', 'compose.override.yaml'), 'utf8')).services.artium.image
const swaps = () => world.calls.filter(call => call[2] === 'up' || call[2] === 'stop' || call[1] === 'run')
const backups = () => readdirSync(path('backups'))

test('a newer release is backed up while stopped, verified, pinned by digest and recorded', async () => {
  expect((await start().finished).status).toBe(0)
  expect(world.running).toBe(newRef)
  expect(pinned()).toBe(newRef)
  expect(world.up).toBe(true)
  expect(swaps().map(call => call[1] === 'run' ? 'backup' : call[2])).toEqual(['stop', 'backup', 'up'])
  expect(readFileSync(path('backups', backups()[0]!), 'utf8')).toBe('stopped:synthetic settings')
  expect(events()).toEqual([expect.objectContaining({ release: 'v0.0.2', digest: newDigest, previous_digest: oldDigest,
    result: 'deployed', key_id: '0123abcd', backup: path('backups', backups()[0]!) })])
  expect(Date.parse(events()[0].finished_at)).toBeGreaterThanOrEqual(Date.parse(events()[0].started_at))
  expect(world.calls).toContainEqual(['gh', 'attestation', 'verify', `oci://${newRef}`, '--repo', 'knowttl/artium-axi',
    '--signer-workflow', 'knowttl/artium-axi/.github/workflows/release-please.yml', '--source-digest', commit])
  const backup = world.calls.find(call => call[1] === 'run')!
  expect(backup.join(' ')).toContain('--network none --read-only --tmpfs /tmp --volumes-from container-1')
  expect(backup.slice(-4)).toEqual(['artium-axi-server', 'backup', '--out', `/backups/${backups()[0]}`])
  expect(notified()).toEqual([])
})

test('the data volume is only touched by the backup command', async () => {
  world.faults.add('health')
  await start().finished
  expect(readFileSync(path('volume', 'artium.db'), 'utf8')).toBe('synthetic settings')
  const composeCommands = new Set(world.calls.filter(call => call[1] === 'compose').map(call => call[2]))
  expect([...composeCommands].sort()).toEqual(['config', 'ps', 'stop', 'up'])
  expect(world.calls.filter(call => call[0] === 'docker' && ['volume', 'rm', 'system'].includes(call[1]!))).toEqual([])
})

test.each([
  ['version', 'version verification failed: expected 0.0.2, server reports 0.0.1'],
  ['health', 'health check did not become ready in time'],
] as const)('a %s failure restores the previous digest, notifies and is not retried', async (fault, cause) => {
  world.faults.add(fault)
  expect((await start().finished).status).toBe(1)
  expect(world.running).toBe(oldRef)
  expect(pinned()).toBe(oldRef)
  expect(world.up).toBe(true)
  expect(events()).toEqual([expect.objectContaining({ release: 'v0.0.2', digest: newDigest, previous_digest: oldDigest,
    result: 'rolled_back', cause })])
  expect(notified()).toEqual([cause])

  const stopped = swaps().length
  expect((await start().finished).status).toBe(0)
  expect(swaps()).toHaveLength(stopped)
  expect(events()[1]).toMatchObject({ release: 'v0.0.2', result: 'skipped', cause: 'this release already failed to deploy' })
})

test.each([
  ['compose up', undefined, 'deployed', 0, newRef],
  ['compose up', 'health', 'rolled_back', 1, oldRef],
  ['compose stop', undefined, 'rolled_back', 1, oldRef],
] as const)('a run killed during %s with fault %s is settled by the next run', async (command, fault, result, status, ref) => {
  if (fault) world.faults.add(fault)
  const hold = holdAt(command)
  const first = start()
  await hold.arrived
  first.child.kill('SIGKILL')
  await first.finished
  hold.release()
  expect(existsSync(path('state', 'pending.json'))).toBe(true)

  expect((await start().finished).status).toBe(status)
  expect(world.running).toBe(ref)
  expect(world.up).toBe(true)
  expect(events()).toEqual([expect.objectContaining({ release: 'v0.0.2', previous_digest: oldDigest, result })])
  expect(existsSync(path('state', 'pending.json'))).toBe(false)
})

test('replaying the release that is already running records current and changes nothing', async () => {
  await start().finished
  const before = swaps().length
  expect((await start().finished).status).toBe(0)
  expect(swaps()).toHaveLength(before)
  expect(backups()).toHaveLength(1)
  expect(events()[1]).toMatchObject({ release: 'v0.0.2', digest: newDigest, previous_digest: newDigest, result: 'current' })
})

test('a concurrent run records a skip while the first holds the host lock', async () => {
  const hold = holdAt('pull')
  const first = start()
  await hold.arrived
  expect((await start().finished).status).toBe(0)
  expect(events()).toEqual([expect.objectContaining({ result: 'skipped', cause: 'another updater run holds the lock' })])
  hold.release()
  expect((await first.finished).status).toBe(0)
  expect(events().map(event => event.result)).toEqual(['skipped', 'deployed'])
  expect(swaps().filter(call => call[2] === 'up')).toHaveLength(1)
})

test('a failed backup restarts the previous image without deploying and is retried later', async () => {
  world.faults.add('backup')
  expect((await start().finished).status).toBe(1)
  expect(world.running).toBe(oldRef)
  expect(world.up).toBe(true)
  expect(events()[0]).toMatchObject({ result: 'failed', cause: 'backup failed with exit status 1' })

  world.faults.clear()
  expect((await start().finished).status).toBe(0)
  expect(world.running).toBe(newRef)
})

test('a failed attestation never stops the running server', async () => {
  world.faults.add('attestation')
  expect((await start().finished).status).toBe(1)
  expect(swaps()).toEqual([])
  expect(events()).toEqual([expect.objectContaining({ result: 'failed', cause: 'attestation verification failed with exit status 1' })])
})

test('a release without an image record waits without notifying', async () => {
  world.published = false
  expect((await start().finished).status).toBe(0)
  expect(swaps()).toEqual([])
  expect(events()).toEqual([expect.objectContaining({ result: 'skipped', cause: 'the release has no image record yet' })])
  expect(notified()).toEqual([])
})

test('a failed rollback is recorded and retried until the previous image starts', async () => {
  world.startFails = true
  expect((await start().finished).status).toBe(1)
  expect(events()[0]).toMatchObject({ result: 'rollback_failed' })
  expect(world.up).toBe(false)

  world.startFails = false
  expect((await start().finished).status).toBe(1)
  expect(world.running).toBe(oldRef)
  expect(world.up).toBe(true)
  expect(events()[1]).toMatchObject({ result: 'rolled_back', cause: 'previous run was interrupted' })
})

test('an operator override file is left untouched and blocks the deploy', async () => {
  const content = 'services:\n  artium:\n    mem_limit: 8g\n'
  writeFileSync(path('compose', 'compose.override.yaml'), content)
  expect((await start().finished).status).toBe(1)
  expect(readFileSync(path('compose', 'compose.override.yaml'), 'utf8')).toBe(content)
  expect(swaps()).toEqual([])
  expect(events()[0]).toMatchObject({ result: 'failed', cause: 'compose.override.yaml exists and was not written by the updater' })
})
