import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'

const imageName = 'ghcr.io/knowttl/artium-axi'
const repository = 'knowttl/artium-axi'
const updater = resolve('scripts/host-update/update.mjs')
const opts = { concurrency: true, timeout: 120_000 }

const versionOf = patch => `0.0.${patch}`
const tagOf = patch => `v${versionOf(patch)}`
const digestOf = patch => `sha256:${String(patch).repeat(64)}`
const refOf = patch => `${imageName}@${digestOf(patch)}`
const commitOf = patch => String(patch).repeat(40)
const patchOf = text => Number(/0\.0\.(\d)$/.exec(text)?.[1] ?? /@sha256:(\d)/.exec(text)?.[1])
const oldRef = refOf(1)
const oldDigest = digestOf(1)
const newRef = refOf(2)
const newDigest = digestOf(2)

const mountedVolume = args => args.map(arg => /^type=volume,source=([^,]+),target=\/data/.exec(arg)?.[1]).find(Boolean)

async function createHarness(t) {
  const root = mkdtempSync(join(tmpdir(), 'artium-host-update-'))
  const path = (...parts) => join(root, ...parts)
  for (const directory of ['bin', 'compose', 'backups', 'volume']) mkdirSync(path(directory))
  writeFileSync(path('volume', 'artium.db'), 'synthetic settings')
  for (const command of ['docker', 'gh']) {
    writeFileSync(path('bin', command), `#!/bin/sh
rs=$(printf '\\036')
res=$(printf '%s\\0' '${command}' "$@" | curl -sS --data-binary @- "$FAKE_URL/exec")
code=\${res%%"$rs"*}
rest=\${res#*"$rs"}
out=\${rest%%"$rs"*}
err=\${rest#*"$rs"}
[ -n "$out" ] && printf '%s' "$out"
[ -n "$err" ] && printf '%s' "$err" >&2
exit "\${code:-1}"
`)
    chmodSync(path('bin', command), 0o755)
  }
  writeFileSync(path('key'), Buffer.alloc(32, 0x42), { mode: 0o644 })
  const world = {
    releases: [2], unrecorded: new Set(), running: oldRef, volume: 'data', schemas: new Map([['data', 1]]),
    backups: new Map(), container: true, up: true, migrates: false, faults: new Set(), startFails: false, calls: [],
    groups: [], keyGroup: null, stderrByFault: new Map(),
  }

  function override() {
    const file = path('compose', 'compose.override.yaml')
    const content = existsSync(file) ? readFileSync(file, 'utf8') : ''
    const service = content.startsWith('{') ? JSON.parse(content).services.artium : undefined
    return { image: service?.image ?? 'artium-axi:local', volume: service?.volumes?.[0]?.source ?? 'data' }
  }

  const supportedSchema = () => patchOf(world.running) > 1 && world.migrates ? 2 : 1
  const serving = () => world.container && world.up && world.schemas.get(world.volume) <= supportedSchema() &&
    !(world.faults.has('health') && world.running !== oldRef)

  function addedGroups(args) {
    const groups = []
    for (let i = 0; i < args.length - 1; i += 1) {
      if (args[i] === '--group-add') groups.push(args[i + 1])
    }
    return groups
  }

  function canReadKey(args) {
    if (!world.keyGroup) return true
    const mode = statSync(path('key')).mode & 0o777
    if ((mode & 0o004) !== 0) return true
    return (mode & 0o040) !== 0 && addedGroups(args).includes(world.keyGroup)
  }

  function oneShot(args) {
    if (args.includes('chmod')) return {}
    const backup = basename(args.at(-1))
    if (args.includes('restore')) {
      if (world.faults.has('restore')) return { status: 1, stderr: world.stderrByFault.get('restore') }
      if (!canReadKey(args)) return { status: 1, stderr: "Error: EACCES: permission denied, open '/run/secrets/artium_master_key'\n" }
      readFileSync(path('key'))
      world.schemas.set(mountedVolume(args), world.backups.get(backup))
      return {}
    }
    if (world.faults.has('backup')) return { status: 1, stderr: world.stderrByFault.get('backup') }
    if (!canReadKey(args)) return { status: 1, stderr: "Error: EACCES: permission denied, open '/run/secrets/artium_master_key'\n" }
    readFileSync(path('key'))
    world.backups.set(backup, world.schemas.get(world.volume))
    writeFileSync(path('backups', backup), `${world.up ? 'live' : 'stopped'}:${readFileSync(path('volume', 'artium.db'), 'utf8')}`)
    return { stdout: 'backup:\n  status: completed\n  key_id: "0123abcd"\n' }
  }

  function docker(args) {
    const configured = override()
    const [first, second] = args
    if (first === 'compose' && second === 'ps') return { stdout: world.container ? 'container-1\n' : '' }
    if (first === 'compose' && second === 'config') {
      return { stdout: JSON.stringify({ services: { artium: { image: configured.image,
        volumes: [{ type: 'volume', source: configured.volume, target: '/data' }] } } }) }
    }
    if (first === 'compose' && second === 'stop') { world.up = false; return {} }
    if (first === 'compose' && second === 'up') {
      if (world.startFails) return { status: 1 }
      Object.assign(world, { running: configured.image, volume: configured.volume, container: true, up: true })
      if (patchOf(world.running) > 1 && world.migrates) world.schemas.set(world.volume, 2)
      return {}
    }
    if (first === 'inspect') {
      if (!world.container) return { status: 1 }
      if (args[2] === '{{.Config.Image}}') return { stdout: world.running }
      if (args[2] === '{{json .HostConfig.GroupAdd}}') return { stdout: world.groups.length ? JSON.stringify(world.groups) : 'null' }
      if (args[2] === '{{json .Mounts}}') {
        return { stdout: JSON.stringify([{ Type: 'volume', Name: world.volume, Destination: '/data' },
          { Type: 'bind', Source: path('key'), Destination: '/run/secrets/artium_master_key' }]) }
      }
      return { stdout: args[2] === '{{.Image}}' ? `sha256:${'d'.repeat(64)}` : '10001' }
    }
    if (first === 'image' && second === 'tag') return {}
    if (first === 'image' && second === 'inspect') {
      if (args[3] === '{{json .RepoDigests}}') return { stdout: JSON.stringify([world.running]) }
      const patch = patchOf(args[4])
      return { stdout: JSON.stringify({ 'org.opencontainers.image.version': versionOf(patch),
        'org.opencontainers.image.source': `https://github.com/${repository}`, 'org.opencontainers.image.revision': commitOf(patch) }) }
    }
    if (first === 'buildx') return { stdout: `${digestOf(patchOf(args[3].split(':v')[1]))}\n` }
    if (first === 'pull') return world.faults.has('pull') ? { status: 1, stderr: world.stderrByFault.get('pull') } : {}
    if (first === 'volume' && second === 'create') { world.schemas.set(args[2], 0); return { stdout: args[2] } }
    if (first === 'run') return oneShot(args)
    return { status: 64 }
  }

  let url = ''
  const releaseOf = patch => ({ tag_name: tagOf(patch), draft: false, prerelease: false,
    assets: world.unrecorded.has(patch) ? [] : [{ name: 'image.json', browser_download_url: `${url}/image/${patch}` }] })

  async function handle(request, response) {
    const send = (status, body, headers = {}) =>
      response.writeHead(status, headers).end(typeof body === 'string' ? body : JSON.stringify(body))
    const { pathname } = new URL(request.url, url)
    if (pathname === '/exec') {
      let body = ''
      for await (const chunk of request) body += chunk
      const [command, ...args] = body.endsWith('\0') ? body.slice(0, -1).split('\0') : JSON.parse(body)
      world.calls.push([command, ...args])
      const result = command === 'gh' ? (args.includes('--help') ? { stdout: '--source-digest' } :
        args[0] === 'auth' ? { status: world.faults.has('signed-out') ? 1 : 0 } :
          { status: world.faults.has('attestation') ? 1 : 0 }) : docker(args)
      const hold = world.hold
      if (hold && args.slice(0, 2).join(' ').startsWith(hold.command)) {
        world.hold = undefined
        hold.reached()
        await hold.released
      }
      if (body.endsWith('\0')) return send(200, `${result.status ?? 0}\x1e${result.stdout ?? ''}\x1e${result.stderr ?? ''}`)
      return send(200, { status: result.status ?? 0, stdout: result.stdout ?? '', stderr: result.stderr ?? '' })
    }
    if (pathname === '/api/releases/latest') return send(200, releaseOf(world.releases.at(-1)))
    if (pathname === '/api/releases') return send(200, [...world.releases].reverse().map(releaseOf))
    const commit = /^\/api\/commits\/v0\.0\.(\d)$/.exec(pathname)
    if (commit) return send(200, { sha: commitOf(Number(commit[1])) })
    const record = /^\/image\/(\d)$/.exec(pathname)
    if (record) {
      const patch = Number(record[1])
      return send(200, { image: imageName, tag: tagOf(patch), digest: digestOf(patch), revision: commitOf(patch) })
    }
    if (pathname === '/health/ready') return send(serving() ? 200 : 503, { status: 'ok' })
    if (pathname === '/cli/artium-axi.mjs.sha256') {
      if (!serving()) return send(503, '')
      const version = world.faults.has('version') && world.running !== oldRef ? versionOf(1) : versionOf(patchOf(world.running))
      return send(200, '', { 'x-artium-cli-version': version })
    }
    return send(404, '')
  }

  const server = createServer((request, response) => { void handle(request, response) })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  url = `http://127.0.0.1:${server.address().port}`
  writeFileSync(path('update.env'), [
    `ARTIUM_UPDATE_GH=${path('bin', 'gh')}`,
    `ARTIUM_UPDATE_COMPOSE_DIR=${path('compose')}`,
    'ARTIUM_UPDATE_SERVICE=artium',
    `ARTIUM_UPDATE_HEALTH_URL=${url}/health/ready`,
    `ARTIUM_UPDATE_NOTIFY_COMMAND="printf '%s\\n' >>${path('notified')}"`,
    `ARTIUM_UPDATE_STATE_DIR=${path('state')}`,
    `ARTIUM_UPDATE_BACKUP_DIR=${path('backups')}`,
    `ARTIUM_UPDATE_RELEASE_API_URL=${url}/api`,
    'ARTIUM_UPDATE_HEALTH_TIMEOUT_SECONDS=0.05',
  ].join('\n'))

  t.after(async () => {
    server.closeAllConnections()
    await new Promise(done => server.close(done))
    rmSync(root, { recursive: true, force: true })
  })

  function start() {
    const child = spawn(process.execPath, [updater, '--config', path('update.env')], {
      env: { PATH: `${path('bin')}:${dirname(process.execPath)}:/usr/bin:/bin`, FAKE_URL: url }, stdio: ['ignore', 'ignore', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', chunk => { stderr += chunk })
    const finished = new Promise(done => child.on('close', status => done({ status, stderr })))
    return { child, finished }
  }

  const exitStatus = async () => (await start().finished).status

  function holdAt(command) {
    let reached, release
    const arrived = new Promise(done => { reached = done })
    world.hold = { command, reached, released: new Promise(done => { release = done }) }
    return { arrived, release }
  }

  async function killAt(command) {
    const hold = holdAt(command)
    const first = start()
    await hold.arrived
    first.child.kill('SIGKILL')
    await first.finished
    hold.release()
  }

  const events = () => readFileSync(path('state', 'deploy.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line))
  const notified = () => existsSync(path('notified')) ? readFileSync(path('notified'), 'utf8').trim().split('\n') : []
  const swaps = () => world.calls.filter(call => call[2] === 'up' || call[2] === 'stop' || call.includes('backup'))
  const backups = () => readdirSync(path('backups'))

  return { path, world, url, override, start, exitStatus, holdAt, killAt, events, notified, swaps, backups }
}

describe('host-update', { concurrency: true }, () => {
  test('a newer release is backed up while stopped, verified, pinned by digest and recorded', opts, async t => {
    const { path, world, override, exitStatus, events, notified, swaps, backups } = await createHarness(t)
    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, newRef)
    assert.equal(override().image, newRef)
    assert.equal(world.up, true)
    assert.deepEqual(swaps().map(call => call[1] === 'run' ? 'backup' : call[2]), ['stop', 'backup', 'up'])
    assert.equal(readFileSync(path('backups', backups()[0]), 'utf8'), 'stopped:synthetic settings')
    assert.equal(events().length, 1)
    assert.partialDeepStrictEqual(events()[0], { release: 'v0.0.2', digest: newDigest, previous_digest: oldDigest,
      result: 'deployed', key_id: '0123abcd', backup: path('backups', backups()[0]) })
    assert.ok(Date.parse(events()[0].finished_at) >= Date.parse(events()[0].started_at))
    assert.deepEqual(world.calls.find(call => call[0] === 'gh' && call[1] === 'attestation' && call[2] === 'verify' && !call.includes('--help')), ['gh', 'attestation', 'verify', `oci://${newRef}`, '--repo', repository,
      '--signer-workflow', `${repository}/.github/workflows/release-please.yml`, '--source-digest', commitOf(2)])
    const backup = world.calls.find(call => call.includes('backup'))
    assert.match(backup.join(' '), /--network none --read-only --tmpfs \/tmp --volumes-from container-1/)
    assert.deepEqual(backup.slice(-4), ['artium-axi-server', 'backup', '--out', `/backups/${backups()[0]}`])
    assert.deepEqual(notified(), [])
  })

  test('the data volume is only touched by the backup command', opts, async t => {
    const { path, world, exitStatus } = await createHarness(t)
    world.faults.add('health')
    await exitStatus()
    assert.equal(readFileSync(path('volume', 'artium.db'), 'utf8'), 'synthetic settings')
    const composeCommands = new Set(world.calls.filter(call => call[1] === 'compose').map(call => call[2]))
    assert.deepEqual([...composeCommands].sort(), ['config', 'ps', 'stop', 'up'])
    assert.deepEqual(world.calls.filter(call => call[1] === 'system' || call[1] === 'rm' || call[2] === 'rm'), [])
  })

  for (const [fault, cause] of [
    ['version', 'version verification failed: expected 0.0.2, server reports 0.0.1'],
    ['health', 'health check did not become ready in time'],
  ]) {
    test(`a ${fault} failure restores the previous digest, notifies and is not retried`, opts, async t => {
      const { world, override, exitStatus, events, notified, swaps } = await createHarness(t)
      world.faults.add(fault)
      assert.equal(await exitStatus(), 1)
      assert.equal(world.running, oldRef)
      assert.equal(override().image, oldRef)
      assert.equal(world.up, true)
      assert.equal(events().length, 1)
      assert.partialDeepStrictEqual(events()[0], { release: 'v0.0.2', digest: newDigest, previous_digest: oldDigest,
        result: 'rolled_back', cause })
      assert.deepEqual(notified(), [cause])

      const swapped = swaps().length
      assert.equal(await exitStatus(), 0)
      assert.equal(swaps().length, swapped)
      assert.partialDeepStrictEqual(events()[1], { release: 'v0.0.2', result: 'skipped', cause: 'this release already failed to deploy' })
    })
  }

  for (const [command, fault, result, status, ref] of [
    ['compose up', undefined, 'deployed', 0, newRef],
    ['compose up', 'health', 'rolled_back', 1, oldRef],
    ['compose stop', undefined, 'rolled_back', 1, oldRef],
  ]) {
    test(`a run killed during ${command} with fault ${fault} is settled by the next run`, opts, async t => {
      const { path, world, exitStatus, killAt, events } = await createHarness(t)
      if (fault) world.faults.add(fault)
      await killAt(command)
      assert.equal(existsSync(path('state', 'pending.json')), true)

      assert.equal(await exitStatus(), status)
      assert.equal(world.running, ref)
      assert.equal(world.up, true)
      assert.equal(events().length, 1)
      assert.partialDeepStrictEqual(events()[0], { release: 'v0.0.2', previous_digest: oldDigest, result })
      assert.equal(existsSync(path('state', 'pending.json')), false)
    })
  }

  test('replaying the release that is already running records current and changes nothing', opts, async t => {
    const { exitStatus, events, swaps, backups } = await createHarness(t)
    await exitStatus()
    const swapped = swaps().length
    assert.equal(await exitStatus(), 0)
    assert.equal(swaps().length, swapped)
    assert.equal(backups().length, 1)
    assert.partialDeepStrictEqual(events()[1], { release: 'v0.0.2', digest: newDigest, previous_digest: newDigest, result: 'current' })
  })

  test('a concurrent run records a skip while the first holds the host lock', opts, async t => {
    const { start, exitStatus, holdAt, events, swaps } = await createHarness(t)
    const hold = holdAt('pull')
    const first = start()
    await hold.arrived
    assert.equal(await exitStatus(), 0)
    assert.equal(events().length, 1)
    assert.partialDeepStrictEqual(events()[0], { result: 'skipped', cause: 'another updater run holds the lock' })
    hold.release()
    assert.equal((await first.finished).status, 0)
    assert.deepEqual(events().map(event => event.result), ['skipped', 'deployed'])
    assert.equal(swaps().filter(call => call[2] === 'up').length, 1)
  })

  test('a failed backup restarts the previous image without deploying and is retried later', opts, async t => {
    const { world, exitStatus, events } = await createHarness(t)
    world.faults.add('backup')
    assert.equal(await exitStatus(), 1)
    assert.equal(world.running, oldRef)
    assert.equal(world.up, true)
    assert.partialDeepStrictEqual(events()[0], { result: 'failed', cause: 'backup failed with exit status 1' })

    world.faults.clear()
    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, newRef)
  })

  test('a failed attestation never stops the running server', opts, async t => {
    const { world, exitStatus, events, swaps } = await createHarness(t)
    world.faults.add('attestation')
    assert.equal(await exitStatus(), 1)
    assert.deepEqual(swaps(), [])
    assert.equal(events().length, 1)
    assert.partialDeepStrictEqual(events()[0], { result: 'failed', cause: 'attestation verification failed with exit status 1' })
  })

  test('a release without an image record waits without notifying', opts, async t => {
    const { world, exitStatus, events, notified, swaps } = await createHarness(t)
    world.unrecorded.add(2)
    assert.equal(await exitStatus(), 0)
    assert.deepEqual(swaps(), [])
    assert.equal(events().length, 1)
    assert.partialDeepStrictEqual(events()[0], { result: 'skipped', cause: 'the release has no image record yet' })
    assert.deepEqual(notified(), [])
  })

  test('a failed rollback is recorded and retried until the previous image starts', opts, async t => {
    const { world, exitStatus, events } = await createHarness(t)
    world.startFails = true
    assert.equal(await exitStatus(), 1)
    assert.partialDeepStrictEqual(events()[0], { result: 'rollback_failed' })
    assert.equal(world.up, false)

    world.startFails = false
    assert.equal(await exitStatus(), 1)
    assert.equal(world.running, oldRef)
    assert.equal(world.up, true)
    assert.partialDeepStrictEqual(events()[1], { result: 'rolled_back', cause: 'previous run was interrupted' })
  })

  test('an operator override file is left untouched and blocks the deploy', opts, async t => {
    const { path, exitStatus, events, swaps } = await createHarness(t)
    const content = 'services:\n  artium:\n    mem_limit: 8g\n'
    writeFileSync(path('compose', 'compose.override.yaml'), content)
    assert.equal(await exitStatus(), 1)
    assert.equal(readFileSync(path('compose', 'compose.override.yaml'), 'utf8'), content)
    assert.deepEqual(swaps(), [])
    assert.partialDeepStrictEqual(events()[0], { result: 'failed', cause: 'compose.override.yaml exists and was not written by the updater' })
  })

  test('recovery recreates the service when the interrupted run left no container', opts, async t => {
    const { path, world, exitStatus, killAt, events } = await createHarness(t)
    await killAt('compose up')
    world.container = false

    assert.equal(await exitStatus(), 1)
    assert.equal(world.container, true)
    assert.equal(world.up, true)
    assert.equal(world.running, oldRef)
    assert.equal(events().length, 1)
    assert.partialDeepStrictEqual(events()[0], { release: 'v0.0.2', result: 'rolled_back' })
    assert.equal(existsSync(path('state', 'pending.json')), false)
  })

  test('releases published between runs are deployed one per run in version order', opts, async t => {
    const { world, exitStatus, events } = await createHarness(t)
    world.releases = [2, 3]

    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, newRef)
    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, refOf(3))
    assert.equal(await exitStatus(), 0)
    assert.deepEqual(events().map(event => [event.release, event.result]),
      [['v0.0.2', 'deployed'], ['v0.0.3', 'deployed'], ['v0.0.3', 'current']])
  })

  test('a release still waiting for its image record holds back newer releases', opts, async t => {
    const { world, exitStatus, events } = await createHarness(t)
    world.releases = [1, 2, 3]
    world.unrecorded.add(2)

    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, oldRef)
    assert.partialDeepStrictEqual(events()[0], { release: 'v0.0.2', result: 'skipped', cause: 'the release has no image record yet' })
  })

  test('releases older than the first image record are passed over', opts, async t => {
    const { world, exitStatus } = await createHarness(t)
    world.releases = [2, 3]
    world.unrecorded.add(2)

    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, refOf(3))
  })

  test('a newer release is deployed after an earlier one failed', opts, async t => {
    const { world, exitStatus } = await createHarness(t)
    world.faults.add('health')
    assert.equal(await exitStatus(), 1)
    world.faults.clear()
    world.releases = [2, 3]

    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, refOf(3))
  })

  test('a failed release that migrated the store is rolled back from the pre-upgrade backup', opts, async t => {
    const { world, exitStatus, events } = await createHarness(t)
    world.migrates = true
    world.faults.add('version')

    assert.equal(await exitStatus(), 1)
    assert.equal(world.running, oldRef)
    assert.equal(world.up, true)
    assert.notEqual(world.volume, 'data')
    assert.equal(world.schemas.get(world.volume), 1)
    assert.equal(world.schemas.get('data'), 2)
    assert.partialDeepStrictEqual(events()[0], { result: 'rolled_back', restored_volume: world.volume })
  })

  test('an upgrade after a restored rollback keeps the service on the restored volume', opts, async t => {
    const { world, exitStatus } = await createHarness(t)
    world.migrates = true
    world.faults.add('version')
    assert.equal(await exitStatus(), 1)
    const restored = world.volume
    world.faults.clear()
    world.releases = [2, 3]

    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, refOf(3))
    assert.equal(world.volume, restored)
  })

  test('an old Node reports the required version before loading the updater', opts, async t => {
    const { path } = await createHarness(t)
    const preload = path('old-node.cjs')
    writeFileSync(preload, "Object.defineProperty(process, 'version', { value: 'v18.19.1' })")
    const result = spawnSync(process.execPath, ['--require', preload, updater, '--config', path('update.env')], { encoding: 'utf8', timeout: 2000 })
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /^artium-axi-update:.*v18\.19\.1.*Node 24.*ARTIUM_UPDATE_NODE.*\n$/)
  })

  for (const [fault, message] of [['missing', /gh.*install/i], ['signed-out', /gh.*sign/i]]) {
    test(`gh ${fault} stops before deployment`, opts, async t => {
      const { path, world, start, swaps } = await createHarness(t)
      if (fault === 'missing') writeFileSync(path('update.env'), `\nARTIUM_UPDATE_GH=${path('missing-gh')}\n`, { flag: 'a' })
      else world.faults.add('signed-out')
      const result = await start().finished
      assert.notEqual(result.status, 0)
      assert.match(result.stderr, message)
      assert.deepEqual(swaps(), [])
    })
  }

  test('the configured gh path is used for checks and verification', opts, async t => {
    const { path, world, exitStatus } = await createHarness(t)
    const gh = path('custom-gh')
    writeFileSync(gh, readFileSync(path('bin', 'gh')))
    chmodSync(gh, 0o755)
    rmSync(path('bin', 'gh'))
    writeFileSync(path('update.env'), `\nARTIUM_UPDATE_GH=${gh}\n`, { flag: 'a' })
    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, newRef)
  })

  test('the runbook prerequisite check enables the timer when node and gh pass', opts, async t => {
    const { path, world, url } = await createHarness(t)
    const runbook = readFileSync(resolve('docs/runbook.md'), 'utf8')
    const blocks = [...runbook.matchAll(/```sh\n([\s\S]*?)\n```/g)].map(match => match[1])
    const snippet = blocks.find(block => block.includes('systemctl enable --now artium-axi-update.timer'))
    assert.ok(snippet)
    writeFileSync(path('update.env'), `\nARTIUM_UPDATE_NODE=${process.execPath}\n`, { flag: 'a' })
    writeFileSync(path('bin', 'sudo'), '#!/bin/sh\nexec "$@"\n')
    chmodSync(path('bin', 'sudo'), 0o755)
    writeFileSync(path('bin', 'systemctl'), '#!/bin/sh\nprintf \'%s\\n\' "$*" > "$SYSTEMCTL_LOG"\n')
    chmodSync(path('bin', 'systemctl'), 0o755)
    const command = snippet.replaceAll('/etc/artium-axi/update.env', path('update.env'))
    const child = spawn('sh', ['-c', command], {
      env: { PATH: `${path('bin')}:${dirname(process.execPath)}:/usr/bin:/bin`, FAKE_URL: url, SYSTEMCTL_LOG: path('systemctl.log') },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', chunk => { stderr += chunk })
    const status = await new Promise(done => child.on('close', done))
    assert.equal(status, 0, stderr)
    assert.equal(readFileSync(path('systemctl.log'), 'utf8').trim(), 'enable --now artium-axi-update.timer')
    assert.deepEqual(world.calls, [
      ['gh', 'attestation', 'verify', '--help'],
      ['gh', 'auth', 'status', '--hostname', 'github.com'],
    ])
  })

  test('backup one-shot keeps the service container supplementary groups to read a group-only key', opts, async t => {
    const { path, world, exitStatus, events, backups } = await createHarness(t)
    chmodSync(path('key'), 0o640)
    world.groups = ['999', '10002']
    world.keyGroup = '999'

    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, newRef)
    assert.equal(backups().length, 1)
    assert.partialDeepStrictEqual(events()[0], { release: 'v0.0.2', result: 'deployed', key_id: '0123abcd' })
    const backup = world.calls.find(call => call[0] === 'docker' && call[1] === 'run')
    assert.ok(backup)
    assert.match(backup.join(' '), /--user 10001/)
    assert.match(backup.join(' '), /--group-add 999/)
    assert.match(backup.join(' '), /--group-add 10002/)
  })

  test('rollback and crash recovery one-shots keep the service container user and supplementary groups', opts, async t => {
    const { path, world, exitStatus, events } = await createHarness(t)
    chmodSync(path('key'), 0o640)
    world.groups = ['999', '10002']
    world.keyGroup = '999'
    world.migrates = true
    world.faults.add('version')

    assert.equal(await exitStatus(), 1)
    assert.equal(world.running, oldRef)
    assert.equal(world.schemas.get(world.volume), 1)
    assert.partialDeepStrictEqual(events()[0], { result: 'rolled_back', restored_volume: world.volume })
    const oneShots = world.calls.filter(call => call[0] === 'docker' && call[1] === 'run')
    assert.equal(oneShots.length, 3)
    for (const call of oneShots) {
      assert.match(call.join(' '), /--user 10001/)
      assert.match(call.join(' '), /--group-add 999/)
      assert.match(call.join(' '), /--group-add 10002/)
    }
  })

  test('interrupted run recovery keeps supplementary groups for restore', opts, async t => {
    const { path, world, exitStatus, killAt, events } = await createHarness(t)
    chmodSync(path('key'), 0o640)
    world.groups = ['999']
    world.keyGroup = '999'
    world.migrates = true
    world.faults.add('health')
    await killAt('compose up')

    assert.equal(await exitStatus(), 1)
    assert.equal(world.running, oldRef)
    assert.equal(world.schemas.get(world.volume), 1)
    assert.partialDeepStrictEqual(events()[0], { result: 'rolled_back', restored_volume: world.volume })
  })

  test('a failed docker step records a redacted stderr tail in deploy.jsonl and retries cleanly', opts, async t => {
    const { world, exitStatus, events, notified } = await createHarness(t)
    world.faults.add('backup')
    world.stderrByFault.set('backup', [
      'earlier line outside tail 1',
      'earlier line outside tail 2',
      'earlier line outside tail 3',
      '-----BEGIN PRIVATE KEY-----',
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7',
      '-----END PRIVATE KEY-----',
      'ARTIUM_AXI_MASTER_KEY=synthetic-master-key-env-secret',
      'Authorization: Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyz',
      'key material k7X9pQ2mR5vW8yZ1bN4cF6hJ0lM3nP7qS9tV2wX5yZ8= rejected',
      "Error: EACCES: permission denied, open '/run/secrets/artium_master_key'",
    ].join('\n') + '\n')

    assert.equal(await exitStatus(), 1)
    assert.equal(world.running, oldRef)
    assert.equal(world.up, true)
    assert.equal(events()[0].result, 'failed')
    const cause = events()[0].cause
    assert.match(cause, /^backup failed with exit status 1: /)
    assert.ok(cause.includes("EACCES: permission denied, open '/run/secrets/artium_master_key'"), cause)
    assert.ok(cause.includes('[redacted]'), cause)
    assert.ok(!cause.includes('earlier line outside tail 1'), cause)
    assert.ok(!cause.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'), cause)
    assert.ok(!cause.includes('synthetic-master-key-env-secret'), cause)
    assert.ok(!cause.includes('ghp_1234567890abcdefghijklmnopqrstuvwxyz'), cause)
    assert.ok(!cause.includes('k7X9pQ2mR5vW8yZ1bN4cF6hJ0lM3nP7qS9tV2wX5yZ8='), cause)
    assert.deepEqual(notified(), [cause])

    world.faults.clear()
    world.stderrByFault.clear()
    assert.equal(await exitStatus(), 0)
    assert.equal(world.running, newRef)
  })

  test('any failed docker step includes its redacted stderr tail in deploy.jsonl', opts, async t => {
    const { world, exitStatus, events } = await createHarness(t)
    world.faults.add('pull')
    world.stderrByFault.set('pull', 'Error response from daemon: Get "https://ops:registrysecret99@ghcr.io/v2/": unauthorized\n')

    assert.equal(await exitStatus(), 1)
    assert.equal(events()[0].result, 'failed')
    const cause = events()[0].cause
    assert.match(cause, /^image pull failed with exit status 1: /)
    assert.ok(cause.includes('unauthorized'), cause)
    assert.ok(cause.includes('[redacted]'), cause)
    assert.ok(!cause.includes('registrysecret99'), cause)
  })

  test('JSON credentials in docker stderr are redacted before logging and notifying', opts, async t => {
    const { world, exitStatus, events, notified } = await createHarness(t)
    world.faults.add('pull')
    world.stderrByFault.set('pull', [
      'registry error: {"user":"ops","password":"json-secret-password","access_token":"json-access-token","auth":"dXNlcjpwYXNz"}',
      "registry detail: {'client_secret': 'single-quoted-secret'}",
      'wrapped error: "{\\"registry_password\\":\\"escaped-json-secret\\"}"',
    ].join('\n') + '\n')

    assert.equal(await exitStatus(), 1)
    assert.equal(events()[0].result, 'failed')
    const cause = events()[0].cause
    assert.match(cause, /^image pull failed with exit status 1: /)
    assert.ok(cause.includes('registry error:'), cause)
    assert.ok(cause.includes('[redacted]'), cause)
    for (const secret of ['json-secret-password', 'json-access-token', 'dXNlcjpwYXNz', 'single-quoted-secret', 'escaped-json-secret']) {
      assert.ok(!cause.includes(secret), cause)
    }
    assert.deepEqual(notified(), [cause])
  })
})
