#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

if (Number(process.version.slice(1).split('.')[0]) < 24) {
  console.error(`artium-axi-update: found ${process.version}; Node 24 is required; set ARTIUM_UPDATE_NODE to the Node 24 executable`)
  process.exit(1)
}

const { parseArgs, parseEnv } = await import('node:util')

const repository = 'knowttl/artium-axi'
const imageName = `ghcr.io/${repository}`
const digestPattern = /^sha256:[0-9a-f]{64}$/
const tagPattern = /^v(\d+)\.(\d+)\.(\d+)$/
const failureResults = new Set(['failed', 'rolled_back', 'rollback_failed'])

class UpdateError extends Error {}

const { values } = parseArgs({ options: { config: { type: 'string', default: '/etc/artium-axi/update.env' } } })
const settings = parseEnv(readFileSync(values.config, 'utf8'))
function required(name) {
  if (!settings[name]) {
    console.error(`artium-axi-update: ${name} is required in the configuration file`)
    process.exit(2)
  }
  return settings[name]
}
const composeDirectory = resolve(required('ARTIUM_UPDATE_COMPOSE_DIR'))
const service = required('ARTIUM_UPDATE_SERVICE')
const healthUrl = required('ARTIUM_UPDATE_HEALTH_URL')
const versionUrl = new URL('/cli/artium-axi.mjs.sha256', healthUrl)
const gh = settings.ARTIUM_UPDATE_GH || '/usr/bin/gh'
const notifyCommand = settings.ARTIUM_UPDATE_NOTIFY_COMMAND
const stateDirectory = resolve(settings.ARTIUM_UPDATE_STATE_DIR || '/var/lib/artium-axi-update')
const backupDirectory = resolve(settings.ARTIUM_UPDATE_BACKUP_DIR || '/var/backups/artium-axi')
const masterKeyFile = settings.ARTIUM_UPDATE_MASTER_KEY_FILE || '/run/secrets/artium_master_key'
const healthTimeoutMs = Number(settings.ARTIUM_UPDATE_HEALTH_TIMEOUT_SECONDS || 180) * 1000
const apiUrl = settings.ARTIUM_UPDATE_RELEASE_API_URL || `https://api.github.com/repos/${repository}`
const overrideFile = join(composeDirectory, 'compose.override.yaml')
const logFile = join(stateDirectory, 'deploy.jsonl')
const pendingFile = join(stateDirectory, 'pending.json')
const failedFile = join(stateDirectory, 'failed-release')
const startedAt = new Date().toISOString()

function record(result, fields = {}) {
  const { release = null, digest = null, previousDigest = null, cause, backup, keyId, restoredVolume } = fields
  const line = JSON.stringify({ release, digest, previous_digest: previousDigest, started_at: startedAt,
    finished_at: new Date().toISOString(), result, cause, backup, key_id: keyId, restored_volume: restoredVolume })
  appendFileSync(logFile, `${line}\n`, { mode: 0o600 })
  console.log(line)
  if (!failureResults.has(result)) return
  process.exitCode = 1
  if (notifyCommand) {
    spawnSync('/bin/sh', ['-c', `${notifyCommand} "$1"`, 'artium-axi-update', cause], { stdio: 'ignore', timeout: 60_000 })
  }
}

function writeAtomically(file, content, mode) {
  writeFileSync(`${file}.tmp`, content, { mode })
  renameSync(`${file}.tmp`, file)
}

const maxStderrBytes = 32_768
const stderrTailLines = 5
const maxStderrChars = 500
const secretPatterns = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[redacted]'],
  [/-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|KEY|SECRET)-----.*/g, '[redacted]'],
  [/\x1b\[[0-9;]*[A-Za-z]/g, ''],
  [/[\x00-\x08\x0b-\x1f\x7f-\x9f\ufffd]+/g, '[redacted]'],
  [/(https?:\/\/)([^:@\s/]+:[^@\s/]+)@/g, '$1[redacted]@'],
  [/\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|artd_[A-Za-z0-9_-]{16,})\b/g, '[redacted]'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[redacted]'],
  [/\b([A-Z][A-Z0-9_]{2,})=([^\s"'`]+|"[^"]*"|'[^']*')/g, '$1=[redacted]'],
  [/((?:\\?["'])?\b(?:[a-z0-9_-]+[_-])?(?:token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|master[_-]?key|auth(?:orization)?|bearer|cookie|session(?:[_-]?id)?|credential)\b(?:\\?["'])?\s*[:=]\s*)(\\"(?:\\.|[^"\\])*\\"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\]]+)/gi, '$1[redacted]'],
  [/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [redacted]'],
  [/(?<![A-Za-z0-9_/@:.-])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[0-9])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])/g, '[redacted]'],
  [/(?<![A-Za-z0-9_/@:.-])[A-Za-z0-9+/]{32,}={1,2}(?![A-Za-z0-9+/=])/g, '[redacted]'],
  [/(?<!sha256:)\b[0-9a-fA-F]{32,}\b/g, '[redacted]'],
]

function redactStderr(text) {
  let cleaned = text.replaceAll('\r\n', '\n').replaceAll('\r', '\n')
  for (const [pattern, replacement] of secretPatterns) cleaned = cleaned.replace(pattern, replacement)
  return cleaned
}

function stderrTail(text) {
  const lines = redactStderr(text).split('\n').map(line => line.trim()).filter(Boolean).slice(-stderrTailLines)
  if (!lines.length) return ''
  const joined = lines.join(' | ')
  return joined.length > maxStderrChars ? `...${joined.slice(-(maxStderrChars - 3))}` : joined
}

function run(step, command, args) {
  return new Promise((done, fail) => {
    const child = spawn(command, args, { cwd: composeDirectory, stdio: ['ignore', 'pipe', 'pipe'], timeout: 900_000 })
    const chunks = []
    let stderr = Buffer.alloc(0)
    child.stdout.on('data', chunk => chunks.push(chunk))
    child.stderr.on('data', chunk => {
      stderr = Buffer.concat([stderr, chunk])
      if (stderr.length > maxStderrBytes) stderr = stderr.subarray(stderr.length - maxStderrBytes)
    })
    child.on('error', () => fail(new UpdateError(`${step} could not start ${command}`)))
    child.on('close', status => {
      if (status === 0) return done(Buffer.concat(chunks).toString('utf8').trim())
      const tail = stderrTail(stderr.toString('utf8'))
      const message = `${step} failed with exit status ${status ?? 'signal'}`
      fail(new UpdateError(tail ? `${message}: ${tail}` : message))
    })
  })
}

const compose = (step, ...args) => run(step, 'docker', ['compose', ...args])

async function request(url) {
  try { return await fetch(url, { signal: AbortSignal.timeout(30_000), headers: { 'user-agent': 'artium-axi-update' } }) }
  catch { return null }
}

async function requestJson(step, url) {
  const response = await request(url)
  if (!response?.ok) throw new UpdateError(`${step} failed with ${response ? `status ${response.status}` : 'no response'}`)
  try { return await response.json() }
  catch { throw new UpdateError(`${step} returned invalid JSON`) }
}

async function runningVersion() {
  const response = await request(versionUrl)
  const version = response?.ok ? response.headers.get('x-artium-cli-version') : null
  return version && tagPattern.test(`v${version}`) ? version : null
}

async function waitFor(version) {
  const deadline = Date.now() + healthTimeoutMs
  const pollMs = Math.min(500, Math.max(5, Math.floor(healthTimeoutMs / 5)))
  while (!(await request(healthUrl))?.ok) {
    if (Date.now() >= deadline) throw new UpdateError('health check did not become ready in time')
    await delay(pollMs)
  }
  const reported = await runningVersion()
  if (reported !== version) {
    throw new UpdateError(`version verification failed: expected ${version}, server reports ${reported ?? 'no version'}`)
  }
}

function newer(tag, version) {
  const left = tagPattern.exec(tag).slice(1).map(Number)
  const right = tagPattern.exec(`v${version}`).slice(1).map(Number)
  const index = left.findIndex((part, position) => part !== right[position])
  return index !== -1 && left[index] > right[index]
}

async function releasesSince(version) {
  const releases = []
  for (let page = 1; ; page += 1) {
    const batch = await requestJson('release list lookup', `${apiUrl}/releases?per_page=100&page=${page}`)
    if (!Array.isArray(batch)) throw new UpdateError('release list lookup returned an unexpected response')
    const published = batch.filter(release => !release.draft && !release.prerelease && tagPattern.test(release.tag_name))
    releases.push(...published)
    if (batch.length < 100 || published.some(release => !newer(release.tag_name, version))) break
  }
  return releases.sort((left, right) => newer(left.tag_name, right.tag_name.slice(1)) ? 1 : -1)
}

const hasImageRecord = release => Boolean(release.assets?.some(asset => asset.name === 'image.json'))

const failedTags = () => existsSync(failedFile) ? readFileSync(failedFile, 'utf8').split('\n').filter(Boolean) : []

function nextRelease(releases, pending) {
  const failed = failedTags()
  const firstRecorded = releases.find(hasImageRecord)?.tag_name.slice(1)
  return pending.find(release => !failed.includes(release.tag_name) &&
    (hasImageRecord(release) || firstRecorded && newer(release.tag_name, firstRecorded)))
}

const containerId = async () => (await compose('container lookup', 'ps', '--all', '--quiet', service)).split('\n')[0]

async function currentContainer() {
  const id = await containerId()
  if (!id) throw new UpdateError('container lookup found no container for the configured service')
  const imageId = await run('container inspection', 'docker', ['inspect', '--format', '{{.Image}}', id])
  const user = await run('container inspection', 'docker', ['inspect', '--format', '{{.Config.User}}', id])
  const rawGroups = JSON.parse(await run('container inspection', 'docker', ['inspect', '--format', '{{json .HostConfig.GroupAdd}}', id]))
  const groups = Array.isArray(rawGroups) ? rawGroups.map(String).filter(Boolean) : []
  const digests = JSON.parse(await run('image inspection', 'docker', ['image', 'inspect', '--format', '{{json .RepoDigests}}', imageId]))
  const ref = digests?.find(candidate => candidate.startsWith(`${imageName}@`))
  const mounts = JSON.parse(await run('container inspection', 'docker', ['inspect', '--format', '{{json .Mounts}}', id]))
  const key = mounts.find(mount => mount.Destination === masterKeyFile)
  return { id, imageId, user, groups, ref, digest: ref ? ref.slice(imageName.length + 1) : imageId,
    keyMount: key && { type: key.Type, source: key.Type === 'volume' ? key.Name : key.Source } }
}

async function verifiedImage(release) {
  const asset = release.assets?.find(candidate => candidate.name === 'image.json')
  if (!asset) return null
  const published = await requestJson('image record lookup', asset.browser_download_url)
  const commit = await requestJson('release commit lookup', `${apiUrl}/commits/${release.tag_name}`)
  if (published.image !== imageName || published.tag !== release.tag_name || !digestPattern.test(published.digest) ||
    !commit.sha || published.revision !== commit.sha) {
    throw new UpdateError('image record does not match the release')
  }
  const tagDigest = await run('image tag resolution', 'docker',
    ['buildx', 'imagetools', 'inspect', `${imageName}:${release.tag_name}`, '--format', '{{.Manifest.Digest}}'])
  if (tagDigest !== published.digest) throw new UpdateError('image tag digest differs from the image record')
  const ref = `${imageName}@${published.digest}`
  await run('image pull', 'docker', ['pull', ref])
  const labels = JSON.parse(await run('image inspection', 'docker', ['image', 'inspect', '--format', '{{json .Config.Labels}}', ref]))
  if (labels?.['org.opencontainers.image.version'] !== release.tag_name.slice(1) ||
    labels['org.opencontainers.image.source'] !== `https://github.com/${repository}` ||
    labels['org.opencontainers.image.revision'] !== commit.sha) {
    throw new UpdateError('image labels do not match the release')
  }
  await run('attestation verification', gh, ['attestation', 'verify', `oci://${ref}`, '--repo', repository,
    '--signer-workflow', `${repository}/.github/workflows/release-please.yml`, '--source-digest', commit.sha])
  return { ref, digest: published.digest }
}

function overrideContent(image, volume) {
  if (!volume) return { services: { [service]: { image } } }
  return { services: { [service]: { image, volumes: [{ type: 'volume', source: volume, target: '/data' }] } },
    volumes: { [volume]: { external: true } } }
}

function readOverride() {
  if (!existsSync(overrideFile)) return {}
  let written
  try { written = JSON.parse(readFileSync(overrideFile, 'utf8')) } catch {}
  const image = written?.services?.[service]?.image
  const volume = written?.services?.[service]?.volumes?.[0]?.source
  if (!image || JSON.stringify(written) !== JSON.stringify(overrideContent(image, volume))) {
    throw new UpdateError('compose.override.yaml exists and was not written by the updater')
  }
  return { image, volume }
}

async function pin(image, volume) {
  writeAtomically(overrideFile, `${JSON.stringify(overrideContent(image, volume))}\n`, 0o644)
  const config = JSON.parse(await compose('compose configuration check', 'config', '--format', 'json'))
  const loaded = config.services?.[service]
  if (loaded?.image !== image || volume && loaded.volumes?.find(mount => mount.target === '/data')?.source !== volume) {
    throw new UpdateError('compose does not load compose.override.yaml')
  }
}

const start = step => compose(step, 'up', '--detach', '--no-build', '--no-deps', '--pull', 'never', service)

function identityArgs({ user, groups }) {
  return [
    ...(user ? ['--user', user] : []),
    ...(Array.isArray(groups) ? groups.flatMap(group => ['--group-add', String(group)]) : []),
  ]
}

function runOneShot(step, identity, args, image, command) {
  return run(step, 'docker', ['run', '--rm', '--network', 'none', '--read-only', '--tmpfs', '/tmp',
    ...args, ...identityArgs(identity), image, ...command])
}

async function backUp(container, tag) {
  const name = `pre-${tag}-${startedAt.replaceAll(':', '-')}.db`
  const output = await runOneShot('backup', container, [
    '--volumes-from', container.id, '--volume', `${backupDirectory}:/backups`,
    '--env', `ARTIUM_AXI_MASTER_KEY_FILE=${masterKeyFile}`,
  ], container.imageId, ['artium-axi-server', 'backup', '--out', `/backups/${name}`])
  return { backup: join(backupDirectory, name), keyId: /key_id: "([0-9a-f]+)"/.exec(output)?.[1] }
}

const savePending = pending => writeAtomically(pendingFile, JSON.stringify(pending), 0o600)

async function restoreBackup(pending) {
  const volume = `artium-axi-restored-${pending.release}-${startedAt.replaceAll(':', '-')}`
  await run('restore volume creation', 'docker', ['volume', 'create', volume])
  const oneShot = (mounts, command) => runOneShot('backup restore', pending, [
    '--mount', `type=volume,source=${volume},target=/data`, ...mounts,
  ], pending.previousRef, command)
  await oneShot([], ['chmod', '700', '/data'])
  await oneShot(['--mount', `type=bind,source=${backupDirectory},target=/backups,readonly`,
    '--mount', `type=${pending.keyMount.type},source=${pending.keyMount.source},target=${masterKeyFile},readonly`,
    '--env', `ARTIUM_AXI_MASTER_KEY_FILE=${masterKeyFile}`, '--env', 'ARTIUM_AXI_DATABASE_FILE=/data/artium.db'],
  ['artium-axi-server', 'restore', '--from', `/backups/${basename(pending.backup)}`])
  return volume
}

async function rollback(pending, cause, result, event) {
  try {
    if (pending.candidateStarted && !pending.restoredVolume) {
      await compose('service stop', 'stop', service)
      pending.restoredVolume = await restoreBackup(pending)
      savePending(pending)
    }
    await pin(pending.previousRef, pending.restoredVolume ?? pending.previousVolume)
    await start('previous image start')
    await waitFor(pending.previousVersion)
  } catch (error) {
    record('rollback_failed', { ...event, restoredVolume: pending.restoredVolume, cause: `${cause}; rollback failed: ${reason(error)}` })
    return
  }
  rmSync(pendingFile)
  record(result, { ...event, restoredVolume: pending.restoredVolume, cause })
}

const markFailed = tag => appendFileSync(failedFile, `${tag}\n`, { mode: 0o600 })
const reason = error => error instanceof UpdateError ? error.message : `unexpected error ${error?.code ?? error?.name ?? ''}`.trim()

async function recover(pending) {
  const event = { release: pending.release, digest: pending.digest, previousDigest: pending.previousDigest,
    backup: pending.backup, keyId: pending.keyId }
  const id = await containerId()
  const configured = id && await run('container inspection', 'docker', ['inspect', '--format', '{{.Config.Image}}', id])
  let cause = 'previous run was interrupted'
  if (configured === `${imageName}@${pending.digest}`) {
    try {
      await waitFor(pending.release.slice(1))
      rmSync(pendingFile)
      return record('deployed', { ...event, cause: 'completed verification of an interrupted run' })
    } catch (error) {
      cause = `${cause}; ${reason(error)}`
      markFailed(pending.release)
    }
  }
  await rollback(pending, cause, 'rolled_back', event)
}

async function update() {
  if (existsSync(pendingFile)) return recover(JSON.parse(readFileSync(pendingFile, 'utf8')))
  const running = await runningVersion()
  if (!running) throw new UpdateError('running server did not report a version')
  const container = await currentContainer()
  const releases = await releasesSince(running)
  const pending = releases.filter(release => newer(release.tag_name, running))
  if (!pending.length) {
    return record('current', { release: `v${running}`, digest: container.digest, previousDigest: container.digest })
  }
  const release = nextRelease(releases, pending)
  const event = { release: (release ?? pending.at(-1)).tag_name, previousDigest: container.digest }
  if (!release) {
    const failed = failedTags()
    return record('skipped', { ...event, cause: pending.every(candidate => failed.includes(candidate.tag_name))
      ? 'this release already failed to deploy' : 'the release has no image record yet' })
  }
  try {
    const { volume } = readOverride()
    if (!container.keyMount) throw new UpdateError('the master key is not mounted at the configured path')
    const image = await verifiedImage(release)
    if (!image) return record('skipped', { ...event, cause: 'the release has no image record yet' })
    event.digest = image.digest
    await swap(release.tag_name, running, container, volume, image, event)
  } catch (error) {
    record('failed', { ...event, cause: reason(error) })
  }
}

async function swap(tag, running, container, volume, image, event) {
  let previousRef = container.ref
  if (!previousRef) {
    previousRef = `artium-axi-previous:${container.imageId.slice(7, 19)}`
    await run('previous image retention', 'docker', ['image', 'tag', container.imageId, previousRef])
  }
  const pending = { release: tag, digest: image.digest, previousRef, previousDigest: container.digest, previousVersion: running,
    previousVolume: volume, user: container.user, groups: container.groups, keyMount: container.keyMount }
  savePending(pending)
  try {
    await pin(image.ref, volume)
    await compose('service stop', 'stop', service)
    Object.assign(pending, await backUp(container, tag))
    Object.assign(event, { backup: pending.backup, keyId: pending.keyId })
    pending.candidateStarted = true
    savePending(pending)
    await start('new image start')
    await waitFor(tag.slice(1))
  } catch (error) {
    if (pending.candidateStarted) markFailed(tag)
    await rollback(pending, reason(error), pending.candidateStarted ? 'rolled_back' : 'failed', event)
    return
  }
  rmSync(pendingFile)
  record('deployed', event)
}

try {
  const help = await run('gh capability check', gh, ['attestation', 'verify', '--help'])
  if (!help.includes('--source-digest')) throw new Error()
} catch {
  console.error('artium-axi-update: gh is missing or too old; install a GitHub CLI with attestation verify --source-digest support and set ARTIUM_UPDATE_GH')
  process.exit(1)
}
try { await run('gh authentication check', gh, ['auth', 'status', '--hostname', 'github.com']) }
catch {
  console.error('artium-axi-update: gh is not signed in for the service user; run gh auth login as that user')
  process.exit(1)
}

mkdirSync(stateDirectory, { recursive: true, mode: 0o700 })
const lock = openSync(join(stateDirectory, 'lock'), 'a', 0o600)
const { status } = spawnSync('flock', ['--nonblock', '--conflict-exit-code', '75', '3'], { stdio: ['ignore', 'ignore', 'ignore', lock] })
if (status === 75) record('skipped', { cause: 'another updater run holds the lock' })
else if (status !== 0) record('failed', { cause: 'host lock is unavailable' })
else {
  try { await update() }
  catch (error) { record('failed', { cause: reason(error) }) }
}
