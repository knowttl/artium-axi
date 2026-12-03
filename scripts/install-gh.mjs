import { createHash, randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { constants, realpathSync } from 'node:fs'
import { chmod, copyFile, lstat, mkdir, mkdtemp, open, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const sha256Pattern = /^[0-9a-f]{64}$/i

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

export function defaultCacheDir(env = process.env) {
  const base = env.XDG_CACHE_HOME || join(homedir(), '.cache')
  return join(base, 'artium-axi', 'gh')
}

async function readVerifiedCache(cachePath, expectedSha256) {
  let handle
  try {
    handle = await open(cachePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    const entry = await handle.stat()
    if (!entry.isFile()) return null
    const cached = await handle.readFile()
    return sha256(cached) === expectedSha256 ? cached : null
  } catch {
    return null
  } finally {
    await handle?.close().catch(() => {})
  }
}

async function writeCacheAtomic(cacheDir, cachePath, bytes, expectedSha256) {
  await mkdir(cacheDir, { recursive: true })
  const existing = await lstat(cachePath).catch(error => (error.code === 'ENOENT' ? null : Promise.reject(error)))
  if (existing && !existing.isFile()) return
  const staged = join(cacheDir, `.${expectedSha256}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`)
  try {
    await writeFile(staged, bytes)
    await rename(staged, cachePath)
  } catch (error) {
    await rm(staged, { force: true }).catch(() => {})
    throw error
  }
}

export async function installGh(
  source = '/opt/tools/gh-source.json',
  destination = '/usr/local/bin/gh',
  options = {},
) {
  if (process.platform !== 'linux' || process.arch !== 'x64') {
    throw new Error('Pinned gh image supports linux/amd64 only')
  }
  const pin = JSON.parse(await readFile(source, 'utf8'))
  if (typeof pin.sha256 !== 'string' || !sha256Pattern.test(pin.sha256)) {
    throw new Error('Invalid gh release checksum pin')
  }
  const expectedSha256 = pin.sha256.toLowerCase()
  const cacheDir = options.cacheDir ?? defaultCacheDir(options.env ?? process.env)
  const cachePath = join(cacheDir, `${expectedSha256}.tar.gz`)
  let bytes = await readVerifiedCache(cachePath, expectedSha256)
  const cacheHit = bytes !== null
  if (!bytes) {
    const response = await (options.fetch ?? fetch)(pin.url)
    if (!response.ok) throw new Error('Cannot download pinned gh release')
    bytes = Buffer.from(await response.arrayBuffer())
    if (sha256(bytes) !== expectedSha256) throw new Error('gh release checksum mismatch')
    await writeCacheAtomic(cacheDir, cachePath, bytes, expectedSha256).catch(() => {})
  }
  const directory = await mkdtemp(join(tmpdir(), 'gh-release-'))
  try {
    const archive = join(directory, 'gh.tar.gz')
    await writeFile(archive, bytes)
    execFileSync('tar', ['-xzf', archive, '-C', directory, `gh_${pin.version}_linux_amd64/bin/gh`])
    await copyFile(join(directory, `gh_${pin.version}_linux_amd64/bin/gh`), destination)
    await chmod(destination, 0o755)
    const environment = execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })
    if (!environment.includes('GH_TELEMETRY')) throw new Error('Review gh telemetry controls before repinning')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
  return { cacheHit, cachePath, destination }
}

function canonicalPath(path) {
  try {
    return realpathSync(path)
  } catch {
    return resolve(path)
  }
}

if (process.argv[1] && canonicalPath(process.argv[1]) === canonicalPath(fileURLToPath(import.meta.url))) {
  const [source = '/opt/tools/gh-source.json', destination = '/usr/local/bin/gh'] = process.argv.slice(2)
  await installGh(source, destination)
}
