import { execFile, execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import { afterAll, beforeAll, beforeEach, expect, test } from 'vitest'

const { defaultCacheDir, installGh } = await import(new URL('../scripts/install-gh.mjs', import.meta.url).href) as {
  defaultCacheDir: (env?: NodeJS.ProcessEnv) => string
  installGh: (
    source?: string,
    destination?: string,
    options?: { cacheDir?: string; env?: NodeJS.ProcessEnv; fetch?: typeof fetch },
  ) => Promise<{ cacheHit: boolean; cachePath: string; destination: string }>
}

const linuxTest = process.platform === 'linux' && process.arch === 'x64' ? test : test.skip
const version = '0.0.1-synthetic'

let workdir: string
let archiveBytes: Buffer
let archiveSha256: string
let sourcePath: string
let serveBytes: Buffer
let requests = 0
let server: ReturnType<typeof createServer>

function sha256(bytes: Buffer) {
  return createHash('sha256').update(bytes).digest('hex')
}

beforeAll(async () => {
  workdir = mkdtempSync(join(tmpdir(), 'artium-install-gh-test-'))
  const staging = join(workdir, 'staging')
  const binDir = join(staging, `gh_${version}_linux_amd64`, 'bin')
  mkdirSync(binDir, { recursive: true })
  const fakeGh = join(binDir, 'gh')
  writeFileSync(fakeGh, '#!/bin/sh\necho "GH_TELEMETRY=0"\n')
  chmodSync(fakeGh, 0o755)
  const archivePath = join(workdir, 'release.tar.gz')
  execFileSync('tar', ['-czf', archivePath, '-C', staging, `gh_${version}_linux_amd64/bin/gh`])
  archiveBytes = readFileSync(archivePath)
  archiveSha256 = sha256(archiveBytes)
  serveBytes = archiveBytes

  server = createServer((_incoming, response) => {
    requests++
    response.writeHead(200, { 'content-type': 'application/gzip' })
    response.end(serveBytes)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as { port: number }
  sourcePath = join(workdir, 'gh-source.json')
  writeFileSync(sourcePath, JSON.stringify({
    version,
    url: `http://127.0.0.1:${port}/gh_${version}_linux_amd64.tar.gz`,
    sha256: archiveSha256,
  }))
})

beforeEach(() => {
  requests = 0
  serveBytes = archiveBytes
})

afterAll(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
  rmSync(workdir, { recursive: true, force: true })
})

linuxTest('cache miss downloads, verifies SHA-256, caches the archive and installs an executable binary', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-miss-'))
  const destination = join(workdir, 'gh-miss')
  const result = await installGh(sourcePath, destination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } })

  expect(result.cacheHit).toBe(false)
  expect(requests).toBe(1)
  expect(result.cachePath).toBe(join(defaultCacheDir({ XDG_CACHE_HOME: xdgCache }), `${archiveSha256}.tar.gz`))
  expect(sha256(readFileSync(result.cachePath))).toBe(archiveSha256)
  expect(statSync(destination).mode & 0o111).not.toBe(0)
  expect(execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('cache hit reuses the verified cached archive without downloading', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-hit-'))
  const firstDestination = join(workdir, 'gh-hit-1')
  const secondDestination = join(workdir, 'gh-hit-2')

  const first = await installGh(sourcePath, firstDestination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } })
  expect(first.cacheHit).toBe(false)
  expect(requests).toBe(1)

  const second = await installGh(sourcePath, secondDestination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } })
  expect(second.cacheHit).toBe(true)
  expect(requests).toBe(1)
  expect(execFileSync(secondDestination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('corrupted cache entry is detected, redownloaded and replaced', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-corrupt-'))
  const cacheDir = defaultCacheDir({ XDG_CACHE_HOME: xdgCache })
  mkdirSync(cacheDir, { recursive: true })
  const cachePath = join(cacheDir, `${archiveSha256}.tar.gz`)
  writeFileSync(cachePath, Buffer.from('corrupted-cache-entry'))

  const destination = join(workdir, 'gh-corrupt')
  const result = await installGh(sourcePath, destination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } })

  expect(result.cacheHit).toBe(false)
  expect(requests).toBe(1)
  expect(sha256(readFileSync(cachePath))).toBe(archiveSha256)
  expect(execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('network checksum mismatch fails without writing the cache or destination', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-bad-net-'))
  const destination = join(workdir, 'gh-bad-net')
  serveBytes = Buffer.from('tampered-download')

  await expect(installGh(sourcePath, destination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } }))
    .rejects.toThrow('gh release checksum mismatch')
  expect(requests).toBe(1)
  expect(existsSync(join(defaultCacheDir({ XDG_CACHE_HOME: xdgCache }), `${archiveSha256}.tar.gz`))).toBe(false)
  expect(existsSync(destination)).toBe(false)
})

linuxTest('CLI entrypoint reuses the XDG_CACHE_HOME cache across invocations', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-cli-'))
  const firstDestination = join(workdir, 'gh-cli-1')
  const secondDestination = join(workdir, 'gh-cli-2')
  const env = { ...process.env, XDG_CACHE_HOME: xdgCache }

  await promisify(execFile)(process.execPath, ['scripts/install-gh.mjs', sourcePath, firstDestination], { env })
  expect(requests).toBe(1)

  await promisify(execFile)(process.execPath, ['scripts/install-gh.mjs', sourcePath, secondDestination], { env })
  expect(requests).toBe(1)
  expect(execFileSync(secondDestination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('CLI entrypoint runs when invoked through a symlink', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-cli-symlink-'))
  const scriptLink = join(workdir, 'install-gh-link.mjs')
  const destination = join(workdir, 'gh-cli-symlink')
  symlinkSync(resolve('scripts/install-gh.mjs'), scriptLink)
  const env = { ...process.env, XDG_CACHE_HOME: xdgCache }

  await promisify(execFile)(process.execPath, [scriptLink, sourcePath, destination], { env })
  expect(requests).toBe(1)
  expect(statSync(destination).mode & 0o111).not.toBe(0)
  expect(execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('read-only or unwritable cache directory still installs verified downloaded bytes', async () => {
  const unwritableCache = join(workdir, 'unwritable-cache-file')
  writeFileSync(unwritableCache, 'not-a-directory')
  const destination = join(workdir, 'gh-unwritable-cache')

  const result = await installGh(sourcePath, destination, { env: { ...process.env, XDG_CACHE_HOME: unwritableCache } })

  expect(result.cacheHit).toBe(false)
  expect(requests).toBe(1)
  expect(statSync(destination).mode & 0o111).not.toBe(0)
  expect(execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('existing directory at cache path is preserved intact while verified download still installs', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-dir-collision-'))
  const cacheDir = defaultCacheDir({ XDG_CACHE_HOME: xdgCache })
  const cachePath = join(cacheDir, `${archiveSha256}.tar.gz`)
  const sentinel = join(cachePath, 'keep.txt')
  mkdirSync(cachePath, { recursive: true })
  writeFileSync(sentinel, 'preserve-me')
  const destination = join(workdir, 'gh-dir-collision')

  const result = await installGh(sourcePath, destination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } })

  expect(result.cacheHit).toBe(false)
  expect(requests).toBe(1)
  expect(statSync(cachePath).isDirectory()).toBe(true)
  expect(readFileSync(sentinel, 'utf8')).toBe('preserve-me')
  expect(statSync(destination).mode & 0o111).not.toBe(0)
  expect(execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('FIFO at cache path does not block, is preserved intact, and verified download still installs', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-fifo-collision-'))
  const cacheDir = defaultCacheDir({ XDG_CACHE_HOME: xdgCache })
  const cachePath = join(cacheDir, `${archiveSha256}.tar.gz`)
  mkdirSync(cacheDir, { recursive: true })
  execFileSync('mkfifo', [cachePath])
  const destination = join(workdir, 'gh-fifo-collision')

  const result = await installGh(sourcePath, destination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } })

  expect(result.cacheHit).toBe(false)
  expect(requests).toBe(1)
  expect(lstatSync(cachePath).isFIFO()).toBe(true)
  expect(statSync(destination).mode & 0o111).not.toBe(0)
  expect(execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})

linuxTest('symlink at cache path is treated as unavailable, preserved intact, and verified download still installs', async () => {
  const xdgCache = mkdtempSync(join(workdir, 'cache-symlink-collision-'))
  const cacheDir = defaultCacheDir({ XDG_CACHE_HOME: xdgCache })
  const cachePath = join(cacheDir, `${archiveSha256}.tar.gz`)
  const target = join(workdir, 'symlink-target.tar.gz')
  mkdirSync(cacheDir, { recursive: true })
  writeFileSync(target, archiveBytes)
  symlinkSync(target, cachePath)
  const destination = join(workdir, 'gh-symlink-collision')

  const result = await installGh(sourcePath, destination, { env: { ...process.env, XDG_CACHE_HOME: xdgCache } })

  expect(result.cacheHit).toBe(false)
  expect(requests).toBe(1)
  expect(lstatSync(cachePath).isSymbolicLink()).toBe(true)
  expect(readlinkSync(cachePath)).toBe(target)
  expect(statSync(destination).mode & 0o111).not.toBe(0)
  expect(execFileSync(destination, ['help', 'environment'], { encoding: 'utf8' })).toContain('GH_TELEMETRY')
})
