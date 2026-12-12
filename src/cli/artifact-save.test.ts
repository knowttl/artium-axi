import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { mkdir, mkdtemp, readFile, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { artifactDestination } from './artifact-save.js'
import { download } from './download.js'
import { Client } from './http.js'

let root: string, url: string, server: ReturnType<typeof createServer>, variant: string
const bytes = Buffer.from([0, 255, 128, 1])
const archive = { archiveBytes: bytes.length, archiveSha256: createHash('sha256').update(bytes).digest('hex') }

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'artium-private-save-'))
  variant = 'success'
  server = createServer(async (req, res) => {
    for await (const _ of req) { /* drain */ }
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': variant === 'size' ? 5 : bytes.length,
      'x-artium-archive-sha256': variant === 'header-digest' ? 'a'.repeat(64) : archive.archiveSha256,
      ...(variant === 'encoding' ? { 'content-encoding': 'gzip' } : {}) })
    if (variant === 'disconnect') { res.write(bytes.subarray(0, 1)); res.socket!.destroy() }
    else res.end(variant === 'digest' ? Buffer.alloc(bytes.length, 7) : bytes)
  })
  server.listen(0, '127.0.0.1'); await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
})
afterEach(async () => {
  await new Promise<void>((r, j) => server.close(e => e ? j(e) : r()))
  await rm(root, { recursive: true, force: true })
})
async function save(destination: Awaited<ReturnType<typeof artifactDestination>>) {
  const client = new Client({ ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1', XDG_CONFIG_HOME: root })
  await client.artifact('/synthetic', {}, 'CANARY-token', 'CANARY-ticket', Date.now() + 10000,
    (res, sig) => { if (variant === 'cancel-after-bytes') res.once('end', () => client.cancel()); return destination.save(res, archive, sig) })
}

test('rejects corrupted/truncated/encoded/cancelled transfers and competing file/symlink/parent-swap races', async () => {
  for (const failure of ['size', 'digest', 'header-digest', 'encoding', 'disconnect', 'cancel-after-bytes']) {
    variant = failure
    const d = await artifactDestination(join(root, 'new.bin'))
    try { await expect(save(d)).rejects.toThrow() } finally { await d.close() }
    expect(await readdir(root)).toEqual([])
  }
  variant = 'success'
  for (const kind of ['file', 'symlink'] as const) {
    const p = join(root, `${kind}.bin`), d = await artifactDestination(p)
    if (kind === 'file') await writeFile(p, 'sentinel')
    else { await writeFile(join(root, 'sentinel'), 'sentinel'); await symlink(join(root, 'sentinel'), p) }
    try { await expect(save(d)).rejects.toThrow() } finally { await d.close() }
    expect(await readFile(p, 'utf8')).toBe('sentinel')
    expect((await readdir(root)).some(n => n.startsWith('.artium-'))).toBe(false)
  }
  await mkdir(join(root, 'downloads'), { mode: 0o700 }); await mkdir(join(root, 'other'), { mode: 0o700 })
  const d = await artifactDestination(join(root, 'downloads', 'new.bin'))
  await rename(join(root, 'downloads'), join(root, 'moved'))
  await symlink(join(root, 'other'), join(root, 'downloads'))
  try { await expect(save(d)).rejects.toThrow() } finally { await d.close() }
  expect(await readdir(join(root, 'moved'))).toEqual([])
  expect(await readdir(join(root, 'other'))).toEqual([])
})

test('rejects non-Linux platforms, non-private dirs, relative/missing/symlink/existing paths, and foreign-owned parents', async () => {
  const prevUrl = process.env.ARTIUM_AXI_URL; delete process.env.ARTIUM_AXI_URL
  try {
    await expect(download(['--operation', 'api-definition.download', '--selector', 'api', '--type', 'yaml', '--destination', 'C:\\work\\api.yaml'], () => {}, undefined, 'win32'))
      .rejects.toMatchObject({ code: 'ARTIFACT_PLATFORM_UNSUPPORTED', message: expect.stringContaining('Linux') })
  } finally { if (prevUrl !== undefined) process.env.ARTIUM_AXI_URL = prevUrl }
  for (const platform of ['win32', 'darwin'] as const) {
    await expect(artifactDestination(join(root, 'new.bin'), false, platform)).rejects.toMatchObject({ code: 'ARTIFACT_PLATFORM_UNSUPPORTED' })
  }
  await mkdir(join(root, 'shared'), { mode: 0o755 })
  await mkdir(join(root, 'real'), { mode: 0o700 }); await symlink(join(root, 'real'), join(root, 'link'))
  await writeFile(join(root, 'existing.bin'), 's'); await symlink(join(root, 'existing.bin'), join(root, 'leaf-link.bin'))
  for (const [p, msg] of [
    [join(root, 'shared/new.bin'), 'not private'], ['relative/new.bin', 'absolute'], [join(root, 'missing/new.bin'), 'does not exist'],
    [join(root, 'link/new.bin'), 'symbolic link'], [join(root, 'existing.bin'), 'already exists'], [join(root, 'leaf-link.bin'), 'symbolic link'],
  ]) {
    await expect(artifactDestination(p)).rejects.toMatchObject({ code: 'ARTIFACT_SAVE_FAILED', message: expect.stringContaining(msg) })
  }
  if (process.getuid?.() !== 0) {
    await expect(artifactDestination('/new.bin')).rejects.toMatchObject({ code: 'ARTIFACT_SAVE_FAILED', message: expect.stringContaining('not owned by the current user') })
  }
})
