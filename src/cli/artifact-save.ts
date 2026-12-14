import { createHash, randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { link, lstat, open, rename, unlink, type FileHandle } from 'node:fs/promises'
import type { IncomingMessage } from 'node:http'
import { basename, dirname, isAbsolute, resolve } from 'node:path'
import { ArtiumError } from '../shared/errors.js'
import type { transferArchiveSchema } from '../shared/cli-api.js'
import type { z } from 'zod'

export const assertArtifactPlatform = (platform: NodeJS.Platform = process.platform) => { if (platform !== 'linux') throw new ArtiumError('ARTIFACT_PLATFORM_UNSUPPORTED') }

async function privateParent(destination: string): Promise<FileHandle> {
  let parent = await open('/', constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  try {
    for (const part of dirname(destination).split('/').filter(Boolean)) {
      const next = `/proc/self/fd/${parent.fd}/${part}`; let child: FileHandle
      try { child = await open(next, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW) }
      catch (e) {
        const code = (e as NodeJS.ErrnoException).code
        if (code === 'ENOENT') throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory does not exist.', 'Create a private parent directory owned by you with mode 0700, then try again.')
        if (code === 'ELOOP') throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination path contains a symbolic link.', 'Use a real directory path without symlink components.')
        if (code === 'ENOTDIR') { let entry; try { entry = await lstat(next) } catch {}; if (entry?.isSymbolicLink()) throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination path contains a symbolic link.', 'Use a real directory path without symlink components.'); throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'A component of the destination parent path is not a directory.', 'Choose a destination inside an existing private directory (mode 0700).') }
        if (code === 'EACCES' || code === 'EPERM') throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory is not accessible.', 'Use a private directory owned by you with mode 0700.')
        throw e
      }
      await parent.close(); parent = child
    }
    const info = await parent.stat()
    if (info.uid !== process.getuid?.()) throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory is not owned by the current user.', 'Use a private directory owned by you with mode 0700 on a Linux file system.')
    if ((info.mode & 0o777) !== 0o700) throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory is not private (mode 0700).', 'Run chmod 0700 on the parent directory, or use a private directory on the Linux file system (a Windows drive mounted under /mnt may not support mode 0700).')
    return parent
  } catch (e) { await parent.close(); throw e }
}

export async function artifactDestination(destination: string, replaceRegular = false, platform: NodeJS.Platform = process.platform) {
  assertArtifactPlatform(platform)
  if (!isAbsolute(destination) || resolve(destination) !== destination || basename(destination) === '') throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination must be a normalized absolute file path.', 'Pass an absolute path without relative segments, ending in a new file name.')
  let parent: FileHandle; try { parent = await privateParent(destination) } catch (e) { if (e instanceof ArtiumError) throw e; throw new ArtiumError('ARTIFACT_SAVE_FAILED') }
  let temporary: string | undefined, file: FileHandle | undefined, closed = false
  try {
    const info = await parent.stat(), target = `/proc/self/fd/${parent.fd}/${basename(destination)}`
    const verifyParent = async (msg?: string, next?: string) => { const cur = await privateParent(destination); try { const a = await cur.stat(); if (info.dev !== a.dev || info.ino !== a.ino) throw new ArtiumError('ARTIFACT_SAVE_FAILED', msg, next) } finally { await cur.close() } }
    const check = async () => {
      await verifyParent('The destination parent directory changed during preparation.', 'Use a dedicated private directory that is not moved or replaced during the transfer, then start a fresh preview and confirmation.')
      try {
        const existing = await lstat(target)
        if (existing.isSymbolicLink()) throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination path is a symbolic link.', 'Choose a new file path without symlink components.')
        if (!replaceRegular || !existing.isFile()) throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination already exists.', 'Choose a new file path that does not already exist.')
      } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
    }
    await check()
    const receive = async (res: IncomingMessage, exp: { contentType: string, digestHeader: string, bytes: number, sha256: string }, signal: AbortSignal, beforeSave?: () => Promise<void>) => {
      signal.throwIfAborted()
      if (res.headers['content-type'] !== exp.contentType || res.headers['content-length'] !== String(exp.bytes) || res.headers[exp.digestHeader] !== exp.sha256 || res.headers['content-encoding'] || res.headers['content-range']) throw new ArtiumError('INVALID_RESPONSE')
      temporary = `/proc/self/fd/${parent.fd}/.artium-${randomUUID()}.tmp`; file = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
      const hash = createHash('sha256'); let size = 0
      for await (const c of res) { signal.throwIfAborted(); if ((size += c.length) > exp.bytes) throw new ArtiumError('INVALID_RESPONSE'); hash.update(c); await file.writeFile(c) }
      if (size !== exp.bytes || hash.digest('hex') !== exp.sha256) throw new ArtiumError('INVALID_RESPONSE')
      await file.sync(); await file.close(); file = undefined; await beforeSave?.(); await check(); signal.throwIfAborted()
      if (replaceRegular) { await rename(temporary, target); temporary = undefined } else await link(temporary, target)
    }
    return {
      async saveBytes(bytes: Uint8Array) {
        temporary = `/proc/self/fd/${parent.fd}/.artium-${randomUUID()}.tmp`; file = await open(temporary, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
        await file.writeFile(bytes); await file.sync(); const written = Buffer.alloc(bytes.length)
        try { if ((await file.read(written, 0, written.length, 0)).bytesRead !== bytes.length || !written.equals(bytes)) throw new ArtiumError('ARTIFACT_SAVE_FAILED') } finally { written.fill(0) }
        await file.close(); file = undefined; await verifyParent(); await link(temporary, target)
      },
      save: (res: IncomingMessage, archive: z.infer<typeof transferArchiveSchema>, sig: AbortSignal) => receive(res, { contentType: 'application/octet-stream', digestHeader: 'x-artium-archive-sha256', bytes: archive.archiveBytes, sha256: archive.archiveSha256 }, sig),
      check,
      saveExport: (res: IncomingMessage, exp: { bytes: number, sha256: string }, sig: AbortSignal, beforeSave: () => Promise<void>) => receive(res, { contentType: 'application/gzip', digestHeader: 'x-artium-export-sha256', ...exp }, sig, beforeSave),
      async close() { if (closed) return; closed = true; try { await file?.close() } finally { try { if (temporary) await unlink(temporary) } finally { await parent.close() } } },
    }
  } catch (e) { await parent.close(); if (e instanceof ArtiumError) throw e; throw new ArtiumError('ARTIFACT_SAVE_FAILED') }
}
