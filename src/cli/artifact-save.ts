import { createHash, randomUUID } from 'node:crypto'
import { constants } from 'node:fs'
import { link, lstat, open, rename, unlink } from 'node:fs/promises'
import type { FileHandle } from 'node:fs/promises'
import type { IncomingMessage } from 'node:http'
import { basename, dirname, isAbsolute, resolve } from 'node:path'
import { ArtiumError } from '../shared/errors.js'
import type { transferArchiveSchema } from '../shared/cli-api.js'
import type { z } from 'zod'

export function assertArtifactPlatform(platform: NodeJS.Platform = process.platform) {
  if (platform !== 'linux') throw new ArtiumError('ARTIFACT_PLATFORM_UNSUPPORTED')
}

async function privateParent(destination: string): Promise<FileHandle> {
  let parent = await open('/', constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
  try {
    for (const component of dirname(destination).split('/').filter(Boolean)) {
      const nextPath = `/proc/self/fd/${parent.fd}/${component}`
      let child: FileHandle
      try {
        child = await open(nextPath, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code
        if (code === 'ENOENT') {
          throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory does not exist.', 'Create a private parent directory owned by you with mode 0700, then try again.')
        }
        if (code === 'ELOOP') {
          throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination path contains a symbolic link.', 'Use a real directory path without symlink components.')
        }
        if (code === 'ENOTDIR') {
          let entry
          try { entry = await lstat(nextPath) } catch { entry = undefined }
          if (entry?.isSymbolicLink()) {
            throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination path contains a symbolic link.', 'Use a real directory path without symlink components.')
          }
          throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'A component of the destination parent path is not a directory.', 'Choose a destination inside an existing private directory (mode 0700).')
        }
        if (code === 'EACCES' || code === 'EPERM') {
          throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory is not accessible.', 'Use a private directory owned by you with mode 0700.')
        }
        throw error
      }
      await parent.close()
      parent = child
    }
    const info = await parent.stat()
    if (info.uid !== process.getuid?.()) {
      throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory is not owned by the current user.', 'Use a private directory owned by you with mode 0700 on a Linux file system.')
    }
    if ((info.mode & 0o777) !== 0o700) {
      throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory is not private (mode 0700).', 'Run chmod 0700 on the parent directory, or use a private directory on the Linux file system (a Windows drive mounted under /mnt may not support mode 0700).')
    }
    return parent
  } catch (error) { await parent.close(); throw error }
}

// Linux directory descriptors keep all subsequent operations relative to the
// checked private directory. No artifact path is ever followed through a symlink.
export async function artifactDestination(destination: string, replaceRegular = false, platform: NodeJS.Platform = process.platform) {
  assertArtifactPlatform(platform)
  if (!isAbsolute(destination) || resolve(destination) !== destination || basename(destination) === '') {
    throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination must be a normalized absolute file path.', 'Pass an absolute path without relative segments, ending in a new file name.')
  }
  let parent: FileHandle
  try { parent = await privateParent(destination) }
  catch (error) {
    if (error instanceof ArtiumError) throw error
    throw new ArtiumError('ARTIFACT_SAVE_FAILED')
  }
  let temporary: string | undefined
  let file: FileHandle | undefined
  let closed = false
  try {
    const info = await parent.stat()
    const target = `/proc/self/fd/${parent.fd}/${basename(destination)}`
    const check = async () => {
      const current = await privateParent(destination)
      try {
        const actual = await current.stat()
        if (info.dev !== actual.dev || info.ino !== actual.ino) {
          throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination parent directory changed during preparation.', 'Use a dedicated private directory that is not moved or replaced during the transfer, then start a fresh preview and confirmation.')
        }
      } finally { await current.close() }
      try {
        const existing = await lstat(target)
        if (existing.isSymbolicLink()) {
          throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination path is a symbolic link.', 'Choose a new file path without symlink components.')
        }
        if (!replaceRegular || !existing.isFile()) {
          throw new ArtiumError('ARTIFACT_SAVE_FAILED', 'The destination already exists.', 'Choose a new file path that does not already exist.')
        }
      } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error }
    }
    await check()
    const receive = async (response: IncomingMessage, expected: { contentType: string, digestHeader: string, bytes: number, sha256: string }, signal: AbortSignal, beforeSave?: () => Promise<void>) => {
      signal.throwIfAborted()
      if (response.headers['content-type'] !== expected.contentType
        || response.headers['content-length'] !== String(expected.bytes)
        || response.headers[expected.digestHeader] !== expected.sha256
        || response.headers['content-encoding'] || response.headers['content-range']) throw new ArtiumError('INVALID_RESPONSE')
      temporary = `/proc/self/fd/${parent.fd}/.artium-${randomUUID()}.tmp`
      file = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
      const hash = createHash('sha256')
      let size = 0
      for await (const chunk of response) {
        signal.throwIfAborted()
        size += chunk.length
        if (size > expected.bytes) throw new ArtiumError('INVALID_RESPONSE')
        hash.update(chunk)
        await file.writeFile(chunk)
      }
      if (size !== expected.bytes || hash.digest('hex') !== expected.sha256) throw new ArtiumError('INVALID_RESPONSE')
      await file.sync()
      await file.close()
      file = undefined
      await beforeSave?.()
      await check()
      signal.throwIfAborted()
      if (replaceRegular) await rename(temporary, target)
      else await link(temporary, target)
      if (replaceRegular) temporary = undefined
    }
    return {
      async saveBytes(bytes: Uint8Array) {
        temporary = `/proc/self/fd/${parent.fd}/.artium-${randomUUID()}.tmp`
        file = await open(temporary, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
        await file.writeFile(bytes)
        await file.sync()
        const written = Buffer.alloc(bytes.length)
        try {
          const read = await file.read(written, 0, written.length, 0)
          if (read.bytesRead !== bytes.length || !written.equals(bytes)) throw new ArtiumError('ARTIFACT_SAVE_FAILED')
        } finally { written.fill(0) }
        await file.close(); file = undefined
        const current = await privateParent(destination)
        try {
          const actual = await current.stat()
          if (info.dev !== actual.dev || info.ino !== actual.ino) throw new ArtiumError('ARTIFACT_SAVE_FAILED')
        } finally { await current.close() }
        await link(temporary, target)
      },
      save(response: IncomingMessage, archive: z.infer<typeof transferArchiveSchema>, signal: AbortSignal) {
        return receive(response, { contentType: 'application/octet-stream', digestHeader: 'x-artium-archive-sha256',
          bytes: archive.archiveBytes, sha256: archive.archiveSha256 }, signal)
      },
      check,
      saveExport(response: IncomingMessage, expected: { bytes: number, sha256: string }, signal: AbortSignal, beforeSave: () => Promise<void>) {
        return receive(response, { contentType: 'application/gzip', digestHeader: 'x-artium-export-sha256', ...expected }, signal, beforeSave)
      },
      async close() {
        if (closed) return
        closed = true
        try { await file?.close() }
        finally {
          try { if (temporary) await unlink(temporary) }
          finally { await parent.close() }
        }
      },
    }
  } catch (error) {
    await parent.close()
    if (error instanceof ArtiumError) throw error
    throw new ArtiumError('ARTIFACT_SAVE_FAILED')
  }
}
