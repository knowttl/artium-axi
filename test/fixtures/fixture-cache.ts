import { createHash, randomUUID } from 'node:crypto'
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'

export type InputKey = {
  inputs: string
  node: string
}

const waitBuffer = new Int32Array(new SharedArrayBuffer(4))

function hashFile(hash: ReturnType<typeof createHash>, label: string, fullPath: string) {
  hash.update(JSON.stringify(label))
  hash.update(JSON.stringify(statSync(fullPath).mode))
  hash.update(createHash('sha256').update(readFileSync(fullPath)).digest())
}

export function digestPaths(
  paths: readonly string[],
  root = process.cwd(),
  exclude?: (relativePath: string) => boolean,
): string {
  const hash = createHash('sha256')
  const visit = (directory: string, labelPrefix: string) => {
    for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.name === 'node_modules' || entry.name === '.build-evidence.json') continue
      const fullPath = join(directory, entry.name)
      const label = labelPrefix ? `${labelPrefix}/${entry.name}` : entry.name
      if (exclude?.(label)) continue
      if (entry.isDirectory()) visit(fullPath, label)
      else hashFile(hash, label, fullPath)
    }
  }
  for (const entry of paths) {
    const isDirectoryPath = entry.endsWith('/')
    const clean = isDirectoryPath ? entry.slice(0, -1) : entry
    const fullPath = isAbsolute(clean) ? clean : resolve(root, clean)
    const label = isAbsolute(clean) ? relative(root, fullPath) : clean
    hash.update(JSON.stringify(entry))
    if (isDirectoryPath) visit(fullPath, label)
    else hashFile(hash, label, fullPath)
  }
  return hash.digest('hex')
}

export function isTestSource(relativePath: string): boolean {
  return /\.test\.tsx?$/.test(relativePath)
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM'
  }
}

export function withFixtureLock<T>(lockPath: string, action: () => T, timeoutMs = 120_000): T {
  mkdirSync(dirname(lockPath), { recursive: true })
  const deadline = Date.now() + timeoutMs
  let descriptor: number | undefined
  while (descriptor === undefined) {
    try {
      descriptor = openSync(lockPath, 'wx')
      writeSync(descriptor, `${process.pid}\n`)
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      try {
        const holder = Number(readFileSync(lockPath, 'utf8').trim())
        if (holder && !isProcessAlive(holder)) {
          unlinkSync(lockPath)
          continue
        }
      } catch {
      }
      if (Date.now() >= deadline) throw new Error(`Timed out waiting for fixture lock ${lockPath}`)
      Atomics.wait(waitBuffer, 0, 0, 50)
    }
  }
  try {
    return action()
  } finally {
    try {
      closeSync(descriptor)
    } finally {
      rmSync(lockPath, { force: true })
    }
  }
}

export function readEvidence<T>(evidencePath: string): T | null {
  try {
    return JSON.parse(readFileSync(evidencePath, 'utf8')) as T
  } catch {
    return null
  }
}

export function writeEvidence(evidencePath: string, data: unknown): void {
  mkdirSync(dirname(evidencePath), { recursive: true })
  const temporary = `${evidencePath}.${process.pid}.${randomUUID()}.tmp`
  try {
    writeFileSync(temporary, JSON.stringify(data))
    renameSync(temporary, evidencePath)
  } catch (error) {
    rmSync(temporary, { force: true })
    throw error
  }
}

export function replaceDirectory(staging: string, target: string): void {
  mkdirSync(dirname(target), { recursive: true })
  const backup = `${target}.old-${process.pid}-${randomUUID()}`
  let movedExisting = false
  try {
    if (existsSync(target)) {
      renameSync(target, backup)
      movedExisting = true
    }
    renameSync(staging, target)
    if (movedExisting) rmSync(backup, { recursive: true, force: true })
  } catch (error) {
    if (movedExisting && !existsSync(target) && existsSync(backup)) {
      try {
        renameSync(backup, target)
      } catch {
      }
    }
    throw error
  }
}
