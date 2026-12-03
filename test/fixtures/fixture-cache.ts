import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import Database from 'better-sqlite3'

export type InputKey = {
  inputs: string
  node: string
}

function hashFile(hash: ReturnType<typeof createHash>, label: string, fullPath: string, mode: number) {
  hash.update(JSON.stringify(label))
  hash.update(JSON.stringify(mode))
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
      const stats = statSync(fullPath)
      if (stats.isDirectory()) visit(fullPath, label)
      else hashFile(hash, label, fullPath, stats.mode)
    }
  }
  for (const entry of paths) {
    const isDirectoryPath = entry.endsWith('/')
    const clean = isDirectoryPath ? entry.slice(0, -1) : entry
    const fullPath = isAbsolute(clean) ? clean : resolve(root, clean)
    const label = isAbsolute(clean) ? relative(root, fullPath) : clean
    hash.update(JSON.stringify(entry))
    if (isDirectoryPath) visit(fullPath, label)
    else hashFile(hash, label, fullPath, statSync(fullPath).mode)
  }
  return hash.digest('hex')
}

export function isTestSource(relativePath: string): boolean {
  return /\.test\.tsx?$/.test(relativePath)
}

export function packageManifestsFor(inputPaths: readonly string[], root: string): string[] {
  const resolvedRoot = resolve(root)
  const manifests = new Set<string>()
  for (const entry of inputPaths) {
    const clean = entry.endsWith('/') ? entry.slice(0, -1) : entry
    let current = dirname(isAbsolute(clean) ? clean : resolve(resolvedRoot, clean))
    const insideRoot = current === resolvedRoot || current.startsWith(`${resolvedRoot}/`)
    while (true) {
      const candidate = join(current, 'package.json')
      if (existsSync(candidate)) {
        manifests.add(insideRoot ? relative(resolvedRoot, candidate) : candidate)
        if (!insideRoot) break
      }
      if (current === resolvedRoot) break
      const parent = dirname(current)
      if (parent === current) break
      current = parent
    }
  }
  return [...manifests].sort()
}

export function verifyBuildWithExactInputs<T>(
  root: string,
  knownInputPaths: readonly string[] | undefined,
  buildOnce: () => { inputPaths: string[]; value: T },
  cleanupStale?: (value: T) => void,
): { inputPaths: string[]; inputDigest: string; value: T } {
  let beforeKnown: string | undefined
  if (knownInputPaths && knownInputPaths.length > 0) {
    try {
      beforeKnown = digestPaths(knownInputPaths, root)
    } catch {
      beforeKnown = undefined
    }
  }
  const first = buildOnce()
  if (beforeKnown !== undefined && JSON.stringify(first.inputPaths) === JSON.stringify(knownInputPaths)) {
    const afterKnown = digestPaths(first.inputPaths, root)
    if (afterKnown !== beforeKnown) {
      cleanupStale?.(first.value)
      throw new Error('Fixture inputs changed during build')
    }
    return { inputPaths: first.inputPaths, inputDigest: beforeKnown, value: first.value }
  }
  cleanupStale?.(first.value)
  const beforeExact = digestPaths(first.inputPaths, root)
  const second = buildOnce()
  if (JSON.stringify(second.inputPaths) !== JSON.stringify(first.inputPaths)) {
    cleanupStale?.(second.value)
    throw new Error('Fixture inputs changed during build')
  }
  const afterExact = digestPaths(second.inputPaths, root)
  if (afterExact !== beforeExact) {
    cleanupStale?.(second.value)
    throw new Error('Fixture inputs changed during build')
  }
  return { inputPaths: second.inputPaths, inputDigest: beforeExact, value: second.value }
}

export function withFixtureLock<T>(lockPath: string, action: () => T, timeoutMs = 120_000): T {
  mkdirSync(dirname(lockPath), { recursive: true })
  const db = new Database(lockPath, { timeout: timeoutMs })
  let acquired = false
  try {
    db.exec('BEGIN EXCLUSIVE')
    acquired = true
    return action()
  } finally {
    try {
      if (acquired) db.exec('ROLLBACK')
    } finally {
      db.close()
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
