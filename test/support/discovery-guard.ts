export const helperDirectories = new Set([
  'test/__snapshots__',
  'test/support',
  'test/fixtures',
  'test/browser',
  'test/fake-service',
  'test/fake-tool',
  'test/runner',
  'test/walking-skeleton',
])

export const helperFolderSegments = new Set([
  'support',
  'fixtures',
  'fixture',
  'helpers',
  'helper',
  'mocks',
  'mock',
  '__mocks__',
  'fakes',
  'fake',
  'stubs',
  'stub',
  'utils',
  'util',
  'factories',
  'factory',
  'harness',
  'harnesses',
  'testdata',
  'test-data',
  'setup',
  'shared',
])

const testLikeName = /\.(?:test|spec|node)\./
const vitestFile = /\.test\.ts$/

export function isHelperPath(path: string) {
  if ([...helperDirectories].some(directory => path.startsWith(`${directory}/`))) return true
  if (!path.startsWith('test/')) return false
  return path.split('/').slice(1, -1).some(segment => helperFolderSegments.has(segment))
}

export function isTestLikeName(path: string) {
  return testLikeName.test(path.slice(path.lastIndexOf('/') + 1))
}

export type DiscoveryInput = {
  files: readonly string[]
  gateSelects: (path: string) => boolean
  referenceText: string
}

export function discoveryFailures({ files, gateSelects, referenceText }: DiscoveryInput) {
  const failures: string[] = []
  for (const path of files) {
    const name = path.slice(path.lastIndexOf('/') + 1)
    if (isHelperPath(path)) {
      if (isTestLikeName(path)) failures.push(`${path}: helper folder file is named like a test`)
      continue
    }
    const direct = path.startsWith('test/') && path.split('/').length === 2
    if (!isTestLikeName(path) && !direct) continue
    if (vitestFile.test(path)) {
      if (!gateSelects(path)) failures.push(`${path}: not selected by pnpm test:gate or pnpm test:full`)
    } else if (isTestLikeName(path)) {
      if (!gateSelects(path)) failures.push(`${path}: test-like file neither command selects`)
    } else if (!referenceText.includes(name.replace(/\.[^.]+$/, ''))) {
      failures.push(`${path}: not referenced by the gate script, package scripts or any test`)
    }
  }
  return failures
}

export function staleEntries(entries: readonly string[], existing: ReadonlySet<string>) {
  return entries.filter(entry => !entry.includes('*') && !existing.has(entry))
}

export function failureReport(failures: readonly string[]) {
  return failures.join('\n')
}
