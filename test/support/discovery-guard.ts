export const helperDirectories = new Set([
  'test/support',
  'test/fixtures',
  'test/browser',
  'test/fake-service',
  'test/fake-tool',
  'test/runner',
  'test/walking-skeleton',
  'test/__snapshots__',
])

const testLikeName = /\.(?:test|spec|node)\./
const vitestFile = /\.test\.ts$/

export function isHelperPath(path: string) {
  return [...helperDirectories].some(directory => path.startsWith(`${directory}/`))
}

export function isTestLikeName(path: string) {
  const name = path.slice(path.lastIndexOf('/') + 1)
  return testLikeName.test(name) && !name.endsWith('.snap')
}

export type DiscoveryInput = {
  files: readonly string[]
  gateSelects: (path: string) => boolean
  recordedUngated: readonly string[]
  referenceText: string
}

export function discoveryFailures({ files, gateSelects, recordedUngated, referenceText }: DiscoveryInput) {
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
      if (!gateSelects(path) && !recordedUngated.includes(path)) failures.push(`${path}: not selected by pnpm test:gate or pnpm test:full`)
    } else if (isTestLikeName(path)) {
      if (!gateSelects(path)) failures.push(`${path}: test-like file neither command selects`)
    } else if (!referenceText.includes(name.replace(/\.[^.]+$/, ''))) {
      failures.push(`${path}: not referenced by the gate script, package scripts or any test`)
    }
  }
  return failures
}
