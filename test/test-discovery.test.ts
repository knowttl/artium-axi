import { readdirSync, readFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { matchesGlob } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { fastIntegration, fastUnit } from '../scripts/test-gate.js'
import packagesConfig from '../vitest.packages.config.js'

const root = fileURLToPath(new URL('..', import.meta.url))
const helperDirectories = new Set([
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
const notGated: string[] = JSON.parse(readFileSync(join(root, 'test/fixtures/ungated-tests.json'), 'utf8'))

function expandBraces(pattern: string): string[] {
  const match = /\{([^{}]+)\}/.exec(pattern)
  if (!match) return [pattern]
  return match[1]!.split(',').flatMap(option => expandBraces(pattern.replace(match[0], option)))
}

function matches(path: string, patterns: readonly string[]) {
  return patterns.flatMap(expandBraces).some(pattern => matchesGlob(path, pattern))
}

function walk(directory: string, files: string[] = []) {
  for (const entry of readdirSync(join(root, directory), { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`
    if (entry.isDirectory()) {
      if (!helperDirectories.has(path)) walk(path, files)
    } else {
      files.push(path)
    }
  }
  return files
}

function gateSelects(path: string) {
  const unit = matches(path, fastUnit.include) && !matches(path, fastUnit.exclude)
  const integration = matches(path, fastIntegration.include)
  const packages = matches(path, packagesConfig.test?.include ?? [])
  return unit || integration || packages
}

describe('test discovery', () => {
  const candidates = [...walk('src'), ...walk('test')].filter(path => {
    const direct = path.startsWith('test/') && path.split('/').length === 2
    return testLikeName.test(basename(path)) || direct
  })

  it('selects every test-like file through the gate or package configs', () => {
    const referenceText = [
      readFileSync(join(root, 'scripts/test-gate.js'), 'utf8'),
      readFileSync(join(root, 'package.json'), 'utf8'),
      ...candidates.filter(path => vitestFile.test(path) && path !== 'test/test-discovery.test.ts')
        .map(path => readFileSync(join(root, path), 'utf8')),
    ].join('\n')

    const undiscovered = candidates.filter(path => {
      if (vitestFile.test(path)) return !gateSelects(path) && !notGated.includes(path)
      if (testLikeName.test(basename(path))) return true
      return !referenceText.includes(basename(path).replace(/\.[^.]+$/, ''))
    })

    expect(undiscovered, `files neither pnpm test:gate nor pnpm test:full runs: ${undiscovered.join(', ')}`).toEqual([])
  })

  it('keeps the recorded ungated list free of files the gate now selects or that no longer exist', () => {
    const stale = notGated.filter(path => !candidates.includes(path) || gateSelects(path))
    expect(stale, `stale ungated entries: ${stale.join(', ')}`).toEqual([])
  })
})
