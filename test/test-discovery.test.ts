import { readdirSync, readFileSync } from 'node:fs'
import { basename, join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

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
const discoveredName = /\.test\.ts$/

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

function sourceFiles(directory: string) {
  return walk(directory).filter(path => path.endsWith('.ts') || path.endsWith('.mjs') || path.endsWith('.json'))
}

describe('test discovery', () => {
  it('lets pnpm test:gate and pnpm test:full discover every test-like file', () => {
    const referenceText = [
      readFileSync(join(root, 'scripts/test-gate.ts'), 'utf8'),
      readFileSync(join(root, 'package.json'), 'utf8'),
      ...sourceFiles('test').filter(path => discoveredName.test(path) && path !== 'test/test-discovery.test.ts')
        .map(path => readFileSync(join(root, path), 'utf8')),
    ].join('\n')

    const candidates = [...walk('src'), ...walk('test')].filter(path => {
      const name = basename(path)
      const direct = path.startsWith('test/') && path.split('/').length === 2
      return testLikeName.test(name) || direct
    })

    const undiscovered = candidates.filter(path => {
      if (discoveredName.test(path)) return false
      if (path.startsWith('test/') && path.split('/').length === 2 && !testLikeName.test(basename(path))) {
        const stem = basename(path).replace(/\.[^.]+$/, '')
        return !referenceText.includes(stem)
      }
      return true
    }).map(path => relative(root, join(root, path)).split(sep).join('/'))

    expect(undiscovered, `files the test gate never runs: ${undiscovered.join(', ')}`).toEqual([])
  })
})
