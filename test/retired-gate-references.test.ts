import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { expect, test } from 'vitest'

const root = resolve(import.meta.dirname, '..')
const retiredName = /(?<![.\w/-])no-mistakes(?![\w-])/i
const rootFiles = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']

function markdownUnder(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) return path === join(root, 'docs', 'design') ? [] : markdownUnder(path)
    return entry.name.endsWith('.md') && !/^CHANGELOG/i.test(entry.name) ? [path] : []
  })
}

test('instructions and docs do not describe the retired gate', () => {
  const files = [
    ...rootFiles.map(name => join(root, name)).filter(existsSync),
    ...(existsSync(join(root, 'docs')) ? markdownUnder(join(root, 'docs')) : []),
  ]
  const offenders = files.flatMap(file =>
    readFileSync(file, 'utf8').split('\n').flatMap((line, index) =>
      retiredName.test(line) ? [`${relative(root, file)}:${index + 1}`] : []))
  if (existsSync(join(root, '.no-mistakes.yaml'))) offenders.push('.no-mistakes.yaml')
  expect(offenders, `Describe pnpm test:gate and independent review instead:\n${offenders.join('\n')}`).toEqual([])
})
