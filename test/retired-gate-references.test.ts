import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { expect, test } from 'vitest'

const root = resolve(import.meta.dirname, '..')
const retiredName = /(?<![\w/-])no-mistakes(?![\w-])/i
const rootFiles = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']
const markdownFile = /\.(mdx?|markdown)$/i
const changelogFile = /^CHANGELOG(\.[^.]+)?$/i

function docFilesUnder(directory: string, baseRoot = root): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) return path === join(baseRoot, 'docs', 'design') ? [] : docFilesUnder(path, baseRoot)
    return markdownFile.test(entry.name) && !changelogFile.test(entry.name) ? [path] : []
  })
}

function findRetiredGateOffenders(baseRoot: string): string[] {
  const files = [
    ...rootFiles.map(name => join(baseRoot, name)).filter(existsSync),
    ...(existsSync(join(baseRoot, 'docs')) ? docFilesUnder(join(baseRoot, 'docs'), baseRoot) : []),
  ]
  const offenders = files.flatMap(file =>
    readFileSync(file, 'utf8').split('\n').flatMap((line, index) =>
      retiredName.test(line) ? [`${relative(baseRoot, file)}:${index + 1}`] : []))
  if (existsSync(join(baseRoot, '.no-mistakes.yaml'))) offenders.push('.no-mistakes.yaml')
  return offenders
}

test('instructions and docs do not describe the retired gate', () => {
  const offenders = findRetiredGateOffenders(root)
  expect(offenders, `Describe pnpm test:gate and independent review instead:\n${offenders.join('\n')}`).toEqual([])
})

test('guard flags dotted names, scans all Markdown extensions, and skips only real changelogs and docs/design', () => {
  const fixtureRoot = mkdtempSync(join(tmpdir(), 'retired-gate-fixture-'))
  try {
    mkdirSync(join(fixtureRoot, 'docs', 'design'), { recursive: true })
    writeFileSync(join(fixtureRoot, 'README.md'), 'Remove .no-mistakes.yaml before release.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'guide.md'), 'Check .no-mistakes.yaml settings.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'UPPER.MD'), 'Legacy no-mistakes check.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'notes.markdown'), 'Avoid no-mistakes here.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'UPPER.MARKDOWN'), 'Avoid NO-MISTAKES here.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'page.mdx'), 'Do not use no-mistakes.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'CHANGELOG-notes.md'), 'Mentions no-mistakes in notes.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'CHANGELOG.v1.md'), 'Mentions no-mistakes in versioned notes.\n')

    // Excluded or non-Markdown files that should be ignored
    writeFileSync(join(fixtureRoot, 'docs', 'CHANGELOG.md'), 'Historical no-mistakes entry.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'CHANGELOG.MD'), 'Historical no-mistakes entry.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'CHANGELOG.markdown'), 'Historical no-mistakes entry.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'CHANGELOG'), 'Historical no-mistakes entry.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'design', 'archived.md'), 'Historical no-mistakes design.\n')
    writeFileSync(join(fixtureRoot, 'docs', 'notes.txt'), 'Non-markdown no-mistakes text.\n')

    expect(findRetiredGateOffenders(fixtureRoot).sort()).toEqual([
      'README.md:1',
      'docs/CHANGELOG-notes.md:1',
      'docs/CHANGELOG.v1.md:1',
      'docs/UPPER.MARKDOWN:1',
      'docs/UPPER.MD:1',
      'docs/guide.md:1',
      'docs/notes.markdown:1',
      'docs/page.mdx:1',
    ])

    writeFileSync(join(fixtureRoot, '.no-mistakes.yaml'), 'enabled: false\n')
    expect(findRetiredGateOffenders(fixtureRoot)).toContain('.no-mistakes.yaml')
  } finally {
    rmSync(fixtureRoot, { recursive: true, force: true })
  }
})
