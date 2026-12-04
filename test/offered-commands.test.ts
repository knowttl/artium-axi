import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { expect, test } from 'vitest'

const { adoSurface, ghSurface, unadmittedCommands, unknownGhGroups } = await import(new URL('../scripts/offered-commands.mjs', import.meta.url).href)
const review = JSON.parse(readFileSync(new URL('../tools/offered-review.json', import.meta.url), 'utf8')) as Record<string, string[]>

test.each(Object.keys(review))('%s offers no command that is neither admitted, blocked nor reviewed in tools/offered-review.json', async tool => {
  expect(await unadmittedCommands(tool),
    `${tool} upstream commands changed: admit or block each new command in its inventory generator, or record the decision with pnpm offered:generate`)
    .toEqual(review[tool])
})

test('the pinned gh-axi offers no top-level group missing from the inventory group list', async () => {
  expect(await unknownGhGroups(), 'new upstream gh-axi group: admit it in scripts/gh-inventory.mjs or list it under blockedCommands').toEqual([])
})

test('a top-level gh-axi group absent from the inventory group list is reported with its commands', async () => {
  const help = ([first]: string[]) => first === undefined
    ? 'usage: gh-axi [command] [args] [flags]\ncommands[3]:\n  (none)=dashboard, issue, agent-task'
    : `usage: gh-axi ${first} <subcommand> [flags]\nsubcommands[2]:\n  list, view <number>`
  expect(await unknownGhGroups(help)).toEqual(['agent-task'])
  expect((await ghSurface(help)).offered).toEqual(['home', 'issue list', 'issue view', 'agent-task list', 'agent-task view'])
})

test('concurrent ghSurface calls return identical results without mutating process streams or exitCode', async () => {
  const stdoutWrite = process.stdout.write
  const stderrWrite = process.stderr.write
  const argv = process.argv
  const previousExitCode = process.exitCode
  process.exitCode = 7
  try {
    const firstPromise = ghSurface()
    const secondPromise = ghSurface()
    expect(process.stdout.write).toBe(stdoutWrite)
    expect(process.stderr.write).toBe(stderrWrite)
    expect(process.argv).toBe(argv)
    const [first, second] = await Promise.all([firstPromise, secondPromise])
    expect(first.groups).toEqual(second.groups)
    expect(first.offered).toEqual(second.offered)
    expect(first.offered.length).toBeGreaterThan(0)
    expect(process.stdout.write).toBe(stdoutWrite)
    expect(process.stderr.write).toBe(stderrWrite)
    expect(process.argv).toBe(argv)
    expect(process.exitCode).toBe(7)
  } finally {
    process.exitCode = previousExitCode
  }
})

test('an ado-axi verb that takes no arguments is reported as offered', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-offered-'))
  try {
    const helpModule = join(directory, 'help.mjs')
    writeFileSync(helpModule, `export const COMMAND_HELP = { cache: 'ado-axi cache\\n\\nlist  [--limit 30]\\nsync  refreshes the cache' }\n`)
    expect([...new Set((await adoSurface(pathToFileURL(helpModule))).offered)]).toEqual(['cache', 'cache list', 'cache sync'])
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})
