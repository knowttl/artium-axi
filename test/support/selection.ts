import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { decode } from '@toon-format/toon'

export const repositoryRoot = fileURLToPath(new URL('../..', import.meta.url))

const vitestBinary = join(repositoryRoot, 'node_modules/vitest/vitest.mjs')

export function listFiles(root: string, args: string[]) {
  const result = spawnSync(process.execPath, [vitestBinary, 'list', '--filesOnly', ...args], { cwd: root, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`vitest list ${args.join(' ')} failed: ${result.stderr}`)
  return result.stdout.split('\n').map(line => line.replace(/^\[[^\]]+\] /, '').trim()).filter(line => /\.[cm]?[jt]s$/.test(line))
}

function withoutNamePattern(args: string[]) {
  const index = args.indexOf('-t')
  return index === -1 ? args : args.filter((_, position) => position !== index && position !== index + 1)
}

export function selectedByCheck(root: string, check: string[], scripts: Record<string, string>): string[] {
  if (check[0] === 'pnpm' && check[1] === 'exec' && check[2] === 'vitest' && check[3] === 'run') {
    return listFiles(root, withoutNamePattern(check.slice(4)))
  }
  const script = check[0] === 'pnpm' ? scripts[check[1] ?? ''] : undefined
  if (script === undefined) return []
  const tokens = script.split(/\s+/)
  const nodeTests = script.includes('node --test') ? tokens.filter(token => /^test\/.*\.(?:ts|mjs)$/.test(token)) : []
  const vitestTests = script.includes('vitest run') ? listFiles(root, withoutNamePattern(tokens.slice(tokens.indexOf('run') + 1))) : []
  return [...nodeTests, ...vitestTests]
}

export function selectedByChecks(root: string, checks: string[][], scripts: Record<string, string>) {
  const selected = new Set<string>()
  for (const check of checks) for (const file of selectedByCheck(root, check, scripts)) selected.add(file)
  return selected
}

export const requiredScriptChecks: string[][] = [['pnpm', 'test']]

export function selectedByRequired(root: string, checks: string[][], scripts: Record<string, string>) {
  return selectedByChecks(root, [...checks, ...requiredScriptChecks], scripts)
}

export function planChecks(mode: '--fast' | '--full') {
  const plan = spawnSync(process.execPath, [join(repositoryRoot, 'scripts/test-gate.ts'), '--plan', mode], { cwd: repositoryRoot, encoding: 'utf8' })
  if (plan.status !== 0) throw new Error(`test-gate --plan ${mode} failed: ${plan.stderr}`)
  return (decode(plan.stdout) as { checks: string[][] }).checks
}

export function packageScripts(root: string) {
  return JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).scripts as Record<string, string>
}

export function selectedByRequiredCommands() {
  const checks = [...planChecks('--fast'), ...planChecks('--full')]
  return selectedByRequired(repositoryRoot, checks, packageScripts(repositoryRoot))
}
