import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, expect, test } from 'vitest'

// The structural check behind the hosted marker: a process started anywhere but src/server/tool-process.ts could leave the marker out.

const script = join(import.meta.dirname, '..', 'scripts', 'tool-process-policy.ts')
const roots: string[] = []
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }) })
function tree(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'artium-tool-process-policy-')); roots.push(root)
  for (const [name, content] of Object.entries(files)) { mkdirSync(dirname(join(root, name)), { recursive: true }); writeFileSync(join(root, name), content) }
  const r = spawnSync(process.execPath, [script, root + '/'], { encoding: 'utf8' }); return { status: r.status, output: r.stdout + r.stderr }
}

test.each([
  ['a spawn import', 'runner/planted.ts', "import { spawn } from 'node:child_process'", 'runner/planted.ts: starts processes outside tool-process.ts'],
  ['a mixed import', 'planted.ts', "import { fork, type ChildProcess } from 'child_process'", 'planted.ts: starts processes outside tool-process.ts'],
  ['a re-export', 'planted.ts', "export { execFile } from 'node:child_process'", 'planted.ts: starts processes outside tool-process.ts'],
  ['a dynamic import', 'planted.ts', "export const load = () => import('node:child_process')", 'planted.ts: loads node:child_process outside tool-process.ts'],
  ['a built-in module lookup', 'planted.ts', "process.getBuiltinModule('node:child_process').spawn('x')", 'planted.ts: loads node:child_process outside tool-process.ts'],
])('refuses %s outside tool-process.ts', (_name, file, content, failure) => {
  const r = tree({ [file]: content })
  expect(r.status).not.toBe(0)
  expect(r.output).toContain(failure)
})

test('accepts type-only imports, tests and the owner, and the server as it is', () => {
  expect(tree({
    'kubernetes-sessions.ts': "import type { ChildProcess } from 'node:child_process'\nimport { type Serializable } from 'child_process'",
    'runner/runner.test.ts': "import { spawn } from 'node:child_process'",
    'tool-process.ts': "import { spawn } from 'node:child_process'",
  }).status).toBe(0)
  expect(spawnSync(process.execPath, [script], { encoding: 'utf8' }).status).toBe(0)
})
