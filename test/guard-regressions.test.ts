import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'

const root = fileURLToPath(new URL('..', import.meta.url))

it('passes the guard regression cases that guard-regressions.mjs runs with node --test', () => {
  const result = spawnSync(process.execPath, ['--test', 'test/guard-regressions.mjs'], { cwd: root, encoding: 'utf8' })
  expect(result.stdout + result.stderr).not.toMatch(/^# fail [1-9]/m)
  expect(result.status).toBe(0)
})
