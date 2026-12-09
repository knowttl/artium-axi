import { spawn } from 'node:child_process'
import { expect, test } from 'vitest'

test('the host updater suite passes', async () => {
  const child = spawn(process.execPath, ['--test', '--test-reporter=spec', 'test/host-update.test.mjs'],
    { env: { ...process.env, NODE_OPTIONS: '', NODE_TEST_CONTEXT: undefined }, stdio: ['ignore', 'pipe', 'pipe'] })
  let output = ''
  child.stdout.on('data', chunk => { output += chunk })
  child.stderr.on('data', chunk => { output += chunk })
  const status = await new Promise(done => child.on('close', done))
  expect(status, output).toBe(0)
}, 600_000)
