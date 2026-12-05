import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { on, once } from 'node:events'
import { writeFileSync } from 'node:fs'
import { createInterface } from 'node:readline'
import { test } from 'node:test'

test('compiled server starts in an isolated container and serves SQLite readiness', { timeout: 20_000 }, async () => {
  const passwordFile = '/tmp/synthetic-admin-password'
  writeFileSync(passwordFile, 'CANARY-container-password', { mode: 0o600 })
  const server = spawn(process.execPath, ['dist/src/server/main.js'], {
    env: { ...process.env, ARTIUM_AXI_DATABASE_FILE: '/tmp/artium.db',
      ARTIUM_AXI_ADMIN_USERNAME: 'synthetic-admin', ARTIUM_AXI_ADMIN_PASSWORD_FILE: passwordFile,
      ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 1).toString('base64') },
    stdio: ['ignore', 'inherit', 'pipe'],
  })
  const exited = once(server, 'exit')
  const logs = createInterface({ input: server.stderr })
  try {
    for await (const [line] of on(logs, 'line', { close: ['close'], signal: AbortSignal.timeout(12_000) })) {
      process.stderr.write(line + '\n')
      if (JSON.parse(line).event === 'listening') break
    }
    const response = await fetch('http://127.0.0.1:8080/health/ready', { signal: AbortSignal.timeout(3_000) })
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { status: 'ok' })
  } finally {
    logs.close()
    server.kill('SIGTERM')
    await exited
  }
})
