import { execFileSync } from 'node:child_process'
import { test } from 'vitest'

test.each([
  ['gitea', 'gitea'],
  ['network-read', 'unifi'],
  ['network-read', 'proxmox'],
])('%s inventory matches the committed bytes with reversed %s dist entries', (script, tool) => {
  execFileSync(process.execPath, ['--input-type=module', '--eval', `
    import fs from 'node:fs'
    import { syncBuiltinESMExports } from 'node:module'

    const readdir = fs.readdirSync
    fs.readdirSync = (path, ...options) => {
      const entries = readdir(path, ...options)
      return String(path).endsWith('/@knowttl/${tool}-axi/dist/') ? entries.sort().reverse() : entries
    }
    syncBuiltinESMExports()
    await import('./scripts/${script}-inventory.ts')
  `])
})
