import { execToolSync } from '../tool-process.js'
import { realpathSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import inventory from '../../../tools/inventories/shodan-axi.json' with { type: 'json' }
import { ArtiumError } from '../../shared/errors.js'
import { runtimePath, toolPaths } from '../config.js'
import { verifySourceHashes } from './factory.js'

const verifiedCache = new Map<string, string>()

export function verifyShodanPackage() {
  try {
    const exe = realpathSync(toolPaths['shodan-axi']), root = resolve(dirname(exe), '..')
    if (exe !== join(root, 'bin', 'shodan-axi.js')) throw new Error('Unexpected executable')
    if (!verifySourceHashes(verifiedCache, exe, p => join(root, p), inventory.sources, `${exe}|`)) return
    if (execToolSync('shodan-axi', process.execPath, [exe, '--version'], { env: { PATH: runtimePath }, encoding: 'utf8', timeout: 5000, maxBuffer: 4096 }).trim() !== inventory.version) {
      verifiedCache.delete(exe); throw new Error('Version differs from inventory')
    }
  } catch { throw new ArtiumError('SPAWN_FAILED') }
}
