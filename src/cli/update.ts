import { createHash, randomUUID } from 'node:crypto'
import { copyFileSync, existsSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { ArtiumError } from '../shared/errors.js'
import { Client } from './http.js'

export async function update(): Promise<string> {
  const exe = realpathSync(process.argv[1]), meta = join(dirname(exe), '..', 'package.json')
  if (existsSync(meta) && JSON.parse(readFileSync(meta, 'utf8')).name === '@knowttl/artium-axi') throw new ArtiumError('INVALID_INPUT', 'This client was installed from npm.', 'Run npm install -g @knowttl/artium-axi@latest.')
  const client = new Client()
  const bundle = await client.request('/cli/artium-axi.mjs', 'GET', undefined, undefined, true)
  const digest = (await client.request('/cli/artium-axi.mjs.sha256', 'GET', undefined, undefined, true)).toString('utf8').trim().split(/\s+/)[0]
  if (!/^[a-fA-F0-9]{64}$/.test(digest) || createHash('sha256').update(bundle).digest('hex') !== digest.toLowerCase()) throw new ArtiumError('INVALID_RESPONSE', 'The downloaded client failed SHA-256 verification.', 'Run artium-axi update again after checking the server bundle and checksum.')
  const tmp = `${exe}.${randomUUID()}.tmp`
  try { writeFileSync(tmp, bundle, { flag: 'wx', mode: statSync(exe).mode & 0o777 }); copyFileSync(exe, `${exe}.bak`); renameSync(tmp, exe) }
  catch { throw new ArtiumError('INTERNAL_ERROR', 'The client could not be replaced.', 'Check write permissions for the client file and its directory, then run artium-axi update.') }
  finally { rmSync(tmp, { force: true }) }
  return 'status: updated\nnext: artium-axi --version\n'
}
