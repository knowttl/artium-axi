import { createHash } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'

// Stands for the native `shodan-axi download` command: it answers its preview and writes a synthetic export, and contacts no service.
const option = name => process.argv[process.argv.indexOf(name) + 1]
if (!process.argv.includes('--execute')) console.log(JSON.stringify({ status: 'preview', token: '00000000-0000-4000-8000-000000000001', operation: 'OP-003', total: 1, queryCredits: 1 }))
else {
  const path = `${option('--filename')}.json.gz`, bytes = gzipSync('{"ip_str":"192.0.2.1"}\n')
  writeFileSync(path, bytes, { mode: 0o600 })
  console.log(JSON.stringify({ path, count: 1, total: 1, requests: 1, complete: true, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') }))
}
