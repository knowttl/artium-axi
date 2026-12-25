import { readFileSync, realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'

// The published client keeps its fixed Graph origin and its own MSAL client. Only this test preload answers sign-in and redirects Graph.
const target = new URL(process.env.ARTIUM_TEST_MG_ORIGIN)
if (target.protocol !== 'https:' || target.hostname !== 'localhost') throw new Error('Expected local fake Graph')
let root = dirname(process.argv[1])
while (JSON.parse((() => { try { return readFileSync(join(root, 'package.json'), 'utf8') } catch { return '{}' } })()).name !== '@knowttl/mg-axi') {
  if (dirname(root) === root) throw new Error('mg-axi package not found'); root = dirname(root)
}
const require = createRequire(join(realpathSync(root), 'package.json')), msalRoot = dirname(require.resolve('@azure/msal-node/package.json'))
const exported = JSON.parse(readFileSync(join(msalRoot, 'package.json'), 'utf8')).exports['.']
const entry = exported.import?.default ?? exported.import ?? exported.default
const { ConfidentialClientApplication } = await import(pathToFileURL(join(msalRoot, typeof entry === 'string' ? entry : entry.default)).href)
ConfidentialClientApplication.prototype.acquireTokenByClientCredential = async function () {
  return { accessToken: 'CANARY-graph-token', authority: `${this.config.auth.authority}/`, expiresOn: new Date(Date.now() + 3_600_000) }
}
const send = globalThis.fetch
globalThis.fetch = (input, options) => {
  const url = new URL(input instanceof Request ? input.url : input)
  if (url.origin !== 'https://graph.microsoft.com') throw new Error('Unexpected fake Graph origin')
  return send(new URL(url.pathname + url.search, target), { ...options, headers: { ...Object.fromEntries(new Headers(options?.headers ?? (input instanceof Request ? input.headers : undefined))), host: url.host } })
}
