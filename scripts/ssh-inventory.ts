import { createHash } from 'node:crypto'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = new URL('../tools/', import.meta.url)
const base = new URL('node_modules/@knowttl/ssh-axi/', root)
const read = (path: string) => readFileSync(new URL(path, base), 'utf8')
const pkg = JSON.parse(read('package.json')) as { name: string, version: string }
const pins = JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8')) as Record<string, { version: string, integrity: string }>
if (pins[pkg.name].version !== pkg.version) throw new Error('SSH installed version differs from its pin')
const metadata = JSON.parse(read('artium-invocations.json')) as { revision: number,
  commands: { command: string, arguments: number, flags: Record<string, string>, effect: string }[] }
// The two files that declare the tool's commands, arguments, flags, effect labels and credential rules, as reviewed. Any change in them stops here until it is reviewed.
const digest = (path: string) => createHash('sha256').update(readFileSync(new URL(path, base))).digest('hex')
const reviewed = { 'artium-invocations.json': '40f2dcb485bdcf0fc36748640e60e7d0c623f0f038981b83ec3c2e87a67d81a4',
  'axi-credential.schema.json': '9d769f2e367a59d577acfe210603f218548f9201adbcecbf82afb39bc4465c8b' }
for (const [path, sha256] of Object.entries(reviewed)) if (digest(path) !== sha256) throw new Error(`Review the changes in ssh-axi ${path}, then update its digest here: ${digest(path)}`)
// The tool labels these as writes. Artium keeps them reads: a token that may write is offered them while Allow writes is off, a locked host still accepts them, and a read-only token is refused them by sshReadOnlyRefused.
const keptReads = ['connection open', 'connection set']
for (const entry of metadata.commands) if (keptReads.includes(entry.command)) entry.effect = 'read'
const credentialSchema = JSON.parse(read('axi-credential.schema.json')) as { properties: Record<string, unknown>, 'x-commands': Record<string, { effect?: string }> }
// maxTimeoutSeconds would raise the 600 second ceiling, so it stays an unknown field. The effect labels are Artium's own, above.
delete credentialSchema.properties.maxTimeoutSeconds
for (const entry of Object.values(credentialSchema['x-commands'])) delete entry.effect
const commands = metadata.commands.filter(command => ['home', 'host list', 'host show', 'doctor'].includes(command.command))
const managedCommands = metadata.commands.filter(command => command.command === 'exec'
  || command.command.startsWith('execution ') || command.command.startsWith('connection '))
const sources = ['package.json', 'axi-credential.schema.json', 'artium-invocations.json', 'README.md',
  ...readdirSync(new URL('dist/', base), { recursive: true, withFileTypes: true }).filter(entry => entry.isFile())
    .map(entry => relative(fileURLToPath(base), join(entry.parentPath, entry.name))).sort()].map(path => ({ path, sha256: digest(path) }))
const data = { generatedBy: 'scripts/ssh-inventory.ts', tool: 'ssh-axi', package: pkg.name, ...pins[pkg.name], sources,
  credentialSchema, commands, managedCommands,
  adapterBoundary: { credentials: 'Dedicated encrypted SSH credentials and caller-filtered ordinary host bindings only.',
    writes: 'Execution is an open passthrough: it needs no Allow writes switch and uses signed preparations and durable claims. A read-only host, a read-only token, a delegated grant without API writes for exec and SSH_AXI_READ_ONLY refuse it. Sudo uses a distinct approved account and credential. Reusable connections belong to one caller and session, never reconnect automatically, and require confirmation to close active work.' },
  requirements: { timeoutMs: 17_000, runtime: 'node' }, discovery: {
    commands: [...commands.filter(route => route.command !== 'home'), ...managedCommands].map(route => route.command), example: ['host', 'list'],
    help: 'Discover granted SSH hosts with host list, host show <host> and doctor <host>.\nDoctor authenticates without remote execution.\nUse exec <host> --command <text> --confirm for arbitrary commands; execution needs a writable host and caller grants, not the Allow writes switch.\nSudo additionally requires its separate approved account, credential and caller grant.\nA private command-free receipt is saved before submission; execution show without an ID recovers it. No automatic replay.\nUse execution list, execution show <id> --full and execution cancel <id> --confirm for retained jobs.\nUse connection open/list/show/set/close and exec --connection <id> for owned reusable transports; no automatic reconnection.\nConnections allow one active command, default to 10 minutes idle within the host ceiling, and have an 8-hour maximum age, four per user and sixteen globally.\nCommands have a 1-600 second deadline and retain at most 8192 bytes per output stream for 14 days, encrypted; sanitized command metadata is retained for 90 days.\nAdministrators manage independently verified hosts and encrypted keys at /admin/ssh and inspect or export retained metadata at /admin/ssh/audit.\nCredentials, endpoints and trust cannot be overridden in arguments. Native Windows protected-file custody remains unavailable.\n' } }
const output = JSON.stringify(data, null, 2) + '\n'
const target = new URL('inventories/ssh-axi.json', root)
if (process.argv.includes('--write')) writeFileSync(target, output)
else if (readFileSync(target, 'utf8') !== output) throw new Error('SSH inventory is stale')
console.log(`inventory: ssh-axi ${pkg.version}, ${commands.length} read routes`)
