import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { DOMAINS } from '../tools/node_modules/@knowttl/awx-axi/dist/cli.js'
import { createSkillMarkdown } from '../tools/node_modules/@knowttl/awx-axi/dist/skill.js'

const tokenIssuanceHelp = 'Artium blocks raw token issuance. Use user token-create for protected token delivery.'

const root = new URL('../tools/', import.meta.url)
const packageRoot = new URL('node_modules/@knowttl/awx-axi/', root)
const pkg = JSON.parse(readFileSync(new URL('package.json', packageRoot), 'utf8'))
const pin = JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8'))[pkg.name]
if (pkg.version !== pin.version) throw new Error('Pin mismatch for awx-axi')
const reads = {
  job: 'list show stdout events hosts watch', template: 'list show object-roles survey',
  workflow: 'list show object-roles survey nodes template-nodes template-node', organization: 'list show',
  'system-job-template': 'list show', 'system-job': 'list show events notifications',
  credential: 'list show object-roles', approval: 'list show', 'ad-hoc': 'list show events stdout',
  project: 'list show playbooks updates roles', inventory: 'list show groups hosts sources updates constructed-list constructed-show',
  host: 'list show inspect', group: 'list show', 'inventory-source': 'list show', schedule: 'list show',
  'execution-environment': 'list show', user: 'list show', notification: 'list show',
  'notification-template': 'list show', 'activity-stream': 'list show',
  api: 'get', team: 'list show users projects credentials roles object-roles access-list', role: 'list show parents children users teams',
}
const writeVerbs = /^(?:(?:host-bulk|host|group|source|node|token|credential)-)?(?:create|edit|delete|post|put|patch|copy|launch|cancel|relaunch|approve|deny|sync|test|grant|revoke)$|-(?:add|remove|link|unlink|add-approval)$|^group-(?:add|remove)-(?:host|child)$/
const passthroughWrites = ['api post', 'api put', 'api patch', 'api delete']
const operationalWrites = ['job launch', 'job cancel', 'job relaunch', 'template launch', 'workflow launch',
  'approval approve', 'approval deny', 'project sync', 'inventory sync', 'ad-hoc launch',
  'system-job-template launch', 'system-job cancel', 'notification-template test']
const structuredInputFlags = ['extra-vars', 'variables', 'source-vars', 'module-args', 'args', 'scm-url']
// New upstream flags that would widen today's access; admit one only as its own reviewed change.
const heldFlags = { 'ad-hoc launch': ['become', 'forks'] }
for (const [command, names] of Object.entries(heldFlags)) {
  const offered = DOMAINS.flatMap(domain => domain.subcommands.filter(route => `${domain.name} ${route.name}` === command).flatMap(route => route.flags.map(flag => flag.name)))
  if (names.some(name => !offered.includes(name))) throw new Error(`Held flags no longer match ${command}`)
}
const inputFileFlags = ['inputs-file', 'password-file', 'credential-passwords-file', 'hosts-file', 'configuration-file', 'config-file', 'messages-file', 'body-file', ...structuredInputFlags]
const commands = DOMAINS.flatMap(domain => domain.subcommands.map(route => {
  const read = reads[domain.name]?.split(' ').includes(route.name)
  if (!read && !writeVerbs.test(route.name)) throw new Error(`Unclassified command: ${domain.name} ${route.name}`)
  const command = `${domain.name} ${route.name}`
  return { command, effect: read ? 'read' : passthroughWrites.includes(command) ? 'passthrough-write' : operationalWrites.includes(command) ? 'write' : 'configuration-write',
    ...(!read && (['user', 'role'].includes(domain.name) || domain.name === 'team' && route.name !== 'credential-create' || domain.name === 'organization'
      && /^(create|edit|delete|(?:admin|user|team)-(?:add|remove))$/.test(route.name)) ? { securityAdministration: true } : {}),
    flags: { help: 'boolean', ...Object.fromEntries(route.flags.filter(flag => !heldFlags[command]?.includes(flag.name)).map(flag => [flag.name, flag.takesValue ? 'value' : 'boolean'])) },
    positionals: route.positionals }
}))
for (const command of ['home', 'doctor', 'auth status']) commands.push({ command, effect: 'read', flags: { help: 'boolean' }, positionals: { names: [], required: 0 } })
for (const command of ['auth login', 'auth logout', 'setup', 'config path', 'profile list', 'update']) {
  commands.push({ command, effect: 'blocked', flags: { help: 'boolean' }, positionals: { names: [], required: 0 } })
}
const sources = readdirSync(new URL('dist/', packageRoot), { recursive: true }).filter(path => path.endsWith('.js')).sort()
  .map(path => ({ path: `dist/${path}`, sha256: createHash('sha256').update(readFileSync(new URL(`dist/${path}`, packageRoot))).digest('hex') }))
const skill = [
  [/^`api post bulk\/job_launch\/` starts every listed job .*$/m, 'Artium refuses raw `bulk/job_launch/`.\n' + tokenIssuanceHelp],
  [", `--become`, `--verbosity <0-5>`, and `--forks <n>` to preview", ', and `--verbosity <0-5>` to preview'],
].reduce((text, [upstream, managed]) => {
  const changed = text.replace(upstream, managed)
  if (changed === text) throw new Error(`Skill text no longer holds ${upstream}`)
  return changed
}, createSkillMarkdown())
export const data = { generatedBy: 'scripts/awx-inventory.mjs', tool: 'awx-axi', ...pin,
  parserEvidence: 'Published domain registry, reviewed plan effects and transport safety gates', sources,
  credentialSchema: JSON.parse(readFileSync(new URL('axi-credential.schema.json', packageRoot), 'utf8')),
  skillSha256: createHash('sha256').update(skill).digest('hex'),
  adapterBoundary: { unsafeOverrides: ['config', 'profile', 'origin', 'verify-ssl', 'allow-http'],
    blockedCommands: ['auth login', 'auth logout', 'setup', 'config', 'profile', 'update'],
    nativeWrites: 'host-classified', waitTimeoutSeconds: 50, structuredInputFlags, inputFileFlags,
    inputs: { stdin: 'credential inputs-file and password-file only', files: 'TD-066 private uploads; structured flags accept inline values or @local-file' } },
  discovery: { commands: [...DOMAINS.map(domain => domain.name), 'auth status', 'doctor'],
    example: ['job', 'list', '--limit', '1'],
    help: 'awx-axi job list [--status <s>] [--type <t>] [--failed] [--since <time>] [--limit <n>]\nArtium manages the controller origin, verified TLS and token. Every named write, including configuration, deletes, removals and security administration, requires administrator allowWrites and --confirm. Administrator allowWrites defaults off and gates previews and execution. Allow destructive deletes (allowDeletes) separately defaults off and additionally gates named deletes and bulk host operations. Allow security administration (allowSecurityAdministration) separately defaults off and additionally gates organization create/edit/delete, membership and administrator changes, user/team/role administration and token creation/revocation. Existing installs with writes enabled lose security-administration access until an administrator enables allowSecurityAdministration. Preview with --dry-run, then repeat with --confirm. Existing installs with writes enabled lose delete and bulk access until an administrator enables allowDeletes. Raw api post, put, patch and delete send immediately without allowWrites, preview or --confirm; they need raw API read-writes mode and a role raw API grant, refuse bulk/job_launch, and send launch credential passwords only while allowWrites is on. ' + tokenIssuanceHelp + ' Reads and help remain available. AWX permissions still apply. File flags upload local bytes privately; structured flags and SCM URLs accept inline text or @local-file. Use protected local files for sensitive URLs. Credential inputs-file and password-file accept stdin (-). Server file paths and unsafe overrides remain blocked. Waits (job watch and --wait) last at most 50 seconds, the default; larger --timeout values are refused. Resume with job watch. job stdout --download <name> returns a protected result reference to the bounded redacted log, consumed once like a token. Token creation returns a protected result reference, never token bytes. Save its path using an authenticated GET within five minutes; it is consumed once and requires the same caller, current access and managed credential revision. Managed logout uses user token-revoke <numeric-token-id> with preview and confirmation; account removal does not revoke a PAT.\n' },
  suggestionFields: ['help'], format: 'TOON', commands }
const outputs = [['inventories/awx-axi.json', JSON.stringify(data, null, 2) + '\n'], ['skills/awx-axi/SKILL.md', skill]]
export function updateInventory() {
  for (const [path, contents] of outputs) {
    const destination = new URL(path, root)
    if (process.argv.includes('--write')) { mkdirSync(new URL('./', destination), { recursive: true }); writeFileSync(destination, contents) }
    else if (readFileSync(destination, 'utf8') !== contents) throw new Error('Inventory out of date: awx-axi; review pinned commands and effects')
  }
  console.log(`inventory: awx-axi ${pkg.version}, ${commands.length} commands`)
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) updateInventory()
