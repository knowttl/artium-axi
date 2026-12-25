import { createHash } from 'node:crypto'
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'

type Route = { command: string, flags: Record<string, string>, effect: string, operation?: string, stream?: boolean,
  operationId?: string, method?: string, path?: string, sensitiveInputs?: string[], privateResult?: boolean }
type ProxmoxContract = { id: string, path: string, callable: boolean, allowtoken?: number, policy: {
  effect: string, transport: string, secrets: string, sensitiveInputs?: string[] } }
type UniFiRoute = { command: string, effect: string, status: string, vendorOperationId: string,
  contracts: { version: string, parameters: { name: string }[], requestBody?: { content: { 'application/json': { schema: { $ref: string } } } } }[] }
const root = new URL('../tools/', import.meta.url)
const read = (tool: string, path: string): string => readFileSync(new URL(`node_modules/@knowttl/${tool}/${path}`, root), 'utf8')
const { catalogue, versions: unifiVersions } = await import(new URL('node_modules/@knowttl/unifi-axi/dist/catalogue.js', root).href) as { catalogue: UniFiRoute[], versions: string[] }
const proxmox = JSON.parse(read('proxmox-axi', 'artium-invocations.json')) as { commands: Route[] }
// The tool runs its SDN commands and the node network observation in a hosted run too, and they reach more than an existing role had.
// Artium refuses a command outside this inventory before it starts the tool, so they stay out of it.
const heldProxmoxCommands = proxmox.commands.filter(entry => entry.command === 'network observe' || /^\S+ \/cluster\/sdn(?:\/|$)/.test(entry.command))
if (heldProxmoxCommands.length !== 32) throw new Error('Proxmox held commands changed')
// Any other new command, flag or effect fails the build too, until someone decides here whether it stays out.
const reviewedProxmoxSurface = '4b756f920e960a0eac5c4ffeef68eb0b84ac790ab6627775d30a5048c48e8c83'
const proxmoxSurface = proxmox.commands.map(entry => [entry.command, entry.effect, entry.operationId ?? '', entry.privateResult ? 'private' : '', entry.stream ? 'stream' : '', ...Object.keys(entry.flags).sort()].join(' ')).sort()
const proxmoxSurfaceDigest = createHash('sha256').update(proxmoxSurface.join('\n')).digest('hex')
if (proxmoxSurfaceDigest !== reviewedProxmoxSurface) throw new Error(`Proxmox commands or flags changed (${proxmoxSurfaceDigest}). Decide whether each stays out, then update reviewedProxmoxSurface.`)
const proxmoxContracts = (JSON.parse(read('proxmox-axi', 'dist/contracts.json')) as { contracts: ProxmoxContract[] }).contracts
const reviewedWrites = JSON.parse(readFileSync(new URL('inventories/write-operations.json', root), 'utf8')) as {
  'proxmox-axi': { groups: { operations: Record<string, unknown> }[] } }
const reviewedProxmoxOperations = new Set(reviewedWrites['proxmox-axi'].groups.flatMap(group => Object.keys(group.operations)))
const blockedCommands = ['setup', 'update', 'auth', 'config', 'profile']
const proxmoxOperations = proxmoxContracts.filter(contract => contract.callable
  && reviewedProxmoxOperations.has(contract.id)
  && (['write', 'batch'].includes(contract.policy.effect)
    || contract.policy.transport === 'json' && contract.policy.effect === 'read' && contract.path.startsWith('/nodes/{node}/')))
const proxmoxWriteOperations = [...new Set(proxmoxOperations.map(contract => contract.id))].sort()
const proxmoxJsonOperations = proxmoxOperations.filter(contract => contract.policy.transport === 'json').map(contract => contract.id)
const reviewedProxmoxConfigFields: Record<string, string[]> = {
  'set /nodes/{node}/lxc/{vmid}/config': ['cores', 'description', 'digest', 'hostname', 'memory', 'node', 'onboot', 'vmid'],
  'set /nodes/{node}/qemu/{vmid}/config': ['cores', 'description', 'digest', 'memory', 'name', 'node', 'onboot', 'vmid'],
}
const proxmoxCommands = proxmox.commands.filter(entry => !entry.stream && (entry.effect === 'read'
  ? !entry.privateResult && !blockedCommands.includes(entry.command.split(' ')[0])
  : entry.operationId && proxmoxJsonOperations.includes(entry.operationId))).map(entry => ({ ...entry,
    privateResult: proxmoxOperations.some(contract => contract.id === entry.operationId && contract.policy.secrets === 'private-result'),
    sensitiveInputs: [...new Set(proxmoxOperations.filter(contract => contract.id === entry.operationId)
      .flatMap(contract => contract.policy.sensitiveInputs ?? []))],
    flags: { ...Object.fromEntries(Object.entries(entry.flags).filter(([name]) => !reviewedProxmoxConfigFields[entry.command]
      || !name.startsWith('api-') || reviewedProxmoxConfigFields[entry.command].includes(name.slice(4)))),
      ...(entry.effect === 'write' ? { 'protected-input': 'boolean' } : {}) } }))
const pins = JSON.parse(readFileSync(new URL('integrity.json', root), 'utf8')) as Record<string, { version: string, integrity: string }>
const unsafeOverrides = ['config', 'profile', 'origin', 'token', 'api-key', 'allow-insecure-http', 'session', 'body-file']
const qualifiedGrants: Record<string, string> = { 'network create': 'management', 'network update': 'management',
  'client action': 'action', 'device action': 'action', 'device interfaces ports action': 'action' }
// New UniFi commands stay out of hosted runs until a release decides who may use them.
const heldCommands = new Set(['hotspot guest list', 'hotspot guest show', 'hotspot guest unauthorize', 'hotspot guest unauthorize-many',
  'hotspot guest password issue', 'hotspot guest password revoke'])
const implemented = catalogue.filter(route => route.status === 'implemented' && !heldCommands.has(route.command))
if (heldCommands.size !== catalogue.filter(route => heldCommands.has(route.command)).length) throw new Error('UniFi held commands changed')
const writeOperations = [...new Set(implemented.filter(route => route.effect === 'write').flatMap(route => {
  const field = qualifiedGrants[route.command]
  const variants = field ? route.contracts.flatMap(contract => {
    const document = JSON.parse(read('unifi-axi', `evidence/sources/network-${contract.version}-openapi.json`)) as {
      components: { schemas: Record<string, { discriminator?: { propertyName: string, mapping: Record<string, string> } }> } }
    const name = contract.requestBody!.content['application/json'].schema.$ref.slice('#/components/schemas/'.length)
      .replaceAll('~1', '/').replaceAll('~0', '~')
    const discriminator = document.components.schemas[name].discriminator
    if (discriminator?.propertyName !== field) throw new Error('UniFi qualified write contract changed')
    return Object.keys(discriminator.mapping).map(value => `${route.vendorOperationId}:${value}`)
  }) : []
  return [route.vendorOperationId, ...variants]
}))].sort()
const specifications = {
  'unifi-axi': { schema: 'dist/axi-credential.schema.json', example: ['info'],
    sources: ['package.json', ...readdirSync(new URL('node_modules/@knowttl/unifi-axi/dist/', root))
      .filter(path => /\.(js|json)$/.test(path)).sort().map(path => `dist/${path}`), 'dist/SKILL.md',
      ...unifiVersions.map(version => `evidence/sources/network-${version}-openapi.json`)],
    commands: [{ command: '', flags: { help: 'boolean', site: 'value', full: 'boolean' }, effect: 'read' },
      { command: 'commands', flags: { help: 'boolean' }, effect: 'read' },
      { command: 'doctor', flags: { help: 'boolean', full: 'boolean' }, effect: 'read' },
      ...['write show', 'write reconcile'].map(command => ({ command, flags: { help: 'boolean', 'request-id': 'value' }, effect: 'read' })),
      ...implemented.map(entry => ({
        command: entry.command, operation: entry.vendorOperationId, effect: entry.effect, flags: { help: 'boolean',
          ...Object.fromEntries(entry.contracts[0].parameters.map(parameter => [parameter.name === 'siteId' ? 'site'
            : parameter.name.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`), 'value'])),
          ...(entry.command === 'site list' ? { site: 'value' } : {}),
          ...(entry.effect === 'read' ? { full: 'boolean' } : { execute: 'boolean', confirm: 'value', 'request-id': 'value' }),
          ...(entry.contracts.some(contract => contract.requestBody) ? { 'body-file': 'value' } : {}) },
      }))] as Route[] },
  'proxmox-axi': { schema: 'axi-credential.schema.json', example: ['get', '/version'],
    sources: ['package.json', 'README.md', 'artium-invocations.json', 'bin/proxmox-axi.mjs',
      // The files under dist/contracts repeat dist/contracts.json route by route.
      ...readdirSync(new URL('node_modules/@knowttl/proxmox-axi/dist/', root), { recursive: true, encoding: 'utf8' })
        .filter(path => path.endsWith('.js') || /^[^/]+\.json$/.test(path)).sort().map(path => `dist/${path}`)],
    commands: proxmoxCommands },
}
for (const [tool, spec] of Object.entries(specifications)) {
  const pkg = JSON.parse(read(tool, 'package.json')) as { name: string, version: string }
  if (pins[pkg.name].version !== pkg.version) throw new Error(`${tool} installed version differs from its pin`)
  const overrides = tool === 'unifi-axi' ? [...unsafeOverrides.filter(name => name !== 'body-file'), 'secret-output'] : [...unsafeOverrides, 'input-file']
  const commands = spec.commands.map(entry => ({ command: entry.command, effect: entry.effect,
    ...(entry.operation ? { operation: entry.operation } : {}),
    ...(tool === 'proxmox-axi' ? { ...(entry.operationId ? { operationId: entry.operationId, method: entry.method, path: entry.path } : {}),
      sensitiveInputs: entry.sensitiveInputs ?? [], ...(entry.privateResult ? { privateResult: true } : {}) } : {}),
    flags: Object.fromEntries(Object.entries(entry.flags).filter(([name]) => !overrides.includes(name)
      && !(tool === 'proxmox-axi' && entry.sensitiveInputs?.includes(name.replace(/^api-/, ''))))) }))
  const data = { generatedBy: 'scripts/network-read-inventory.ts', tool, package: pkg.name, version: pkg.version, integrity: pins[pkg.name].integrity,
    sources: [...spec.sources, spec.schema].map(path => ({ path, sha256: createHash('sha256').update(read(tool, path)).digest('hex') })),
    credentialSchema: JSON.parse(read(tool, spec.schema)) as Record<string, unknown>,
    writeOperations: tool === 'unifi-axi' ? writeOperations : proxmoxWriteOperations,
    ...(tool === 'proxmox-axi' ? { streamCommands: proxmox.commands.filter(entry => entry.stream).map(entry => ({
      command: entry.command, operationId: entry.operationId!, method: entry.method!, path: entry.path!, effect: entry.effect,
      privateResult: proxmoxOperations.some(contract => contract.id === entry.operationId && contract.policy.secrets === 'private-result'),
      sensitiveInputs: [...new Set(proxmoxOperations.filter(contract => contract.id === entry.operationId)
        .flatMap(contract => contract.policy.sensitiveInputs ?? []))],
      flags: { ...Object.fromEntries(Object.entries(entry.flags).filter(([name]) => !overrides.includes(name))),
        ...(entry.effect === 'write' ? { 'protected-input': 'boolean' } : {}) },
    })) } : {}),
    adapterBoundary: { unsafeOverrides: overrides,
      ...(tool === 'unifi-axi' ? { inputFileFlags: ['body-file'] } : {}),
      nativeWrites: tool === 'unifi-axi' ? 'native preview, exact grants, confirmation and durable request IDs'
        : 'JSON and managed byte writes with independent native/host grants, exact single-use preview confirmation, private results and durable journals',
      blockedCommands },
    commands, discovery: { commands: commands.map(entry => entry.command).filter(Boolean), example: spec.example,
      help: tool === 'unifi-axi'
        ? 'UniFi managed reads and native write previews. Run each command with --help for selectors and limits.\nExecution requires administrator Allow writes and exact native operation/variant grants; preview first, then repeat with --execute --confirm <confirmation> --request-id <stable-id>.\nUpload private JSON through --body-file. Use write show/reconcile with the same request ID after uncertainty; never resend automatically.\nLocal configuration, credential overrides, secret export and byte transports are unavailable in hosted execution.\n'
        : 'Proxmox managed reads, JSON writes and bounded byte streams. Run each command with --help for selectors and limits.\nWrites require both native profile operations and administrator host operation grants, off by default. Use --preview, then repeat identical inputs with --confirm <confirmation>.\nThe administrator saves an API token (preferred) or username/password; users have no separate Proxmox login. Password tickets are acquired automatically and cached in memory for at most five minutes. TFA accounts require an API token.\nUse --protected-input with bounded private stdin {api,secrets}; sensitive values require PVE_INPUT_ env SecretRefs and never arguments or server files.\nProtected results are retrieved once through result take <operation> <id> into an inherited private pipe.\nUse stream limits, then stream -- transfer|duplex <native arguments> with PROXMOX_AXI_STREAM_FD and a distinct private setup descriptor for duplex. Upload --input-file is local only; previews bind verified source bytes and SHA-256.\nUse journal show/reconcile <id> and journal-bound task status/log/wait after uncertainty; never resend a consumed confirmation or reconnect an interrupted write.\n' } }
  if (tool === 'proxmox-axi' && [...data.commands, ...data.streamCommands ?? []].some(entry => heldProxmoxCommands.some(held => held.command === entry.command))) throw new Error('A held Proxmox command is in the inventory')
  const output = JSON.stringify(data, null, 2) + '\n'
  const target = new URL(`inventories/${tool}.json`, root)
  if (process.argv.includes('--write')) writeFileSync(target, output)
  else if (readFileSync(target, 'utf8') !== output) throw new Error(`${tool} inventory is stale`)
}
