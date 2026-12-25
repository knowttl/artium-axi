import { createHash, randomUUID } from 'node:crypto'
import { constants, existsSync } from 'node:fs'
import { access, mkdir, open, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { isIP } from 'node:net'
import { dirname, isAbsolute, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { Ajv2020 } from 'ajv/dist/2020.js'
import type { ValidateFunction } from 'ajv'
import { decode, encode } from '@toon-format/toon'
import { z } from 'zod'
import btInv from '../../../tools/inventories/beyondtrust-axi.json' with { type: 'json' }
import cpInv from '../../../tools/inventories/checkpoint-axi.json' with { type: 'json' }
import hyInv from '../../../tools/inventories/hybrid-axi.json' with { type: 'json' }
import tnInv from '../../../tools/inventories/tenable-axi.json' with { type: 'json' }
import ldInv from '../../../tools/inventories/ldap-axi.json' with { type: 'json' }
import ufInv from '../../../tools/inventories/unifi-axi.json' with { type: 'json' }
import haInv from '../../../tools/inventories/ha-axi.json' with { type: 'json' }
import vcInv from '../../../tools/inventories/vectra-axi.json' with { type: 'json' }
import mgInv from '../../../tools/inventories/mg-axi.json' with { type: 'json' }
import fcInv from '../../../tools/inventories/falcon-axi.json' with { type: 'json' }
import gtInv from '../../../tools/inventories/gitea-axi.json' with { type: 'json' }
import tcInv from '../../../tools/inventories/technitium-axi.json' with { type: 'json' }
import shInv from '../../../tools/inventories/shodan-axi.json' with { type: 'json' }
import kbInv from '../../../tools/inventories/kubernetes-axi.json' with { type: 'json' }
import { checkpointEventActionOperation, falconOpenOperations, falconWriteOperations, inputFileSchema, inputLimits, nativeSettingsSchemas, tenableWriteSettings, toolAllowsWrites, transferCommand, transferOperations, transferTool, transferWarning } from '../../shared/api.js'
import { discoveryHelp } from '../../shared/discovery-help.js'
import { ArtiumError } from '../../shared/errors.js'
import { beforeOptionTerminator, falconGraphqlQueryIndex, hasHaHelpOption, normalizeGiteaFileArguments } from '../../shared/file-input.js'
import { giteaWriteOperations } from '../../shared/gitea-writes.js'
import { kubernetesHostedRoutes, resolveKubernetesHostedCommand } from '../../shared/kubernetes.js'
import applicationMode from '../../shared/mg-application-mode.json' with { type: 'json' }
import { mutationReceiptSchema, type MutationReceipt } from '../../shared/mutation-outcome.js'
import { technitiumInput, technitiumObject } from '../../shared/technitium-input.js'
import { runnerLimits, toolPaths } from '../config.js'
import type { RunnerInput } from '../runner/input.js'
import { RunnerError } from '../runner/runner.js'
import type { SecretSource } from '../store/secret-source.js'
import { hostedMarker } from '../tool-process.js'
import { classifyCommand } from './classify.js'
import { CredentialProfile, isCanonicalHttpsOrigin, loadCredentialProfile } from './credential-profile.js'
import { createInventoryAdapter, hostWritePolicy, indexInventory, isReadOnlyCall, loadCheckedCredential, matchPrefixRoute, memoizeParse, parseStandardArgs, prepareArtifactCall, stageUploads } from './factory.js'
import { invalidCommand, unknownFlag } from './input-diagnostics.js'
import { mgReadCommands, vectraReadCommands } from './reviewed-reads.js'
import { verifyShodanPackage } from './shodan-package.js'
import type { Adapter, PreparedCall } from './types.js'
import { writePolicy } from './write-policy.js'

const nonempty = z.string().min(1).refine(v => v.trim().length > 0)
const guid = z.string().regex(/^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$/)
const apiOpen4 = ['api post', 'api put', 'api patch', 'api delete'] as const, apiOpen4Set = new Set<string>(apiOpen4)
const wrapPolicy = <T extends ReturnType<typeof writePolicy>>(fn: (s: Record<string, unknown>, ops?: readonly string[]) => { pol: T, s: Record<string, unknown> }) => ({
  read: (s: Record<string, unknown>) => { const r = fn(s); return r.pol.read(r.s) },
  authorize: (s: Record<string, unknown>, a: (op: string) => boolean) => { const r = fn(s); return r.pol.authorize(r.s, a) },
  update: (s: Record<string, unknown>, i: Parameters<T['update']>[1]) => { const r = fn(s, i.operations); return r.pol.update(r.s, i) },
})

// BeyondTrust
export const beyondtrustManifest = { ...btInv, ...btInv.adapterBoundary }, beyondtrustProfile = new CredentialProfile(btInv.credentialSchema, 'beyondtrust-axi'), beyondtrustCredentialSchema = beyondtrustProfile.credentialSchema
export const beyondtrustWritePolicy = writePolicy({ allowDeletes: true, supportedOperations: btInv.nativeWriteSettings.supportedOperations,
  unlocks: 'Selected Endpoint Privilege Management operations with native preview, execute, exact confirmation and durable journal. Deletes additionally require Allow deletes and exact --confirm-delete. Downloads use artium-axi download.',
  blocked: 'Local configuration, origin overrides and ordinary tool-run downloads.' })
const btIndex = indexInventory(btInv.commands, beyondtrustManifest.unsafeOverrides, beyondtrustManifest.inputFileFlags), btBool = new Set(['help', 'full', 'all', 'execute', 'force', 'auto-assign', 'offline']), btDl = new Set(beyondtrustManifest.downloadCommands)
export function createBeyondtrustAdapter(source: SecretSource, writeLog: string): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'beyondtrust-axi', sendsCallerData: [], argumentDependentCommands: [], index: btIndex, credentialProfile: beyondtrustProfile, timeoutMs: 75_000,
    parse: (a, i) => parseStandardArgs(a, i, { tool: 'beyondtrust-axi', index: btIndex, downloadCommands: btDl, rejectExtraUploads: true, isBooleanFlag: (n, r) => btBool.has(n) || (n === 'default' && r.command === 'group create') }),
    authorizeOperation: (c, s) => beyondtrustWritePolicy.authorize(s, a => a === (c === 'user preferences set' ? 'user.preferences' : c.replaceAll(' ', '.'))),
    prepareArtifact: (args, reference, scope) => prepareArtifactCall({ tool: 'beyondtrust-axi', source, writeLog, profile: beyondtrustProfile, policy: beyondtrustWritePolicy, args, reference, scope, checkTransferTool: true, patchData: d => ({ ...d, downloads: { allow: true }, writes: { allowWrites: false, allowDeletes: false, operations: [] } }) }),
    async prepare(norm, _a, ref, input) {
      const data = await loadCheckedCredential('beyondtrust-axi', source, ref, beyondtrustCredentialSchema), settings = source.getSettings?.(ref) ?? data, ro = isReadOnlyCall('beyondtrust-axi', data, source, ref), allowed = new Set(beyondtrustWritePolicy.read(settings).allowedOperations)
      const profile = beyondtrustProfile.prepare('beyondtrust-axi', { ...data, downloads: { allow: false }, writes: { allowWrites: !ro, operations: beyondtrustWritePolicy.read(data).allowedOperations.filter(o => allowed.has(o)), allowDeletes: (settings.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes === true && (data.writes as { allowDeletes?: boolean } | undefined)?.allowDeletes === true } }, writeLog, ro)
      const staged = stageUploads(norm.args, norm.fileArguments, input, () => 'beyondtrust-axi/uploads/input')
      return { executable: toolPaths['beyondtrust-axi'], ...norm, ...profile, args: staged.args, files: [...profile.files, ...staged.files], fileArguments: [], ...(norm.effect === 'write' ? { write: { operation: norm.invocation.command, target: 'managed resource', checkArgs: [staged.args[0], '--help'], afterCheck: 'Reconcile the durable intent and affected remote state before retrying' } } : {}), limits: { timeoutMs: norm.effect === 'write' ? 75_000 : runnerLimits.timeoutMs } }
    },
  })
}

// Check Point
export const checkpointManifest = { ...cpInv, ...cpInv.adapterBoundary }, checkpointProfile = new CredentialProfile(cpInv.credentialSchema, 'checkpoint-axi'), checkpointCredentialSchema = checkpointProfile.credentialSchema
const cpIndex = indexInventory(cpInv.commands, checkpointManifest.unsafeOverrides, checkpointManifest.inputFileFlags), cpBool = new Set(['help', 'full', 'all', 'items', 'specific', 'execute', 'dry-run', 'expand', 'wait']), cpDl = new Set(checkpointManifest.downloadCommands)
const cpPol = (ops: readonly string[] = []) => writePolicy({ supportedOperations: [...cpInv.nativeWriteSettings.supportedOperations, ...ops.filter(o => checkpointEventActionOperation.test(o))],
  unlocks: 'Selected email and exception writes with native preview, execute, exact confirmation and journal; exact event.action.<name> scopes can be added in native settings. Three downloads use authenticated CLI transfers with host-owned confirmation and verified bytes.',
  blocked: 'Ambiguous deletes, local configuration, origin overrides and ordinary tool-run downloads remain blocked. Live API contracts require owner commissioning.' })
export const checkpointWritePolicy = wrapPolicy((s, ops) => ({ pol: cpPol(ops ?? (s.writes as { operations?: string[] } | undefined)?.operations), s }))
const parseCp = memoizeParse((a, i) => parseStandardArgs(a, i, { tool: 'checkpoint-axi', index: cpIndex, booleanFlags: cpBool, downloadCommands: cpDl, rejectExtraUploads: true, onRoute(r, t) { if (r.command === 'exception remove' && ['malware', 'url', 'dlp'].includes(t[2])) throw new ArtiumError('FLAG_BLOCKED', 'These delete endpoints remain unverified and unavailable.') } }))
export function createCheckpointAdapter(source: SecretSource, writeLog: string): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'checkpoint-axi', sendsCallerData: [], argumentDependentCommands: [], index: cpIndex, credentialProfile: checkpointProfile, parse: parseCp,
    authorizeOperation(cmd, s, args, input) {
      const n = args && parseCp(args, input).args, op = n && (cmd === 'event action' ? `event.action.${n.includes('--name') ? n[n.indexOf('--name') + 1] : ''}` : cmd.startsWith('exception ') ? `exception.${n[2]}.${cmd.slice(10)}` : undefined)
      checkpointWritePolicy.authorize(s, a => op ? a === op : cmd === 'event action' ? a.startsWith('event.action.') : cmd.startsWith('exception ') ? /^exception\.[^.]+\./.test(a) && a.endsWith(`.${cmd.slice(10)}`) : a === cmd.replaceAll(' ', '.'))
    },
    prepareArtifact: (args, reference, scope) => prepareArtifactCall({ tool: 'checkpoint-axi', source, writeLog, profile: checkpointProfile, policy: checkpointWritePolicy, args, reference, scope, checkTransferTool: true, patchData: d => ({ ...d, downloads: { allow: true }, writes: { allowWrites: false, operations: [] } }) }),
    async prepare(norm, _a, ref, input) {
      const data = await loadCheckedCredential('checkpoint-axi', source, ref, checkpointCredentialSchema), profile = checkpointProfile.prepare('checkpoint-axi', { ...data, downloads: { allow: false }, writes: (data as { writes?: unknown }).writes ?? { allowWrites: false, operations: [] } }, writeLog, isReadOnlyCall('checkpoint-axi', data, source, ref))
      const staged = stageUploads(norm.args, norm.fileArguments, input, n => `checkpoint-axi/uploads/${n}`)
      return { executable: toolPaths['checkpoint-axi'], ...norm, ...profile, args: staged.args, files: [...profile.files, ...staged.files], fileArguments: [], limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}

// Hybrid Analysis
export const hybridManifest = { ...hyInv, ...hyInv.adapterBoundary }, hybridBooleanFlags = ['help', 'full', 'labs', 'offline', 'execute', 'dry-run'], hybridProfile = new CredentialProfile(hyInv.credentialSchema, 'hybrid-axi'), hybridCredentialSchema = hybridProfile.credentialSchema
export const hybridWritePolicy = writePolicy({ supportedOperations: hyInv.nativeWriteSettings.supportedOperations,
  unlocks: 'Sandbox submissions, YARA create/update/delete, consuming hunting matches and four reviewed sample, dropped-file and memory downloads selected independently, with native preview, --execute, exact --confirm and durable journal. Use artium-axi download for authenticated one-shot CLI verified saving.',
  blocked: 'Ordinary tool-run downloads, browser artifact saving, local configuration and origin overrides are blocked. API writes need no grant here; the native environment-profile bar still applies. Downloads require the dedicated artifact mount and current user permission; administrator selection cannot grant upstream entitlement.' })
const hyIndex = indexInventory(hyInv.commands, hybridManifest.unsafeOverrides, hybridManifest.inputFileFlags)
const hyOps: Record<string, string> = { 'hunting matches': 'huntingMatches', 'hunting yara create': 'yaraCreate', 'hunting yara update': 'yaraUpdate', 'hunting yara delete': 'yaraDelete', 'quick-scan submit': 'convertQuickScan', 'submit dropped-file': 'submitDroppedFile', 'submit file': 'submitFile', 'submit url': 'submitUrl' }
const hyTransfers = transferOperations.filter(o => transferTool(o) === 'hybrid-axi'), hyDownloads = new Set(hyTransfers.map(transferCommand))
export function createHybridAdapter(source: SecretSource, writeLog: string): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'hybrid-axi', sendsCallerData: ['quick-scan file', 'quick-scan url'], argumentDependentCommands: [], index: hyIndex, credentialProfile: hybridProfile, openPassthroughs: [...apiOpen4], rawApi: { commands: ['api get', ...apiOpen4], writes: true },
    parse: (a, i) => parseStandardArgs(a, i, { tool: 'hybrid-axi', index: hyIndex, booleanFlags: new Set(hybridBooleanFlags), openPassthroughs: apiOpen4Set, blockedCommands: hybridManifest.blockedCommands, downloadCommands: hyDownloads, allowStdinFileFlags: new Set(['body-file']), rejectDashValue: false, blockTerminator: false, keepInlineWhen: (_n, t, isF) => !isF && ['submit', 'quick-scan', 'hunting'].includes(t[0]), onBlockedDownload() { throw new ArtiumError('FLAG_BLOCKED', 'Use artium-axi download for authenticated archive saving.', `Run artium-axi download --help for native preview, execute and exact confirmation. ${transferWarning}`) } }),
    authorizeOperation: (c, s) => hybridWritePolicy.authorize(s, a => a === hyOps[c] || hyTransfers.some(o => o === a && transferCommand(o) === c)),
    prepareArtifact: (args, reference, scope) => prepareArtifactCall({ tool: 'hybrid-axi', source, writeLog, profile: hybridProfile, policy: hybridWritePolicy, args, reference, scope, readOnly: false, patchData: (d, sc) => ({ ...d, writes: { allowWrites: true, operations: [sc.selection.operation] } }) }),
    async prepare(norm, _a, ref, input) {
      const data = await loadCheckedCredential('hybrid-axi', source, ref, hybridCredentialSchema), profile = hybridProfile.prepare('hybrid-axi', { ...data, writes: (data as { writes?: unknown }).writes ?? { allowWrites: false, operations: [] } }, writeLog, isReadOnlyCall('hybrid-axi', data, source, ref, apiOpen4Set.has(norm.invocation.command)))
      const staged = stageUploads(norm.args, norm.fileArguments, input, n => `hybrid-axi/uploads/${n}`)
      return { executable: toolPaths['hybrid-axi'], ...norm, ...profile, args: staged.args, files: [...profile.files, ...staged.files], fileArguments: [], limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}

// Tenable
export const tenableManifest = { ...tnInv, ...tnInv.adapterBoundary }, tenableBooleanFlags = ['help', 'full', 'all', 'include-resolved', 'execute', 'dry-run'], tenableProfile = new CredentialProfile(tnInv.credentialSchema, 'tenable-axi'), tenableCredentialSchema = tenableProfile.credentialSchema
const tnIndex = indexInventory(tnInv.commands, tenableManifest.unsafeOverrides, tenableManifest.inputFileFlags), tnBool = new Set(tenableBooleanFlags)
const tnCap = writePolicy({ supportedOperations: tnInv.nativeWriteSettings.supportedOperations, unlocks: 'Selected business writes and export-job creation, with native preview, --execute, exact --confirm and journal gates. Raw write needs no grant here.', blocked: 'Local configuration, output downloads, raw get --out and credential or origin overrides remain blocked.' })
export const tenableWritePolicy = wrapPolicy(s => ({ pol: tnCap, s: tenableWriteSettings(s) }))
const tnOps: Record<string, string> = { 'combination create': 'combinations-create', 'combination update': 'combinations-update', 'combination delete': 'combinations-delete', 'initiative create': 'initiatives-create', 'initiative update': 'initiatives-update', 'initiative delete': 'initiatives-delete', 'export asset start': 'inventory-export-assets', 'export finding start': 'inventory-export-findings', 'export attack-path start': 'apa-export-attack-path', 'export attack-technique start': 'apa-export-attack-technique', 'export mitre-heatmap start': 'apa-export-mitre-heatmap', 'tag assignment add': 'tags-assign-asset-tags', 'tag assignment remove': 'tags-assign-asset-tags', 'tag category create': 'tags-create-tag-category', 'tag category update': 'tags-edit-tag-category', 'tag category delete': 'tags-delete-tag-category', 'tag value create': 'tags-create-tag-value', 'tag value update': 'tags-update-tag-value', 'tag value delete': 'tags-delete-tag-value', 'tag value bulk-delete': 'tags-delete-tag-values-bulk' }
export function createTenableAdapter(source: SecretSource, writeLog: string): Adapter<unknown> {
  if (!isAbsolute(writeLog)) throw new TypeError('Native write log path must be absolute')
  return createInventoryAdapter({
    name: 'tenable-axi', sendsCallerData: [], argumentDependentCommands: [], index: tnIndex, credentialProfile: tenableProfile, openPassthroughs: ['raw write'], rawApi: { commands: ['raw get', 'raw write'], writes: true }, authorizeOperation: (c, s) => tenableWritePolicy.authorize(s, a => a === tnOps[c]),
    parse(args, input = {}) {
      const tokens = args.length ? [...args] : ['home'], ver = tokens.length === 1 && ['--version', '-v', '-V', '--help'].includes(tokens[0]), matched = matchPrefixRoute(tnIndex, tokens), route = matched?.route
      if (!ver && !route) { if (tokens[0].startsWith('-')) throw unknownFlag('tenable-axi', 'home', tokens[0], Object.keys(tnIndex.byCommand.get('home')!.flags).filter(n => !tnIndex.unsafeSet.has(n))); throw invalidCommand('tenable-axi', tokens, tnIndex.visibleCommands) }
      if (!ver && route?.effect === 'blocked') throw new ArtiumError('FLAG_BLOCKED', `Command ${route.command} is unavailable through artium.`)
      const norm: string[] = [], fileArguments: number[] = []; let usesStdin = false, help = false, hasExec = false
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i], name = tok.startsWith('--') ? tok.slice(2).split('=')[0] : ''
        if (name === 'help') help = true; if (name === 'execute') hasExec = true
        if (tok === '--' || tnIndex.unsafeSet.has(name)) throw new ArtiumError('FLAG_BLOCKED')
        if (route && tok.startsWith('-') && !Object.hasOwn(route.flags, name)) throw unknownFlag('tenable-axi', route.command, tok, matched!.visibleFlags)
        if (tnIndex.inputFileSet.has(name)) {
          const eq = tok.indexOf('='), val = eq === -1 ? tokens[++i] : tok.slice(eq + 1)
          if (!val || val !== '-' && !input.files?.some(f => f.name === val)) throw new ArtiumError('UNSUPPORTED_INPUT')
          if (val === '-') usesStdin = true; norm.push(`--${name}`, val); if (val !== '-') fileArguments.push(norm.length - 1)
        } else { norm.push(tok); if (name && !tnBool.has(name) && !tok.includes('=') && tokens[i + 1] !== undefined && !tokens[i + 1].startsWith('--')) norm.push(tokens[++i]) }
      }
      if (input.stdin !== undefined && !usesStdin) throw new ArtiumError('UNSUPPORTED_INPUT')
      return { args: norm, fileArguments, invocation: { command: route?.command ?? (help ? 'home' : 'version'), help }, effect: !help && route?.effect === 'write' && (route.command === 'raw write' || hasExec) ? 'write' as const : 'read' as const }
    },
    async prepare(norm, _a, ref) {
      const checked = tenableWriteSettings(await loadCheckedCredential('tenable-axi', source, ref, tenableCredentialSchema)), cred = { ...checked, writes: checked.writes ?? { allowWrites: false, operations: [] } }, profile = tenableProfile.prepare('tenable-axi', cred, writeLog, isReadOnlyCall('tenable-axi', cred, source, ref, norm.invocation.command === 'raw write'))
      const content = profile.files[0].content, id = createHash('sha256').update(JSON.stringify([ref.id, ref.revision, content])).digest('hex'), dir = join(dirname(writeLog), 'profiles'), cfg = join(dir, `${id}.json`)
      if (!(await access(cfg).then(() => true, () => false))) {
        await mkdir(dir, { recursive: true, mode: 0o700 }); const tmp = join(dir, `${randomUUID()}.tmp`)
        try { await writeFile(tmp, content, { mode: 0o600, flag: 'wx' }); await rename(tmp, cfg) } finally { await rm(tmp, { force: true }) }
      }
      return { executable: toolPaths['tenable-axi'], ...norm, ...profile, files: [], environment: { ...profile.environment, TENABLE_AXI_CONFIG: cfg, TENABLE_AXI_CREDENTIAL_REVISION: `${ref.id}:${ref.revision}` }, limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}

// LDAP
export const ldapManifest = { ...ldInv, ...ldInv.adapterBoundary }, ldapWritePolicy = writePolicy({ reason: 'LDAP has no write path in this adapter.', unlocks: 'No write actions.', blocked: 'All write actions remain unavailable.' })
const ldBundled = new CredentialProfile(ldInv.credentialSchema, 'ldap-axi'), ldIndex = indexInventory(ldInv.commands, ldapManifest.unsafeOverrides), ldClassify = ldInv.commands.map(r => ({ ...r, effect: 'read' })), ldSens = ldapManifest.sensitiveFlags.map(n => `--${n}`), ldPos = /^(entry show|user (show|groups)|group (show|members)|computer show)$/
export const ldapCredentialSchema = ldBundled.credentialSchema
export function createLdapAdapter(source: SecretSource, profile = loadCredentialProfile('ldap-axi') ?? ldBundled): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'ldap-axi', sendsCallerData: [], argumentDependentCommands: [], index: ldIndex, credentialProfile: profile, classifyRoutes: ldClassify, sensitiveArguments: a => ({ flags: ldSens, positions: ldPos.test(a.slice(0, 2).join(' ')) ? [2] : [] }),
    parse(args, input = {}) {
      if (input.stdin !== undefined || input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
      const cmd = !args.length || args[0].startsWith('-') ? 'home' : args[0] === 'server' ? 'server' : args.slice(0, 2).join(' '), route = ldIndex.byCommand.get(cmd)
      if (!route) { if (ldapManifest.blockedCommands.includes(args[0])) throw new ArtiumError('FLAG_BLOCKED', `Command ${args[0]} is unavailable through artium.`); throw invalidCommand('ldap-axi', args, ldIndex.visibleCommands) }
      const flags: Record<string, string | undefined> = route.flags, vis = Object.keys(flags).filter(n => !ldIndex.unsafeSet.has(n)), seen = new Set<string>()
      let pos = 0, i = cmd === 'home' ? 0 : cmd.split(' ').length
      if (route.positionalInput && args[i] !== undefined && !args[i].startsWith('-')) { pos++; i++ }
      const norm = args.slice(0, i)
      for (; i < args.length; i++) {
        const tok = args[i], m = /^--([a-z-]+)(?:=(.*))?$/.exec(tok)
        if (!m) { if (!tok.startsWith('-')) throw new ArtiumError('INVALID_INPUT', `Unexpected argument ${JSON.stringify(tok)} for ldap-axi ${cmd}.`); throw unknownFlag('ldap-axi', cmd, tok, vis) }
        const [, name, inline] = m
        if (ldIndex.unsafeSet.has(name)) throw new ArtiumError('FLAG_BLOCKED')
        if (!Object.hasOwn(flags, name)) throw new ArtiumError('INVALID_INPUT', `Unknown flag --${name} for ldap-axi ${cmd}.`, `Valid flags: ${vis.map(f => `--${f}`).join(', ')}.`)
        if (seen.has(name)) throw new ArtiumError('INVALID_INPUT')
        seen.add(name)
        if (flags[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT'); norm.push(tok) }
        else { const v = inline ?? args[++i]; if (v === undefined || v.startsWith('-') || v === '' && name !== 'base') throw new ArtiumError('INVALID_INPUT'); norm.push(`--${name}`, v) }
      }
      if (pos > Number(route.positionalInput) || route.positionalInput && !seen.has('help') && pos !== 1) throw new ArtiumError('INVALID_INPUT')
      return { args: norm, invocation: { command: cmd, help: seen.has('help') }, effect: 'read' as const }
    },
    async prepare(norm, _a, ref) { if (ref.tool !== 'ldap-axi') throw new ArtiumError('CREDENTIAL_INVALID'); return { executable: toolPaths['ldap-axi'], ...norm, ...profile.prepare('ldap-axi', await source.getCredential(ref), undefined, true), limits: { timeoutMs: runnerLimits.timeoutMs } } },
  })
}

// UniFi
export const unifiProfile = new CredentialProfile(ufInv.credentialSchema, 'unifi-axi'), unifiWritePolicy = writePolicy({ supportedOperations: ufInv.writeOperations, unlocks: 'Exact native operation and variant grants. Preview first, then execute with the matching confirmation and a stable request ID.', blocked: 'Local configuration, credential overrides, secret export and byte transports remain unavailable in hosted execution.' })
const ufIndex = indexInventory(ufInv.commands, ufInv.adapterBoundary.unsafeOverrides), ufSecPat = /^(?:api[-_]?key|authorization|password|passphrase|token|accessToken|refreshToken|clientSecret|privateKey)$/i
// UniFi 0.2 reads a missing writes setting as allowed outside hosted runs, so Artium always passes one.
const unifiWritesOff = { allowWrites: false, operations: [] }
const ufAuth = (c: string, s: Record<string, unknown>) => unifiWritePolicy.authorize(s, a => a === ufIndex.byCommand.get(c)?.operation)
export function createUnifiAdapter(source: SecretSource, writeLog?: string): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'unifi-axi', sendsCallerData: [], argumentDependentCommands: [], index: ufIndex, credentialProfile: unifiProfile, sensitiveArguments: 'dynamic-flags-and-positions', sensitiveInput: (_a, i) => Boolean(i?.files?.length), authorizeOperation: ufAuth,
    parse(args, input = {}) {
      if (input.stdin !== undefined) throw new ArtiumError('UNSUPPORTED_INPUT')
      if (args.some(a => a.startsWith('--') && ufIndex.unsafeSet.has(a.slice(2).split('=')[0]))) throw new ArtiumError('FLAG_BLOCKED')
      if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) { if (input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT'); return { args: [...args], fileArguments: [], executing: false, operation: '', effect: 'read' as const, invocation: { command: 'version', help: false } } }
      const fi = args.findIndex(a => a.startsWith('-')), words = fi < 0 ? args : args.slice(0, fi), cmd = words.join(' '), route = ufIndex.byCommand.get(cmd)
      if (!route && !(args.at(-1) === '--help' && fi === args.length - 1 && ufInv.commands.some(e => e.command.startsWith(cmd + ' ')))) throw invalidCommand('unifi-axi', args, ufInv.discovery.commands)
      const flags: Record<string, string | undefined> = route?.flags ?? { help: 'boolean' }, seen = new Map<string, string>(), norm = [...words], fileArguments: number[] = []
      for (let i = fi < 0 ? args.length : fi; i < args.length; i++) {
        const m = /^--([a-z][a-zA-Z0-9-]*)(?:=(.*))?$/s.exec(args[i])
        if (!m || !Object.hasOwn(flags, m[1])) throw unknownFlag('unifi-axi', cmd, args[i], Object.keys(flags))
        const [, name, inline] = m; if (seen.has(name)) throw new ArtiumError('INVALID_INPUT')
        norm.push('--' + name)
        if (flags[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT'); seen.set(name, 'true') }
        else { const v = inline ?? args[++i]; if (!v || v.startsWith('-')) throw new ArtiumError('INVALID_INPUT'); seen.set(name, v); norm.push(v); if (name === 'body-file') fileArguments.push(norm.length - 1) }
      }
      const help = seen.has('help'), body = help ? undefined : seen.get('body-file')
      if (body && !input.files?.some(f => f.name === body) || input.files?.some(f => f.name !== body) || (input.files?.length ?? 0) > 1) throw new ArtiumError('UNSUPPORTED_INPUT')
      const executing = !help && route?.effect === 'write' && seen.has('execute')
      if (executing && (!/^[a-f0-9]{64}$/.test(seen.get('confirm') ?? '') || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(seen.get('request-id') ?? ''))) throw new ArtiumError('INVALID_INPUT')
      return { args: norm, fileArguments: help ? [] : fileArguments, executing, ...(executing ? { write: { operation: cmd, target: 'managed UniFi resource', checkArgs: ['write', 'reconcile', '--request-id', seen.get('request-id')!] } } : {}), operation: route && 'operation' in route ? route.operation ?? '' : '', effect: executing ? 'write' as const : 'read' as const, invocation: { command: cmd || 'home', help } }
    },
    async prepare(call, _a, ref, input) {
      if (ref.tool !== 'unifi-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const settings = source.getSettings?.(ref) ?? {}, state = unifiWritePolicy.read(settings)
      if (call.executing) ufAuth(call.invocation.command, settings)
      if ((call.executing || call.invocation.command.startsWith('write ')) && (!writeLog || !isAbsolute(writeLog))) throw new ArtiumError('TEMP_UNAVAILABLE')
      const value = await source.getCredential(ref), prepared = unifiProfile.prepare('unifi-axi', value, writeLog, !state.enabled, {}, { writes: unifiWritesOff }), cred = value as { origin: string, tls?: { connectAddress?: string } }, launcher: string[] = []
      if (cred.tls?.connectAddress) {
        const origin = new URL(cred.origin)
        prepared.files.push({ name: 'unifi-axi/connect.cjs', content: `const tls=require('node:tls'),{connect}=require('node:net'),orig=tls.connect,address=${JSON.stringify(cred.tls.connectAddress)},hostname=${JSON.stringify(origin.hostname.replace(/^\[|\]$/g, ''))},port=${Number(origin.port || 443)};tls.connect=function(o,...a){if(o.host===address&&Number(o.port)===port)o={...o,host:hostname,socket:connect({host:address,port})};return orig.call(this,o,...a)};require('node:module').syncBuiltinESMExports();\n` })
        launcher.push('--require', './unifi-axi/connect.cjs')
      }
      launcher.push(toolPaths['unifi-axi'])
      const secrets: string[] = [], visit = (v: unknown) => { if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { if (ufSecPat.test(k) && typeof x === 'string' && x) secrets.push(x); else visit(x) } }
      for (const f of input?.files ?? []) { const t = Buffer.from(f.contentBase64, 'base64').toString('utf8'); secrets.push(t); try { visit(JSON.parse(t)) } catch {} }
      return { ...call, executable: process.execPath, args: [...launcher, ...call.args], fileArguments: call.fileArguments.map(i => i + launcher.length), ...prepared, secrets: [...prepared.secrets, ...secrets], environment: { ...prepared.environment, UNIFI_AXI_HOSTED: '1', UNIFI_AXI_CONFIG: '/proc/self/cwd/unifi-axi/config.json' }, limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}

// Home Assistant
export const haProfile = new CredentialProfile(haInv.credentialSchema, 'ha-axi'), haWritePolicy = writePolicy({ supportedOperations: haInv.writeOperations, unlocks: 'Selected dedicated Home Assistant write commands with native preview, --execute, exact --confirm and intent journal. Raw api and ws writes are open passthroughs set by the Raw API mode.', blocked: 'Local profile changes, config path, native journal inspection and configuration overrides remain unavailable.' })
const haOpen = ['api', 'ws'], haIndex = indexInventory(haInv.commands, haInv.adapterBoundary.unsafeOverrides, haInv.adapterBoundary.inputFileFlags)
const haAuth = (c: string, s: Record<string, unknown>) => { const r = haIndex.byCommand.get(c), g = r && 'grantId' in r ? r.grantId : undefined; if (!g) throw new ArtiumError('FLAG_BLOCKED'); haWritePolicy.authorize(s, a => a === g) }
const haFlowSecrets = (args: readonly string[], input: RunnerInput) => {
  if (args.slice(0, 3).join(' ') !== 'integrations flows step') return
  for (let i = 3; i < args.length; i++) {
    const m = /^--(secret-env|secret-file)(?:=(.*))?$/s.exec(args[i]); if (!m) continue
    if (m[1] === 'secret-env') throw new ArtiumError('FLAG_BLOCKED', '--secret-env is unavailable through artium.', 'Hosted flow secrets can only come from a file uploaded with the call.')
    const v = m[2] ?? args[++i] ?? '', sep = v.indexOf('=')
    if (sep <= 0 || !input.files?.some(f => f.name === v.slice(sep + 1))) throw new ArtiumError('FLAG_BLOCKED', '--secret-file must name a file uploaded with the call.', 'Artium places uploaded files in the private per-call TMPDIR and refuses any other path.')
  }
}
const parseHa = memoizeParse((args: readonly string[], input: RunnerInput = {}) => {
  if (beforeOptionTerminator(args).some(t => { const n = /^--([^=]+)/.exec(t)?.[1]; return n !== undefined && haIndex.unsafeSet.has(n) })) throw new ArtiumError('FLAG_BLOCKED')
  haFlowSecrets(args, input)
  if (!args.length || args.length === 1 && ['help', '--help', '-h', '--version'].includes(args[0])) {
    if (input.files?.length || input.stdin !== undefined) throw new ArtiumError('UNSUPPORTED_INPUT')
    return { args: [...args], fileArguments: [], effect: 'read' as const, grantId: undefined, invocation: { command: args[0] === '--version' ? 'version' : args[0] === 'help' ? 'help' : 'home', help: args[0] !== '--version' } }
  }
  const matched = matchPrefixRoute(haIndex, args), route = matched?.route
  if (!route) {
    const fi = args.findIndex(a => a.startsWith('-')), w = (fi < 0 ? args : args.slice(0, fi)).join(' ')
    if (haInv.blockedCommands.some(c => w === c || w.startsWith(c + ' '))) throw new ArtiumError('FLAG_BLOCKED', `Command ${w} is unavailable through artium.`, 'Administrators manage the Home Assistant origin and token in the instance settings.')
    throw invalidCommand('ha-axi', args, haInv.discovery.commands)
  }
  const rest = args.slice(matched!.words.length), flags: Record<string, string | undefined> = route.flags
  if (hasHaHelpOption(rest)) { if (input.files?.length || input.stdin !== undefined) throw new ArtiumError('UNSUPPORTED_INPUT'); return { args: ['--help'], fileArguments: [], effect: 'read' as const, grantId: undefined, invocation: { command: route.command, help: true } } }
  const norm = args.slice(0, matched!.words.length), pos: string[] = [], fileArguments: number[] = [], seen = new Set<string>()
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i]
    if (tok === '--') { norm.push(...rest.slice(i)); pos.push(...rest.slice(i + 1)); break }
    if (!tok.startsWith('-') || tok === '-') { norm.push(tok); pos.push(tok); continue }
    const m = /^--([a-z][a-z_-]*)(?:=(.*))?$/s.exec(tok)
    if (!m || !Object.hasOwn(flags, m[1])) throw unknownFlag('ha-axi', route.command, tok, Object.keys(flags))
    const [, name, inline] = m; seen.add(name)
    if (flags[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT'); norm.push(tok); continue }
    const v = inline ?? rest[++i]; if (v === undefined || inline === undefined && v.startsWith('-') && v !== '-') throw new ArtiumError('INVALID_INPUT')
    if (haIndex.inputFileSet.has(name)) { if (!input.files?.some(f => f.name === v)) throw new ArtiumError('UNSUPPORTED_INPUT'); norm.push(`--${name}`, v); fileArguments.push(norm.length - 1) }
    else norm.push(...(inline === undefined ? [tok, v] : [tok]))
  }
  if (input.stdin !== undefined || input.files?.some(f => !fileArguments.some(idx => norm[idx] === f.name))) throw new ArtiumError('UNSUPPORTED_INPUT')
  let read = route.effect === 'read'
  if (route.command === 'api') { const [verb = '', t = ''] = pos, p = (t.startsWith('/') ? t : `/api/${t}`).replace(/\/{2,}/g, '/'); read = verb.toUpperCase() === 'GET' && !seen.has('body-file') || verb.toUpperCase() === 'POST' && haInv.readPosts.includes(p) }
  else if (route.command === 'ws') read = haInv.webSocketReads.includes(pos[0] ?? '')
  else if (route.effect === 'write') read = !seen.has('execute')
  return { args: norm, fileArguments, effect: read ? 'read' as const : 'write' as const, grantId: 'grantId' in route ? route.grantId : undefined, invocation: { command: route.command, help: false } }
})
export const haHostedHelp = (stdout: string, commands: readonly string[] = haInv.discovery.commands): string => {
  const doc = decode(stdout) as { description: string, commands: { name: string, effect: string, summary: string }[] }
  return encode({ ...doc, tool: 'artium-axi ha-axi', commands: doc.commands.filter(({ name }) => haInv.discovery.commands.includes(name) && commands.includes(name)), help: [discoveryHelp('ha-axi')] }) + '\n'
}
export function createHaAdapter(source: SecretSource, writeLog?: string): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'ha-axi', sendsCallerData: [], argumentDependentCommands: [...haOpen, ...haInv.commands.filter(r => r.effect !== 'read').map(r => r.command)], index: haIndex, credentialProfile: haProfile, openPassthroughs: haOpen, requiresRoleWriteGrant: true, sensitiveArguments: 'dynamic-flags-and-positions', rawApi: { commands: haOpen, writes: true }, authorizeOperation: haAuth, parse: parseHa,
    classify(args, input) { const c = classifyCommand(haInv.commands, (a, i) => parseHa(a, i).invocation, args, input); if (c.command === 'unknown') return c; try { return { ...c, effect: parseHa(args, input).effect } } catch { return { command: 'unknown', effect: 'write' } } },
    async prepare(call, _a, ref) {
      if (ref.tool !== 'ha-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const dedicated = call.effect === 'write' && !haOpen.includes(call.invocation.command)
      if (dedicated) { haAuth(call.invocation.command, source.getSettings?.(ref) ?? {}); if (!writeLog || !isAbsolute(writeLog)) throw new ArtiumError('TEMP_UNAVAILABLE') }
      // Without a write setting a direct ha-axi run allows every dedicated write, so Artium always names it.
      const credential = await source.getCredential(ref) as { writes?: unknown }
      const profile = haProfile.prepare('ha-axi', credential, dedicated ? writeLog : undefined, call.effect !== 'write', credential?.writes === undefined ? { writes: { allowWrites: false, operations: [] } } : {})
      return { executable: process.execPath, args: [toolPaths['ha-axi'], ...call.args], fileArguments: call.fileArguments.map(i => i + 1), invocation: call.invocation, effect: call.effect, ...(dedicated && call.grantId ? { write: { operation: call.grantId, target: call.invocation.command, checkArgs: [] } } : {}), ...profile, limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}

// Vectra
const vcCommon = { origin: z.string().refine(isCanonicalHttpsOrigin), caBundle: nonempty.optional(), writes: nativeSettingsSchemas['vectra-axi'].shape.writes }, vcClientId = nonempty.refine(v => !/[:\s]/.test(v))
export const vectraCredentialSchema = z.union([
  z.object({ ...vcCommon, kind: z.literal('qux'), apiVersion: z.literal('2.5'), applianceRelease: nonempty.optional(), auth: z.literal('token'), token: nonempty.refine(v => !/\s/.test(v)) }).strict(),
  z.object({ ...vcCommon, kind: z.literal('qux'), apiVersion: z.literal('2.5'), applianceRelease: nonempty.optional(), auth: z.literal('oauth'), clientId: vcClientId, clientSecret: nonempty }).strict(),
  z.object({ ...vcCommon, kind: z.literal('rux'), apiVersion: z.literal('3.4'), auth: z.literal('oauth'), clientId: vcClientId, clientSecret: nonempty }).strict(),
])
export type VectraCredential = z.infer<typeof vectraCredentialSchema>
export const vectraWritePolicy = writePolicy({ supportedOperations: vcInv.nativeWriteSettings.supportedOperations,
  unlocks: 'Selected detection, entity, tag, note, assignment, triage, group, proxy, threat-feed, network, export, notification and Match writes supported by the configured QUX or RUX deployment; native preview, --execute and exact --confirm gates still apply. Warning: host/account close closes all active detections with no single inverse; assignment resolve is permanent; group delete orphans triage rule references; syslog/Kafka redirects detection export (data egress); Match enablement changes cause a reboot.',
  blocked: 'Unsupported deployment or API operations, user, role, API-client and credential administration and unsafe overrides remain blocked. Raw API writes need no grant here; credential, token and secret routes stay blocked natively. Upstream permissions are still required.' })
export const vectraManifest = { ...vcInv, ...vcInv.adapterBoundary }
const vcIndex = indexInventory(vcInv.commands, vectraManifest.unsafeOverrides, vectraManifest.inputFileFlags), vcBlocked = new Set(vectraManifest.blockedCommands), vcClassify = vcInv.commands.map(r => ({ ...r, effect: vectraReadCommands.has(r.command) ? 'read' : 'write' }))
export function vectraApiWrite(args: readonly string[]) {
  const cmd = args.slice(0, 2).join(' '); if (!apiOpen4Set.has(cmd)) return
  const flags = new Map<string, string>(); let path: string | undefined
  for (let i = 2; i < args.length; i++) {
    const tok = args[i]; if (!tok.startsWith('-')) { if (path !== undefined) throw new ArtiumError('INVALID_INPUT'); path = tok; continue }
    const m = /^--(body|query|help)(?:=(.*))?$/s.exec(tok); if (!m || flags.has(m[1]) || m[1] === 'help' && m[2] !== undefined) throw new ArtiumError('INVALID_INPUT')
    const val = m[1] === 'help' ? 'true' : m[2] ?? args[++i]; if (!val || m[2] === undefined && val.startsWith('--')) throw new ArtiumError('INVALID_INPUT'); flags.set(m[1], val)
  }
  const help = flags.has('help'); if (!path && !help) throw new ArtiumError('INVALID_INPUT')
  return { command: cmd, method: args[1].toUpperCase(), path: path ?? '', help, body: flags.get('body') ?? '', query: [...new URLSearchParams(flags.get('query'))] }
}
function vcOpAccepts(cmd: string, op: string, args?: readonly string[]): boolean {
  const has = (f: string) => !!args?.some(a => a === `--${f}` || a.startsWith(`--${f}=`)), entity = !args ? '(?:host|account)' : has('account') ? 'account' : 'host', verbs = !args ? 'create|reassign|unassign' : has('unassign') ? 'unassign' : 'create|reassign'
  if (cmd === 'assignment set') return new RegExp(`^${entity}\\.assignment\\.(?:${verbs})$`).test(op)
  if (cmd === 'assignment resolve') return new RegExp(`^${entity}\\.assignment\\.resolve$`).test(op)
  if (cmd === 'group member add' || cmd === 'group member remove') return op === 'group.member.set'
  if (/^detection (?:close|open)$/.test(cmd)) return (!args || !has('ids')) && op === cmd.replace(' ', '.') || (!args || has('ids')) && op === `${cmd.replace(' ', '.')}-bulk`
  return op === cmd.replace(/^(assignment outcome|triage rule|notification destination) /, (_, n: string) => `${n.replace(' ', '-')}.`).replaceAll(' ', '.')
}
const parseVc = memoizeParse((args: readonly string[], input: RunnerInput = {}) => {
  const rw = vectraApiWrite(args); if (rw) return { args: [...args], fileArguments: [], invocation: { command: rw.command, help: rw.help }, effect: rw.help ? 'read' as const : 'write' as const }
  if (vcBlocked.has(args[0])) throw new ArtiumError('FLAG_BLOCKED')
  const norm: string[] = [], fileArguments: number[] = [], cmd = !args.length || args[0].startsWith('-') ? 'home' : matchPrefixRoute(vcIndex, args)?.route.command ?? args[0]
  let help = false, hasExec = false
  for (let i = 0; i < args.length; i++) {
    const tok = args[i], name = tok.startsWith('--') ? tok.slice(2).split('=')[0] : ''
    if (name === 'help') help = true; if (name === 'execute') hasExec = true
    if (tok === '--' || vcIndex.unsafeSet.has(name)) throw new ArtiumError('FLAG_BLOCKED')
    if (vcIndex.inputFileSet.has(name)) { const eq = tok.indexOf('='), v = eq === -1 ? args[++i] : tok.slice(eq + 1); if (!v || v !== '-' && !input.files?.some(f => f.name === v)) throw new ArtiumError('UNSUPPORTED_INPUT'); norm.push(`--${name}`, v); if (v !== '-') fileArguments.push(norm.length - 1) } else norm.push(tok)
  }
  return { args: norm, fileArguments, invocation: { command: cmd, help }, effect: !help && hasExec ? 'write' as const : 'read' as const }
})
/** How many leading words of a Vectra call name a command or a group of commands. */
const vcCommandWords = (args: readonly string[]): number => { const n = args.findIndex((_, i) => !vcInv.commands.some(r => `${r.command} `.startsWith(`${args.slice(0, i + 1).join(' ')} `))); return n < 0 ? args.length : n }
/**
 * The words of a Vectra call that the audit log hides besides the known sensitive options: Artium passes an option the command does not know on to the tool, so its value can be a secret.
 * Hidden are every word after such an option up to the next known one, the option itself unless it is a plain name, and any word the command does not take.
 */
function vcUnknownWords(args: readonly string[]): { flags: string[]; positions: number[] } {
  const open = apiOpen4Set.has(args.slice(0, 2).join(' ')), route = matchPrefixRoute(vcIndex, args), known: Record<string, string | undefined> = open ? { body: 'value', query: 'value', help: 'boolean' } : route?.route.flags ?? { help: 'boolean' }
  const words = open ? 2 : route?.words.length || vcCommandWords(args), id = open || route?.route.command.endsWith(' show') ? words : -1, flags: string[] = [], positions: number[] = []
  let takesValue = false, afterUnknown = false
  for (let i = words; i < args.length; i++) {
    const word = args[i], name = /^(?:--[a-z][a-z-]*|-[a-z])(?==|$)/i.exec(word)?.[0], option = name?.startsWith('--') ? name.slice(2) : ''
    if (Object.hasOwn(known, option)) { takesValue = word === name && known[option] !== 'boolean'; afterUnknown = false; continue }
    if (name && !afterUnknown) { if (word === name) afterUnknown = true; else flags.push(name); takesValue = false; continue }
    if (!takesValue && i !== id || word.startsWith('-') && word !== '-') positions.push(i)
    takesValue = afterUnknown = false
  }
  return { flags, positions }
}
// vectra-axi 0.2 allows the writes a profile leaves out unless the run is hosted, so Artium closes them explicitly. A hosted run refuses an empty list, and no operation is named none.
const vectraNoWrites = { allowWrites: false, operations: ['none'] }
export function createVectraAdapter(source: SecretSource, writeLog: string, profile = loadCredentialProfile('vectra-axi')): Adapter<unknown> {
  if (!isAbsolute(writeLog)) throw new TypeError('Native write log path must be absolute')
  return createInventoryAdapter({
    name: 'vectra-axi', sendsCallerData: [], argumentDependentCommands: [], index: vcIndex, credentialProfile: profile, credentialSchema: profile?.credentialSchema ?? vectraCredentialSchema, openPassthroughs: [...apiOpen4], parse: parseVc,
    sensitiveArguments: a => { const unknown = vcUnknownWords(a); return { flags: ['--note', '--body', ...apiOpen4Set.has(a.slice(0, 2).join(' ')) ? ['--query'] : [], ...unknown.flags], positions: unknown.positions } },
    authorizeOperation: (c, s, a) => vectraWritePolicy.authorize(s, al => vcOpAccepts(c, al.replace(/^(?:qux|rux)\./, ''), a)),
    rawApi: { commands: ['api get', ...apiOpen4], writes: true, async pathPrefix(ref) { const c = vectraCredentialSchema.safeParse(await source.getCredential(ref)); if (!c.success) throw new ArtiumError('CREDENTIAL_INVALID'); return `/api/v${c.data.apiVersion}/` } },
    classify: (args, input) => classifyCommand(vcClassify, (a, i) => {
      const call = parseVc(a, i); if (apiOpen4Set.has(call.invocation.command)) return call.invocation; if (a.length === 1 && ['--version', '-v', '-V'].includes(a[0])) return { command: 'version' }
      const route = vcIndex.byCommand.get(call.invocation.command); if (!route) throw new ArtiumError('INVALID_INPUT')
      const schema: Record<string, string | undefined> = route.flags, seen = new Set<string>(), fi = a.findIndex(t => t.startsWith('-')), cnt = fi === -1 ? a.length : fi, cw = route.command === 'home' && cnt === 0 ? 0 : route.command.split(' ').length
      if (cnt !== cw && !(cnt === cw + 1 && route.command.endsWith(' show') && schema.id)) throw new ArtiumError('INVALID_INPUT')
      for (let idx = cnt; idx < a.length; idx++) {
        const m = /^--([a-z-]+)(?:=(.*))?$/.exec(a[idx]); if (!m || !Object.hasOwn(schema, m[1]) || seen.has(m[1])) throw new ArtiumError('INVALID_INPUT')
        seen.add(m[1]); if (schema[m[1]] === 'boolean') { if (m[2] !== undefined) throw new ArtiumError('INVALID_INPUT') } else { const v = m[2] ?? a[++idx]; if (!v || v.startsWith('-') && v !== '-') throw new ArtiumError('INVALID_INPUT') }
      }
      return call.invocation
    }, args, input),
    async prepare(call, args, ref) {
      if (ref.tool !== 'vectra-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const open = apiOpen4Set.has(call.invocation.command), value = await source.getCredential(ref)
      if (call.effect === 'write' && !open) { const c = value as Record<string, unknown>; vectraWritePolicy.authorize(source.getSettings?.(ref) ?? c, a => a.startsWith(`${c.kind}.`) && vcOpAccepts(call.invocation.command, a.slice(`${c.kind}.`.length), args)) }
      if (profile) return { executable: toolPaths['vectra-axi'], ...call, ...profile.prepare('vectra-axi', value, writeLog, !open && !toolAllowsWrites('vectra-axi', value as Record<string, unknown>), {}, { writes: vectraNoWrites }), limits: { timeoutMs: runnerLimits.timeoutMs } }
      const parsed = vectraCredentialSchema.safeParse(value); if (!parsed.success) throw new ArtiumError('CREDENTIAL_INVALID')
      const { caBundle, ...c } = parsed.data, isTok = c.auth === 'token', secret = isTok ? c.token : c.clientSecret, { token: _t, ...tp } = isTok ? c : { token: undefined }, { clientSecret: _s, ...op } = !isTok ? c : { clientSecret: undefined }
      return { executable: toolPaths['vectra-axi'], ...call, environment: { VECTRA_AXI_CONFIG: 'vectra-profile.json', VECTRA_AXI_WRITE_LOG: writeLog, VECTRA_AXI_READ_ONLY: String(!open && c.writes?.allowWrites !== true), ARTIUM_SECRET_0: secret },
        files: [{ name: 'vectra-profile.json', content: JSON.stringify({ version: 1, defaultProfile: 'artium', profiles: { artium: { writes: vectraNoWrites, ...(isTok ? { ...tp, tokenEnv: 'ARTIUM_SECRET_0' } : { ...op, secretEnv: 'ARTIUM_SECRET_0' }), ...(caBundle ? { caBundle: 'vectra-ca.pem' } : {}) } } }) }, ...(caBundle ? [{ name: 'vectra-ca.pem', content: caBundle, appendTrustedCa: true }] : [])],
        secrets: isTok ? [secret] : [secret, c.clientId, Buffer.from(`${c.clientId}:${secret}`).toString('base64')], limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}

// Microsoft Graph
const mgCommon = { tenantId: guid, clientId: guid, ...nativeSettingsSchemas['mg-axi'].shape }
export const mgCredentialSchema = z.discriminatedUnion('auth', [z.strictObject({ ...mgCommon, auth: z.literal('secret'), clientSecret: nonempty }), z.strictObject({ ...mgCommon, auth: z.literal('certificate'), privateKey: nonempty, thumbprint: z.string().regex(/^[a-fA-F0-9]{40}$/) })])
export type MgCredential = z.infer<typeof mgCredentialSchema>
export const mgManifest = { ...mgInv, ...mgInv.adapterBoundary }, mgWritePolicy = writePolicy({ supportedOperations: mgInv.nativeWriteSettings.supportedOperations,
  unlocks: 'Selected Graph group membership, user account state, session revocation, risk dismissal, conditional-access policy and mail operations; native execution and confirmation gates still apply.',
  blocked: 'Named beta writes, unsupported targets and unsafe overrides remain blocked. API post, put, patch and delete need no grant here: they send once without preview or confirmation in the tool\'s Raw API read-writes mode with a role grant, keep the native mail and security pack denials, and reach beta only with the credential preview setting. Raw API calls in read-writes mode with a role grant also reach file areas and /$batch, with every batch request checked by the same native policy as a single call. Explicit read-only access refuses raw writes. Graph permissions and roles are still required.' })
const mgOps: Record<string, string> = { 'entra user revoke-sessions': 'entra.user.revokeSessions', 'entra group member add': 'mg.entra.group.member.add' }
export const mgOperation = (command: string): string => mgOps[command] ?? command.replaceAll(' ', '.')
const mgIndex = indexInventory(mgInv.commands, mgManifest.unsafeOverrides), mgClassify = mgInv.commands.map(r => ({ ...r, effect: mgReadCommands.has(r.command) ? 'read' : 'write' })), mgAllowed = mgInv.commands.filter(r => mgManifest.allowedCommands.some(c => r.command === c || r.command.startsWith(c + ' '))).map(r => r.command), mgAllowedSet = new Set(mgAllowed), mgDlSet = new Set(mgManifest.downloadCommands), mgSens = mgManifest.sensitiveFlags.map(n => `--${n}`)
function mgArguments(args: readonly string[], input: RunnerInput = {}, artifact = false) {
  const h3 = args.slice(0, 3).join(' '), hunting = h3 === 'security hunting query', upload = hunting || h3 === 'mail rule create' || h3 === 'mail rule update', uploadName = hunting ? 'query.kql' : 'rule.json'
  if (input.files?.length && !upload) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (args.length === 1 && ['--help', '--version', '-v', '-V'].includes(args[0])) { if (input.stdin !== undefined) throw new ArtiumError('UNSUPPORTED_INPUT'); return { args: [...args], fileArguments: [] as number[], invocation: { command: args[0] === '--help' ? 'home' : 'version', help: args[0] === '--help' }, effect: 'read' as const } }
  const fi = args.findIndex(a => a.startsWith('-')), words = fi < 0 ? args : args.slice(0, fi)
  const route = mgIndex.byCommand.get(words.join(' ') || 'home') ?? (() => { const r = mgIndex.byCommand.get(words.slice(0, -1).join(' ')); return r?.positionalInput ? r : undefined })() ?? (words.length === 3 && words[0] === 'api' && words[1] === 'get' ? mgIndex.byCommand.get('api get') : undefined)
  if (!route) { if (words[0] === 'update' || words[0] === 'api' && /^(post|put|patch|delete|head|options)$/i.test(words[1] ?? '')) throw new ArtiumError('FLAG_BLOCKED', `Command ${words.join(' ')} is unavailable through artium.`); throw invalidCommand('mg-axi', words, mgAllowed) }
  const dl = mgDlSet.has(route.command)
  if (dl && !artifact) throw new ArtiumError('FLAG_BLOCKED', 'Use artium-axi download --help for authenticated mail saving.')
  if (!(artifact && dl) && !mgAllowedSet.has(route.command)) throw new ArtiumError('FLAG_BLOCKED', `Command ${route.command} is unavailable through artium.`)
  const schema: Record<string, string | undefined> = route.flags, vis = Object.keys(schema).filter(n => !mgIndex.unsafeSet.has(n)), flags: Record<string, string | boolean> = Object.create(null), norm = [...words], fileArguments: number[] = []
  for (let i = words.length; i < args.length; i++) {
    const tok = args[i]
    if (upload && (!tok.startsWith('--') || !Object.hasOwn(schema, tok.slice(2).split('=')[0]))) throw new ArtiumError('INVALID_INPUT')
    if (!tok.startsWith('-')) throw new ArtiumError('INVALID_INPUT', `Unexpected argument ${JSON.stringify(tok)} for mg-axi ${route.command}.`)
    const m = /^--([a-z-]+)(?:=(.*))?$/.exec(tok); if (!m) { if (upload) throw new ArtiumError('INVALID_INPUT'); throw unknownFlag('mg-axi', route.command, tok, vis) }
    const [, name, inline] = m; if (mgIndex.unsafeSet.has(name)) throw new ArtiumError('FLAG_BLOCKED'); if (!Object.hasOwn(schema, name)) throw unknownFlag('mg-axi', route.command, tok, vis); if (Object.hasOwn(flags, name)) throw new ArtiumError('INVALID_INPUT')
    if (schema[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT'); flags[name] = true; norm.push(`--${name}`) }
    else { const v = inline ?? args[++i]; if (!v?.trim() || v.startsWith('-') && !(['cursor', 'file'].includes(name) && v === '-')) throw new ArtiumError('INVALID_INPUT'); flags[name] = v; norm.push(`--${name}`, v); if (upload && name === 'file') fileArguments.push(norm.length - 1) }
  }
  if (input.stdin !== undefined && flags.cursor !== '-') throw new ArtiumError('UNSUPPORTED_INPUT')
  if (upload && (flags.help !== true || input.files?.length)) {
    const f = input.files?.[0]
    if (flags.file !== uploadName || input.files?.length !== 1 || f?.name !== uploadName || !inputFileSchema.safeParse(f).success || f.contentBase64.length > 4 * Math.ceil(65536 / 3)) throw new ArtiumError('UNSUPPORTED_INPUT', `Command requires exactly one UTF-8 ${uploadName} upload of at most 64 KiB.`)
    const bytes = Buffer.from(f.contentBase64, 'base64'); let text: string; try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes) } catch { throw new ArtiumError('UNSUPPORTED_INPUT') }
    if (bytes.length > 65536 || !text.trim() || /\p{Cc}/u.test(text.replace(/[\t\r\n]/g, ''))) throw new ArtiumError('UNSUPPORTED_INPUT')
  }
  const help = flags.help === true, execW = !help && (apiOpen4Set.has(route.command) || !args.includes('--dry-run') && args.some(a => /^--(?:confirm|execute)(?:=|$)/.test(a)))
  return { args: upload && !help ? norm : [...args], fileArguments: help ? [] : fileArguments, invocation: { command: route.command, help }, effect: execW ? 'write' as const : 'read' as const }
}
const parseMg = memoizeParse((a: readonly string[], i?: RunnerInput) => mgArguments(a, i, false))
// A command pack is usable only once the administrator opts in to it, for reads as well as writes.
const mgLimits = (norm: { invocation: { command: string } }, s: Record<string, unknown>) => {
  const pack = (mgManifest.commandPacks as Record<string, string>)[norm.invocation.command]
  if (pack && !(s.enabledPacks as string[] | undefined)?.includes(pack)) throw new ArtiumError('FLAG_BLOCKED', `Command requires the administrator enabledPacks: ["entra", "${pack}"] opt-in.`)
}
// mg-axi 0.2 allows everything a profile leaves out unless the run is hosted, so Artium passes the 0.1 defaults explicitly.
const mgHostedDefaults = { enabledPacks: ['entra'], preview: false, sensitiveAreas: [], rawBatch: false, writes: { allowWrites: false, operations: [] } }
export function createMgAdapter(source: SecretSource, writeLog: string, profile = loadCredentialProfile('mg-axi')): Adapter<unknown> {
  if (!isAbsolute(writeLog)) throw new TypeError('Native write log path must be absolute')
  async function prepareCall(args: readonly string[], ref: Parameters<Adapter<unknown>['prepare']>[1], input?: RunnerInput, { artifact = false, rawReadWrites = false } = {}) {
    const norm = artifact ? mgArguments(args, input, true) : parseMg(args, input)
    if (ref.tool !== 'mg-axi' || !profile && !ref.revision) throw new ArtiumError('CREDENTIAL_INVALID')
    const value = await source.getCredential(ref), pack = (mgManifest.commandPacks as Record<string, string>)[norm.invocation.command]
    if (profile && pack === 'mail' && (!value || typeof value !== 'object' || !('mode' in value) || value.mode !== applicationMode.properties.mode.const)) throw new ArtiumError('CREDENTIAL_INVALID', 'Hosted mail requires an application-mode credential profile.')
    const parsed = (profile?.credentialSchema ?? mgCredentialSchema).safeParse(value); if (!parsed.success) throw new ArtiumError('CREDENTIAL_INVALID')
    const settings = source.getSettings?.(ref) ?? parsed.data
    mgLimits(norm, settings)
    if (artifact) { const st = mgWritePolicy.read(settings); if (!st.enabled || !st.allowedOperations.includes(norm.invocation.command.replaceAll(' ', '.'))) throw new ArtiumError('FLAG_BLOCKED') }
    const query = norm.invocation.command === 'security hunting query' && input?.files?.[0] ? Buffer.from(input.files[0].contentBase64, 'base64').toString('utf8').trim() : undefined
    const rawW = !norm.invocation.help && apiOpen4Set.has(norm.invocation.command), rawLift = rawReadWrites && !norm.invocation.help && norm.invocation.command.startsWith('api '), effect = rawW ? { effect: 'write' as const } : {}
    if (profile) {
      const prep = profile.prepare('mg-axi', parsed.data, writeLog, !rawW && (parsed.data.writes as { allowWrites?: boolean } | undefined)?.allowWrites !== true, rawLift ? { rawBatch: true, sensitiveAreas: ['files'] } : {}, mgHostedDefaults)
      return { executable: toolPaths['mg-axi'], args: norm.args, fileArguments: norm.fileArguments, invocation: norm.invocation, ...effect, ...prep, secrets: [...prep.secrets, ...(query ? [query] : [])], limits: { timeoutMs: runnerLimits.timeoutMs, nodeHeapMiB: 512 } }
    }
    const c = mgCredentialSchema.parse(parsed.data), sec = c.auth === 'secret' ? c.clientSecret : c.privateKey
    return { executable: toolPaths['mg-axi'], args: norm.args, fileArguments: norm.fileArguments, invocation: norm.invocation, ...effect,
      environment: { MG_AXI_CONFIG: 'mg-profile.json', MG_AXI_WRITE_LOG: writeLog, MG_AXI_READ_ONLY: String(!rawW && c.writes?.allowWrites !== true), ARTIUM_SECRET_0: sec },
      files: [{ name: 'mg-profile.json', content: JSON.stringify({ version: 1, defaultProfile: 'artium', profiles: { artium: { mode: 'application', tenantId: c.tenantId, clientId: c.clientId, cloud: 'commercial', preview: c.preview ?? false, allowDeviceCode: false, enabledPacks: c.enabledPacks ?? ['entra'], sensitiveAreas: rawLift ? ['files'] : [], credentialRef: c.auth === 'secret' ? { provider: 'client-secret', key: c.clientId, secretEnv: 'ARTIUM_SECRET_0' } : { provider: 'certificate', key: c.clientId, thumbprint: c.thumbprint.toLowerCase(), keyEnv: 'ARTIUM_SECRET_0' }, ...(c.writes === undefined ? {} : { writes: c.writes }), ...(rawLift ? { rawBatch: true } : {}) } } }) }],
      secrets: [...new Set([sec, c.auth === 'secret' ? sec.trim() : sec.includes('\n') ? sec : sec.replace(/\\n/g, '\n'), ...(query ? [query] : [])])], limits: { timeoutMs: runnerLimits.timeoutMs, nodeHeapMiB: 512 } }
  }
  return createInventoryAdapter({
    name: 'mg-axi', sendsCallerData: [], argumentDependentCommands: ['api post'], index: mgIndex, credentialProfile: profile, credentialSchema: profile?.credentialSchema ?? mgCredentialSchema, openPassthroughs: [...apiOpen4], classifyRoutes: mgClassify, prepareLimits: mgLimits, parse: parseMg, rawApi: { commands: ['api get', ...apiOpen4], writes: true },
    sensitiveArguments: a => ({ flags: mgSens, positions: a.slice(0, 3).join(' ') === 'security hunting query' ? a.map((_, i) => i) : [] }), authorizeOperation: (c, s) => mgWritePolicy.authorize(s, a => a === mgOperation(c)),
    nestedOperations(args, input) {
      if (parseMg(args, input).invocation.command !== 'api post') return []
      let p: string; try { p = decodeURIComponent(new URL(args[2], 'https://graph.microsoft.com').pathname) } catch { return [] }
      if (!/(?:^|\/)\$batch\/?$/i.test(p)) return []
      const idx = args.findIndex(a => a === '--body' || a.startsWith('--body=')); if (idx < 0) return []
      let body: unknown; try { body = JSON.parse(args[idx] === '--body' ? args[idx + 1] : args[idx].slice(7)) } catch { return [] }
      if (!body || typeof body !== 'object' || !('requests' in body) || !Array.isArray(body.requests)) return []
      return body.requests.flatMap((r: unknown) => { const m = r && typeof r === 'object' && 'method' in r && typeof r.method === 'string' ? r.method.toLowerCase() : ''; return ['get', 'post', 'put', 'patch', 'delete'].includes(m) ? [{ command: `api ${m}`, effect: m === 'get' ? 'read' as const : 'write' as const }] : [] })
    },
    prepare: (_c, a, r, i, ctx) => prepareCall(a, r, i, { rawReadWrites: ctx?.rawReadWrites === true }),
    async prepareArtifact(args, ref, scope) { if (ref.tool !== 'mg-axi' || !scope.selection.operation.startsWith('mail.') || ref.revision !== scope.credentialRevision) throw new ArtiumError('REVISION_CONFLICT'); const p = await prepareCall(args, ref, undefined, { artifact: true }); p.environment.MG_AXI_WRITE_LOG = `${writeLog}.${scope.transferId}`; return p },
  })
}

// CrowdStrike Falcon
export const falconManifest = fcInv, falconProfile = new CredentialProfile(fcInv.credentialSchema, 'falcon-axi'), falconCredentialSchema = falconProfile.credentialSchema
export type FalconCredential = z.infer<typeof falconCredentialSchema>
const fcIndex = indexInventory(fcInv.commands, fcInv.unsafeOverrides, fcInv.adapterBoundary.inputFileFlags), fcLimits = { timeoutMs: fcInv.requirements.timeoutMs, terminationGraceMs: 12_000 }, fcDefaultLog = '/data/tool-logs/falcon-axi/writes.log'
const fcPreviewed = new Set(['identity rule create', 'identity rule delete', 'identity traffic-exclusion remove']), fcOpen = [...falconOpenOperations], fcOpenSet = new Set(fcOpen), fcGranted = falconWriteOperations.filter(o => !fcOpenSet.has(o)), fcUpload = 'falcon-axi/uploads/query.graphql', fcInputTokens = new Set(['--query', ...fcInv.adapterBoundary.inputFileFlags.map(n => `--${n}`)]), fcBlocked = new Set(fcInv.blockedCommands)
const fcCap = writePolicy({ supportedOperations: fcGranted, unlocks: 'Exact search, search-backed and MalQuery commands; restricted RTR with native profile opt-in and execution confirmation; identity policy rule create and delete and traffic exclusion removal with native preview, --execute, exact --confirm and journal. Raw writes and identity graphql mutations need no grant here.', blocked: 'Host changes, scripts and file transfers remain unavailable. RTR command restrictions and exact --execute/--confirm still apply.' })
const fcCapSet = (s: Record<string, unknown>) => { const w = s?.writes as { allowWrites: boolean, operations: string[] } | undefined; return { writes: w ? { ...w, operations: w.operations.filter(o => fcGranted.includes(o)) } : { allowWrites: s?.allowWrites === true, operations: typeof s?.allowWrites === 'boolean' ? ['rtr run'] : [] } } }
export const falconWritePolicy = { read: (s: Record<string, unknown>) => fcCap.read(fcCapSet(s)), authorize: (s: Record<string, unknown>, a: (o: string) => boolean) => fcCap.authorize(fcCapSet(s), a), update(s: Record<string, unknown>, i: Parameters<typeof fcCap.update>[1]) { const { allowWrites: _, writes: __, ...r } = s; return { ...r, ...fcCap.update(fcCapSet(s), i) } } }
const fcAuth = (c: string, s: Record<string, unknown>) => falconWritePolicy.authorize(s, a => a === c)
// A previewed operation is prepared with its write enabled, so its limits apply to the preview too.
const fcPrepareLimits = (call: ReturnType<typeof parseFc>, s: Record<string, unknown>) => { if ((call.executing || call.operation && fcPreviewed.has(call.operation)) && !fcOpenSet.has(call.invocation.command)) fcAuth(call.operation!, s) }
// 2.0 allows writes and RTR when a profile leaves them out, unless it runs hosted, so Artium always passes both. A hosted run keeps RTR to the read commands itself.
function fcExplicit(prep: ReturnType<CredentialProfile['prepare']>, operation?: string) {
  const cfg = JSON.parse(String(prep.files[0].content)), native = cfg.profiles.artium
  native.writes = operation ? { allowWrites: true, operations: [operation.replaceAll(' ', '-')] } : { allowWrites: false, operations: [] }
  native.rtr ??= { enabled: false }
  prep.files[0].content = JSON.stringify(cfg)
  return prep
}
export const falconCredentialFiles = z.object({ clientIdFile: z.string().min(1), clientSecretFile: z.string().min(1), region: z.string().min(1), memberCid: z.string().min(1).optional() }).strict()
export type FalconCredentialFiles = z.infer<typeof falconCredentialFiles>
function graphqlWrites(src: string): boolean {
  let d = 0, def = true
  for (const [t] of src.replace(/"""(?:\\"""|[\s\S])*?"""|"(?:\\.|[^"\\\n\r])*"|#[^\n\r]*/g, ' ').matchAll(/[{}()[\]]|[_A-Za-z][_0-9A-Za-z]*/g)) { if (def && t !== 'query' && t !== 'fragment' && t !== '{') return true; def = false; if ('{(['.includes(t)) d++; else if ('})]'.includes(t)) d--; if (d === 0 && t === '}') def = true }
  return !def
}
const parseFc = memoizeParse((orig: readonly string[], input: RunnerInput = {}) => {
  const args = orig.flatMap(t => { const eq = t.indexOf('='); return t.startsWith('--') && eq > 0 && fcIndex.inputFileSet.has(t.slice(2, eq)) ? [t.slice(0, eq), t.slice(eq + 1)] : [t] })
  if (!args.some(t => fcInputTokens.has(t)) && (input.stdin !== undefined || input.files?.length)) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (fcBlocked.has(args[0]) || fcBlocked.has(args.slice(0, 2).join(' ')) || args.some(t => t === '--' || t.startsWith('--') && fcIndex.unsafeSet.has(t.slice(2).split('=')[0]))) throw new ArtiumError('FLAG_BLOCKED')
  if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) return { args, fileArguments: [], invocation: { command: 'version', help: false }, operation: null, executing: false, device: undefined, queryFile: undefined, effect: 'read' as const }
  const matched = matchPrefixRoute(fcIndex, args, e => e.route.command !== 'home'), group = args.slice(0, -1).join(' ')
  if (!matched && args.at(-1) === '--help' && group && fcInv.commands.some(e => e.command.startsWith(group + ' '))) return { args, fileArguments: [], invocation: { command: group, help: true }, operation: null, executing: false, device: undefined, queryFile: undefined, effect: 'read' as const }
  if (!matched && !(!args.length || args[0].startsWith('-'))) throw invalidCommand('falcon-axi', args, fcInv.discovery.commands)
  const sel = matched?.route ?? fcIndex.byCommand.get('home')!, vis = matched?.visibleFlags ?? Object.keys(sel.flags).filter(n => !fcIndex.unsafeSet.has(n)), flags: Record<string, string | undefined> = sel.flags, values = new Map<string, string>(), pos: string[] = [], fileVals: [string, number][] = []
  for (let i = sel.command === 'home' ? 0 : matched!.words.length; i < args.length; i++) {
    const tok = args[i]; if (!tok.startsWith('-')) { pos.push(tok); continue }
    const m = /^--([a-z][a-z0-9-]*)(?:=(.*))?$/s.exec(tok); if (!m || !Object.hasOwn(flags, m[1])) throw unknownFlag('falcon-axi', sel.command, tok, vis)
    const [, name, inline] = m
    if (flags[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT'); values.set(name, 'true') }
    else { const v = inline ?? args[++i]; if (!v || v.startsWith('--')) throw new ArtiumError('INVALID_INPUT'); values.set(name, v); if (fcIndex.inputFileSet.has(name)) fileVals.push([v, i]) }
  }
  const uploads = fileVals.filter(([v]) => v !== '-'), qIdx = falconGraphqlQueryIndex(args), qName = qIdx === undefined ? undefined : args[qIdx].slice(1), query = sel.command === 'identity graphql' && !values.has('help') ? values.get('query') : undefined
  if (query?.startsWith('@') && qIdx === undefined) throw new ArtiumError('UNSUPPORTED_INPUT')
  const upNames = [...uploads.map(([v]) => v), ...(qName === undefined ? [] : [qName])]
  if ((uploads.length < fileVals.length) !== (input.stdin !== undefined) || upNames.some(n => !input.files?.some(f => f.name === n)) || input.files?.some(f => !upNames.includes(f.name))) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (!values.has('help') && pos.length !== (sel.positional && !(['host logins', 'host network'].includes(sel.command) && values.has('hostname')) ? 1 : 0)) throw new ArtiumError('INVALID_INPUT')
  if (qIdx !== undefined) args[qIdx] = `@/proc/self/cwd/${fcUpload}`
  const queryFile = qName === undefined ? undefined : { name: fcUpload, content: Buffer.from(input.files!.find(f => f.name === qName)!.contentBase64, 'base64') }
  const gql = queryFile?.content.toString() ?? query, op = (sel.effect === 'write' || gql !== undefined && graphqlWrites(gql)) && !values.has('help') ? sel.command : null
  let executing = op && fcPreviewed.has(op) ? values.has('execute') : Boolean(op && op !== 'rtr run'), device: string | undefined
  if (op === 'rtr run') { const c = values.get('command'); executing = values.has('execute'); if (!/^[a-fA-F0-9]{32}$/.test(pos[0]) || !c || values.has('confirm') && !executing || executing && values.get('confirm') !== `${pos[0]}:${c}`) throw new ArtiumError('INVALID_INPUT'); if (executing) device = pos[0].toLowerCase() }
  return { args, fileArguments: uploads.map(([, i]) => i), invocation: { command: sel.command, help: values.has('help') }, operation: op, executing, device, queryFile, effect: executing ? 'write' as const : 'read' as const }
})
export const validateFalconArgs = (args: readonly string[], input: RunnerInput = {}): NonNullable<PreparedCall['invocation']> => parseFc(args, input).invocation
export function createFalconAdapter(source: SecretSource, writeLog = fcDefaultLog, profile = falconProfile): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'falcon-axi', sendsCallerData: [], argumentDependentCommands: ['identity graphql'], index: fcIndex, credentialProfile: profile, timeoutMs: fcInv.requirements.timeoutMs, openPassthroughs: fcOpen, rawApi: { commands: ['raw get', 'raw write'], writes: true }, authorizeOperation: fcAuth, parse: parseFc,
    prepareLimits: fcPrepareLimits,
    classify(a, i) { if (a[0] !== 'identity' || a[1] !== 'graphql') return classifyCommand(fcInv.commands, validateFalconArgs, a, i); try { const c = parseFc(a, i); return { command: c.invocation.command, effect: c.executing ? 'write' : 'read' } } catch { return { command: 'unknown', effect: 'write' } } },
    async prepare(call, _a, ref) {
      if (ref.tool !== 'falcon-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const previewed = Boolean(call.operation && fcPreviewed.has(call.operation)), open = fcOpenSet.has(call.invocation.command)
      fcPrepareLimits(call, source.getSettings?.(ref) ?? {})
      const prep = fcExplicit(profile.prepare('falcon-axi', await source.getCredential(ref), writeLog, !call.executing && !open), previewed ? call.operation! : undefined)
      return { executable: process.execPath, args: [toolPaths['falcon-axi'], ...call.args], invocation: call.invocation, fileArguments: call.fileArguments.map(i => i + 1), effect: call.effect, ...prep, files: [...prep.files, ...(call.queryFile ? [call.queryFile] : [])], environment: { ...prep.environment, FALCON_AXI_CREDENTIAL_REVISION: `${ref.id}:${ref.revision}` }, limits: { ...fcLimits, ...(call.device ? { falconRtrDevice: call.device } : {}) } }
    },
  })
}
export async function prepareFalcon(args: readonly string[], configuration: FalconCredentialFiles): Promise<PreparedCall> {
  const invocation = validateFalconArgs(args), parsed = falconCredentialFiles.safeParse(configuration); if (!parsed.success) throw new ArtiumError('CREDENTIAL_INVALID')
  const { clientIdFile, clientSecretFile, region, memberCid } = parsed.data
  const [clientId, clientSecret] = await Promise.all([readFile(clientIdFile, 'utf8'), readFile(clientSecretFile, 'utf8')]).then(vs => vs.map(v => v.trim())).catch(() => { throw new ArtiumError('CREDENTIAL_INVALID') })
  if (!clientId || !clientSecret) throw new ArtiumError('CREDENTIAL_INVALID')
  return { executable: process.execPath, args: [toolPaths['falcon-axi'], ...args], invocation, effect: 'read', limits: fcLimits, ...fcExplicit(falconProfile.prepare('falcon-axi', { clientId, clientSecret, region, ...(memberCid ? { memberCid } : {}) }, fcDefaultLog, true)) }
}

// Gitea
export const giteaProfile = new CredentialProfile(gtInv.credentialSchema, 'gitea-axi'), giteaWritePolicy = writePolicy({ supportedOperations: giteaWriteOperations, unlocks: 'Exact named native operations with preview, revision-bound confirmation and durable reconciliation receipts. API writes need no grant here.', blocked: 'Ordinary downloads, server paths, local workflows and credential overrides remain unavailable. API writes to administrative and credential routes stay refused. Use managed transfers for one exact attachment.' })
const gtIndex = indexInventory(gtInv.commands, gtInv.adapterBoundary.unsafeOverrides, gtInv.adapterBoundary.inputFileFlags), gtWriteSet = new Set<string>(giteaWriteOperations)
const gtApiRoutes = [...gtInv.apiRoutes].sort((a, b) => b.path.replace(/\{[^}]+\}/g, '').length - a.path.replace(/\{[^}]+\}/g, '').length).map(e => ({ ...e, regex: new RegExp('^' + e.path.split(/(\{[^}]+\})/).map(p => /^\{[^}]+\}$/.test(p) ? '[^/]+' : p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('') + '$') }))
const gtOptsCache = new Map<string, Record<string, { type: 'boolean' | 'string', multiple?: boolean, short?: string }>>()
const gtParseOpts = (r: typeof gtInv.commands[number]) => {
  let o = gtOptsCache.get(r.command); if (!o) { const shorts: Record<string, string | undefined> = r.shortFlags, rep = new Set<string>(r.repeatableFlags); gtOptsCache.set(r.command, o = Object.fromEntries(Object.entries(r.flags).map(([n, t]) => { const short = Object.entries(shorts).find(([, tg]) => tg === n)?.[0]; return [n, { type: t === 'boolean' ? 'boolean' as const : 'string' as const, ...(rep.has(n) ? { multiple: true } : {}), ...(short ? { short } : {}) }] }))) }
  return o
}
const parseGt = memoizeParse((args: readonly string[], input: RunnerInput = {}) => {
  if (args.some(a => a.startsWith('--') && gtIndex.unsafeSet.has(a.slice(2).split('=')[0]))) throw new ArtiumError('FLAG_BLOCKED')
  args = normalizeGiteaFileArguments(args)
  if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) return { args: [...args], invocation: { command: 'version', help: false }, effect: 'read' as const }
  if (args.length === 2 && args[1] === '--help' && gtInv.commands.some(e => e.command.startsWith(args[0] + ' '))) return { args: [...args], invocation: { command: args[0], help: true }, effect: 'read' as const }
  const matched = matchPrefixRoute(gtIndex, args); if (!matched) throw invalidCommand('gitea-axi', args, gtInv.discovery.commands)
  const route = matched.route, len = matched.words.length, flags: Record<string, string | undefined> = route.flags, rep = new Set<string>(route.repeatableFlags)
  let parsed; try { parsed = parseArgs({ args: args.slice(len).map(a => { const m = /^--([^=]+)=(true|false)$/.exec(a); return m && flags[m[1]] === 'boolean' ? `--${m[1]}` : a }), options: gtParseOpts(route), strict: true, allowPositionals: true, tokens: true }) } catch { throw new ArtiumError('INVALID_INPUT') }
  for (const a of args.slice(len)) { const m = /^--([^=]+)=(true|false)$/.exec(a); if (m && flags[m[1]] === 'boolean') parsed.values[m[1]] = m[2] === 'true' }
  const names = parsed.tokens.flatMap(t => t.kind === 'option' && !rep.has(t.name) ? [t.name] : []); if (new Set(names).size !== names.length) throw new ArtiumError('INVALID_INPUT')
  const help = parsed.values.help === true && !args.includes('--help=false'), pos = parsed.positionals, cmd = route.command || 'dashboard', method = String(pos.length === 2 ? pos[0] : parsed.values.method ?? 'GET')
  let rawMut = false, rawSec = false, rawOp: string | undefined
  if (!help) {
    if (route.effect === 'download') throw new ArtiumError('FLAG_BLOCKED', 'Use artium-axi download for an authenticated attachment transfer.')
    if (cmd === 'pr checks' && parsed.values.timeout !== undefined && (!/^\d+$/.test(String(parsed.values.timeout)) || Number(parsed.values.timeout) < 1 || Number(parsed.values.timeout) > gtInv.adapterBoundary.checksWatchTimeoutSeconds)) throw new ArtiumError('INVALID_INPUT', `Checks watch timeout must be from 1 to ${gtInv.adapterBoundary.checksWatchTimeoutSeconds} seconds.`)
    if (/^(secret|variable) /.test(cmd)) { if (parsed.values.repo && parsed.values.org || (cmd.endsWith(' list') ? pos.length !== 0 : pos.length !== 1 || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(pos[0])) || cmd === 'secret set' && parsed.values.input === undefined || cmd === 'variable set' && (parsed.values.input !== undefined) === (parsed.values.body !== undefined)) throw new ArtiumError('INVALID_INPUT') }
    else if (cmd === 'write reconcile') { if (pos.length !== 1 || !/^[a-f0-9-]{36}$/.test(pos[0])) throw new ArtiumError('INVALID_INPUT') }
    else if (['issue view', 'pr view', 'pr checks', 'pr diff'].includes(cmd) || /^(issue|pr) /.test(cmd) && route.effect === 'write' && !cmd.endsWith(' create')) { if (pos.length !== 1 || !/^[1-9]\d*$/.test(pos[0])) throw new ArtiumError('INVALID_INPUT') }
    else if (cmd.startsWith('release ') && cmd !== 'release list' || ['label edit', 'label delete'].includes(cmd) || cmd.startsWith('search ') || cmd === 'org view') { if (pos.length !== 1 || !pos[0].trim()) throw new ArtiumError('INVALID_INPUT') }
    else if (cmd.startsWith('repo ') && route.effect === 'write') { if (pos.length > 1 || pos.length && parsed.values.repo || !pos.length && !parsed.values.repo) throw new ArtiumError('INVALID_INPUT') }
    else if (cmd === 'api') {
      if (pos.length !== 1 && pos.length !== 2 || parsed.values.method && pos.length === 2) throw new ArtiumError('INVALID_INPUT')
      if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) throw new ArtiumError('FLAG_BLOCKED')
      rawMut = method !== 'GET'; const raw = pos.at(-1)!, sep = raw.indexOf('?'), pathname = sep < 0 ? raw : raw.slice(0, sep), query = sep < 0 ? '' : raw.slice(sep + 1)
      let dec: string; try { dec = decodeURIComponent(pathname) } catch { throw new ArtiumError('INVALID_INPUT') }
      if (/^[a-z]+:/i.test(raw) || raw.startsWith('//') || raw.includes('#') || /[\\#\s%]/.test(dec) || /%(?:2f|5c)/i.test(pathname) || dec.split('/').some(p => p === '.' || p === '..')) throw new ArtiumError('INVALID_INPUT')
      if ([...new URLSearchParams(query).keys()].some(k => /token|secret|password|authorization|api.?key/i.test(k))) throw new ArtiumError('FLAG_BLOCKED')
      const path = pathname.startsWith('/api/v1/') || pathname === '/swagger.v1.json' ? pathname : '/api/v1/' + pathname.replace(/^\//, ''); rawSec = /\/actions\/secrets(?:\/|$)/.test(path)
      if (!rawMut && ['input', 'field', 'raw-field'].some(n => parsed.values[n] !== undefined) || rawSec && rawMut && method !== 'DELETE' && parsed.values.input === undefined) throw new ArtiumError('INVALID_INPUT')
      const match = gtApiRoutes.find(e => e.method === method && e.regex.test(path))
      if (path === '/swagger.v1.json' && rawMut || path !== '/swagger.v1.json' && (rawMut ? match?.effect !== 'write' || !gtWriteSet.has(match.operation) : match?.effect !== 'read')) throw new ArtiumError('FLAG_BLOCKED')
      if (rawMut) rawOp = match?.operation
    } else if (pos.length) throw new ArtiumError('INVALID_INPUT')
  }
  const fileToks = help ? [] : parsed.tokens.filter(t => t.kind === 'option' && gtIndex.inputFileSet.has(t.name)), isStdin = (t: typeof fileToks[number]) => t.kind === 'option' && t.value === '-' && ['input', 'body-file', 'notes-file'].includes(t.name)
  if (input.stdin !== undefined && !fileToks.some(isStdin) || fileToks.some(t => t.kind === 'option' && (t.value === '-' ? !isStdin(t) || input.stdin === undefined : !input.files?.some(f => f.name === t.value))) || input.files?.some(f => !fileToks.some(t => t.kind === 'option' && t.value === f.name))) throw new ArtiumError('UNSUPPORTED_INPUT')
  const mutation = !help && route.effect === 'write', operations = String(parsed.values['allow-write'] ?? '').split(',').filter(Boolean)
  if (mutation && (!operations.length || Boolean(parsed.values.preview) === Boolean(parsed.values.confirm))) throw new ArtiumError('INVALID_INPUT')
  if (operations.some(op => !gtWriteSet.has(op))) throw new ArtiumError('FLAG_BLOCKED')
  for (const t of parsed.tokens) if (t.kind === 'option' && ['field', 'raw-field'].includes(t.name) && (rawSec || /secret|token|password|authorization|api.?key/i.test(String(t.value).split('=')[0]))) throw new ArtiumError('FLAG_BLOCKED')
  const forwarded = [...args], fileArguments: number[] = []; let off = 0
  for (const t of fileToks) { if (t.kind !== 'option' || t.value === '-') continue; const idx = len + t.index + off; if (t.inlineValue) { forwarded.splice(idx, 1, '--' + t.name, t.value!); off++ } else forwarded[idx] = '--' + t.name; fileArguments.push(idx + 1) }
  if (!route.command && forwarded[0]?.startsWith('-R')) forwarded[0] = '--repo' + (forwarded[0].length > 2 ? '=' + forwarded[0].slice(2) : '')
  return { args: forwarded, fileArguments, mutation, operations, apiMutation: cmd === 'api' && method !== 'GET', apiOperation: rawOp, secretInput: !help && (cmd === 'secret set' || rawSec && rawMut), confirmation: String(parsed.values.confirm ?? ''), effect: rawMut || mutation && parsed.values.confirm ? 'write' as const : 'read' as const, invocation: { command: cmd === 'dashboard' ? 'home' : cmd, help } }
})
const gtAuth = (_c: string, s: Record<string, unknown>, args?: readonly string[], input?: RunnerInput) => { if (!args) throw new ArtiumError('FLAG_BLOCKED'); const call = parseGt(args, input); if (call.invocation.help) return; const ops = 'operations' in call && call.operations || []; if (!ops.length) throw new ArtiumError('FLAG_BLOCKED'); for (const op of ops) giteaWritePolicy.authorize(s, a => a === op) }
// A mutation is authorized while it is previewed as well as when it is confirmed.
const gtLimits = (call: ReturnType<typeof parseGt>, s: Record<string, unknown>, args: readonly string[], input?: RunnerInput) => { if ('mutation' in call && call.mutation) gtAuth(call.invocation.command, s, args, input) }
export function createGiteaAdapter(source: SecretSource, writeLog?: string): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'gitea-axi', sendsCallerData: [], argumentDependentCommands: ['api'], index: gtIndex, credentialProfile: giteaProfile, openPassthroughs: ['api'], rawApi: { commands: ['api'], writes: true }, authorizeOperation: gtAuth, prepareLimits: gtLimits, parse: parseGt, sensitiveInput: (a, i) => { const c = parseGt(a, i); return 'secretInput' in c && Boolean(c.secretInput) },
    classify(args, input) { let apiMut = false; const res = classifyCommand(gtInv.commands, (a, i) => { const c = parseGt(a, i); apiMut = 'apiMutation' in c && Boolean(c.apiMutation); return c.invocation }, args, input); return apiMut ? { ...res, effect: 'write' } : res },
    async prepareArtifact(args, ref, scope) {
      if (ref.tool !== 'gitea-axi' || transferTool(scope.selection.operation) !== 'gitea-axi' || ref.revision !== scope.credentialRevision) throw new ArtiumError('REVISION_CONFLICT')
      const st = giteaWritePolicy.read(source.getSettings?.(ref) ?? {}); if (!st.enabled || !st.allowedOperations.includes(scope.selection.operation)) throw new ArtiumError('FLAG_BLOCKED')
      return { executable: process.execPath, args: [toolPaths['gitea-axi'], ...args], ...giteaProfile.prepare('gitea-axi', await source.getCredential(ref), writeLog, true, { writes: { allowWrites: false, operations: [] } }), limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
    async prepare(call, args, ref, input) {
      if (ref.tool !== 'gitea-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const settings = source.getSettings?.(ref) ?? {}, state = giteaWritePolicy.read(settings)
      gtLimits(call, settings, args, input)
      if (state.enabled && (!writeLog || !isAbsolute(writeLog))) throw new TypeError('Gitea writes require an absolute server-owned journal path')
      const apiWrite = 'apiMutation' in call && call.apiMutation && !call.invocation.help, credential = await source.getCredential(ref)
      // Without a write setting gitea-axi 0.2 allows every write, and it applies the setting and the host list to API writes too. The Raw API policy has already admitted this exact route.
      const writes = apiWrite ? { allowWrites: true, operations: [call.apiOperation!] } : (credential as { writes?: unknown }).writes ?? { allowWrites: state.enabled, operations: [...new Set(state.allowedOperations)] }
      const profile = giteaProfile.prepare('gitea-axi', credential, writeLog, !state.enabled && !apiWrite, { writes })
      const prot = 'secretInput' in call && call.secretInput ? [input?.stdin, ...(input?.files ?? []).map(f => Buffer.from(f.contentBase64, 'base64').toString('utf8'))].filter((v): v is string => Boolean(v)) : []
      const secVals = prot.flatMap(v => { try { const b: unknown = JSON.parse(v); return b && typeof b === 'object' && 'data' in b && typeof b.data === 'string' && b.data ? [b.data] : [] } catch { return [] } })
      return { ...call, executable: process.execPath, args: [toolPaths['gitea-axi'], ...call.args], fileArguments: call.fileArguments?.map(i => i + 1) ?? [], effect: call.effect, ...profile, secrets: [...profile.secrets, ...prot, ...secVals], environment: { ...profile.environment, GITEA_AXI_HOST_WRITE_OPERATIONS: apiWrite ? call.apiOperation! : state.enabled ? state.allowedOperations.join(',') : '', GITEA_AXI_CREDENTIAL_REVISION: JSON.stringify({ reference: ref, settings }) }, ...(call.effect === 'write' && !apiWrite && 'operations' in call ? { write: { operation: call.operations.join(','), target: 'explicit Gitea target', checkArgs: ['write', 'reconcile', call.confirmation] } } : {}), limits: { timeoutMs: runnerLimits.timeoutMs } }
    },
  })
}

// Technitium
export const technitiumProfile = new CredentialProfile(tcInv.credentialSchema, 'technitium-axi')
const tcIndex = indexInventory(tcInv.commands, tcInv.adapterBoundary.unsafeOverrides), tcContracts = new Map(tcInv.writeContracts.map(c => [c.id, c.path])), tcHostPol = hostWritePolicy(tcInv.writeOperations, 'Native preview, exact confirmation and reconciliation with independent host and native operation grants.', 'Login acquisition, explicit create-token acquisition, alternate reconciliation profiles and caller state overrides are unavailable.')
export const technitiumWritePolicy = { read: tcHostPol.read, update: tcHostPol.update, authorize(s: Record<string, unknown>, op: string | undefined) { tcHostPol.authorize(s, a => a === op); const n = s.writes as { allowWrites?: boolean, operations?: string[] } | undefined; if (n?.allowWrites !== true || !n.operations?.includes(op!)) throw new ArtiumError('FLAG_BLOCKED') } }
const tcLauncher = `import{readFile,writeFile}from'node:fs/promises';import{resolve,dirname}from'node:path';import{pathToFileURL}from'node:url';const[native,...args]=process.argv.slice(2);const i=args.indexOf('--input-file'),src=args[i+1],body=JSON.parse(await readFile(src,'utf8'));delete body.secrets;if(body.upload)body.upload.file=resolve(dirname(src),body.upload.file);if(body.parameters.config?.file)body.parameters.config.file=resolve(dirname(src),body.parameters.config.file);const target=resolve('technitium-native-input.json');await writeFile(target,JSON.stringify(body),{mode:0o600,flag:'wx'});args[i+1]=target;process.argv=[process.execPath,native,...args];await import(pathToFileURL(native).href);\n`
const parseTc = memoizeParse((args: readonly string[], input: RunnerInput = {}) => {
  if (input.stdin !== undefined) throw new ArtiumError('UNSUPPORTED_INPUT')
  if (args.some(a => a.startsWith('--') && tcIndex.unsafeSet.has(a.slice(2).split('=')[0]))) throw new ArtiumError('FLAG_BLOCKED')
  if (args.length === 1 && ['--version', '-v', '-V'].includes(args[0])) { if (input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT'); return { args: [...args], invocation: { command: 'version', help: false }, operation: undefined, resultSource: undefined, write: false, executing: false, body: undefined, confirm: undefined, effect: 'read' as const } }
  const fi = args.findIndex(a => a.startsWith('-')), words = fi < 0 ? args : args.slice(0, fi), cmd = words.join(' ')
  if (cmd === 'user login' || cmd === 'auth login') throw new ArtiumError('FLAG_BLOCKED')
  const route = tcIndex.byCommand.get(cmd); if (!route) throw invalidCommand('technitium-axi', args, tcInv.discovery.commands)
  const flags = route.flags as Record<string, string | undefined>, seen = new Set<string>(), norm = [...words], vals = new Map<string, string>()
  for (let i = fi < 0 ? args.length : fi; i < args.length; i++) {
    const m = /^--([a-z][a-z0-9-]*)(?:=(.*))?$/s.exec(args[i]); if (m && tcIndex.unsafeSet.has(m[1])) throw new ArtiumError('FLAG_BLOCKED'); if (!m || !Object.hasOwn(flags, m[1])) throw unknownFlag('technitium-axi', cmd, args[i], Object.keys(flags))
    const [, name, inline] = m; if (seen.has(name)) throw new ArtiumError('INVALID_INPUT'); seen.add(name); norm.push(`--${name}`)
    if (flags[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT') } else { const v = inline ?? args[++i]; if (v === undefined || (v === '' && name !== 'include-zones') || v.startsWith('-')) throw new ArtiumError('INVALID_INPUT'); norm.push(v); vals.set(name, v) }
  }
  const help = seen.has('help'), natIn = 'nativeInput' in route && route.nativeInput && !help, inName = natIn ? vals.get('input-file') : undefined
  if (natIn && !inName) throw new ArtiumError('INVALID_INPUT'); if (!natIn && input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
  const body = inName ? technitiumInput(route.operation!, inName, input).body : undefined, op = help ? undefined : route.operation === 'OP-077' ? body?.parameters.import === true ? 'OP-077.import' : 'OP-077.resolve' : route.operation
  const write = !!natIn && op !== 'OP-077.resolve', executing = !!natIn && (seen.has('execute') || seen.has('reconcile'))
  if (seen.has('execute') && seen.has('reconcile') || seen.has('confirm') && !executing || executing && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.[a-f0-9]{64}$/.test(vals.get('confirm') ?? '') || seen.has('reconcile') && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(vals.get('reconcile') ?? '')) throw new ArtiumError('INVALID_INPUT')
  return { args: norm, invocation: { command: cmd || 'home', help }, operation: op, resultSource: route.resultSource, write, executing, body, confirm: vals.get('confirm'), effect: write && seen.has('execute') ? 'write' as const : 'read' as const }
})
const tcAuth = (c: string, s: Record<string, unknown>, a?: readonly string[], i?: RunnerInput) => { const call = a && parseTc(a, i), r = tcIndex.byCommand.get(c); if (call ? call.write : !r || r.effect === 'write' || r.effect === 'conditional') technitiumWritePolicy.authorize(s, call ? call.operation : r?.operation === 'OP-077' ? 'OP-077.import' : r?.operation) }
async function tcJournalReceipt(call: ReturnType<typeof parseTc>, writeLog: string, tokenKind: unknown, capture: (r: MutationReceipt) => void) {
  const h = await open(join(`${writeLog}.d`, `${call.confirm}.json`), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); let bytes: Buffer | undefined
  try {
    const info = await h.stat(); if (!info.isFile() || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0 || info.size > inputLimits.requestBytes) throw new RunnerError('UNKNOWN_OUTCOME')
    bytes = await h.readFile(); if (bytes.length > inputLimits.requestBytes) throw new RunnerError('UNKNOWN_OUTCOME')
    const rf = mutationReceiptSchema.unwrap().shape, entry = rf.journal.unwrap().unwrap().extend({ auditId: rf.auditId, operation: z.literal(call.operation!), digest: z.literal(call.confirm!), localRemoved: z.boolean().optional(), clusterBefore: z.object({ clusterNodes: z.array(z.unknown()) }).optional() }).parse(JSON.parse(bytes.toString('utf8')))
    const cluster = entry.clusterBefore ? (await import(pathToFileURL(join(dirname(toolPaths['technitium-axi']), '../dist/cluster.js')).href)).clusterPreview(call.operation, call.body!.parameters, { clusterNodes: [] }) : undefined
    capture(mutationReceiptSchema.parse({ auditId: entry.auditId, operation: entry.operation, status: entry.state === 'completed' ? 'ok' : entry.state, ...(tokenKind === 'single-use' && ['completed', 'partial'].includes(entry.state) ? { credential: 'consumed' } : {}), ...(entry.state === 'revoke-failed' ? { revoked: false, localRemoved: entry.localRemoved } : {}), cluster, journal: { digest: entry.digest, state: entry.state, postconditionHash: entry.postconditionHash, resyncSerial: entry.resyncSerial } }))
  } finally { bytes?.fill(0); await h.close() }
}
// Every native-input write is authorized, previewed or executed.
const tcLimits = (call: ReturnType<typeof parseTc>, s: Record<string, unknown>, args: readonly string[], input?: RunnerInput) => tcAuth(call.invocation.command, s, args, input)
export function createTechnitiumAdapter(source: SecretSource, writeLog?: string): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'technitium-axi', sendsCallerData: [], argumentDependentCommands: ['dns-client resolve'], index: tcIndex, credentialProfile: technitiumProfile, authorizeOperation: tcAuth, prepareLimits: tcLimits, parse: parseTc, sensitiveArguments: a => ({ flags: a.filter(x => x.startsWith('--')).map(x => x.split('=')[0]), positions: [] }), sensitiveInput: () => true,
    classify(a, i) { const c = classifyCommand(tcInv.commands, (x, y) => parseTc(x, y).invocation, a, i); return c.command === 'dns-client resolve' && (a.length === 2 || !parseTc(a, i).write) ? { ...c, effect: 'read' } : c },
    async prepare(call, args, ref, input) {
      if (ref.tool !== 'technitium-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const settings = source.getSettings?.(ref) ?? {}, state = technitiumWritePolicy.read(settings); tcLimits(call, settings, args, input)
      if (call.body && (!writeLog || !isAbsolute(writeLog))) throw new ArtiumError('TEMP_UNAVAILABLE')
      const cred = await source.getCredential(ref), prep = technitiumProfile.prepare('technitium-axi', cred, writeLog, !state.enabled), natArgs = [toolPaths['technitium-axi'], ...call.args], childArgs = call.body ? ['technitium-input.mjs', ...natArgs] : natArgs
      if (call.body) { prep.files.push({ name: 'technitium-input.mjs', content: tcLauncher }); Object.assign(prep.environment, call.body.secrets); prep.secrets.push(...Object.values(call.body.secrets ?? {}).filter(v => v.length > 0)) }
      return { ...prep, executable: process.execPath, args: childArgs, invocation: call.invocation, effect: call.effect, beforeSpawn: () => { if (JSON.stringify(source.getSettings?.(ref) ?? {}) !== JSON.stringify(settings)) throw new ArtiumError('FLAG_BLOCKED') }, fileArguments: call.body ? [childArgs.indexOf('--input-file') + 1] : undefined,
        protectedResult: call.body ? (call.executing ? { source: 'file', name: 'technitium-result.bin', flag: '--result-file', operation: call.operation! } : undefined) : call.operation && call.operation !== 'OP-001' ? (call.resultSource === 'file' ? { source: 'file', name: 'technitium-result.bin', flag: '--result-file', operation: call.operation } : { source: 'projection', operation: call.operation }) : undefined,
        mutationReceipt: call.effect === 'write' ? async (stdout, capture) => {
          let doc: unknown; try { doc = stdout.trimStart().startsWith('{') ? JSON.parse(stdout) : decode(stdout) } catch { return }
          const r = mutationReceiptSchema.safeParse(doc); if (r.success && r.data.operation === call.operation) return capture(r.data)
          if (technitiumObject(doc) && technitiumObject(doc.error) && ['CONFIG_INVALID', 'CONFIG_INSECURE'].includes(String(doc.error.code))) { try { await tcJournalReceipt(call, writeLog!, technitiumObject(cred) ? cred.tokenKind : undefined, capture) } catch (e) { const f = new RunnerError('UNKNOWN_OUTCOME'); Object.defineProperty(f, 'cause', { value: e }); throw f } }
        } : undefined,
        ...(call.effect === 'write' ? { write: { operation: call.operation!, target: tcContracts.get(call.operation!.split('.')[0])!, checkArgs: [...call.invocation.command.split(' '), '--help'], afterCheck: 'Keep the original input and confirmation. Reconcile with the native audit ID. If credential binding changed, inspect state with a trusted read; never replay.' } } : {}),
        limits: { timeoutMs: runnerLimits.timeoutMs, ...(call.body ? { directoryScope: createHash('sha256').update(JSON.stringify({ tool: 'technitium-axi', reference: ref, settings })).digest('hex') } : {}) } }
    },
  })
}

// Shodan
export const shodanProfile = new CredentialProfile(shInv.credentialSchema, 'shodan-axi'), shodanWritePolicy = writePolicy({ reason: 'Only reads are available.', unlocks: 'No write operations.', blocked: 'Writes and local configuration are unavailable.' })
const shKeyless = new CredentialProfile(shInv.credentialSchema), shIndex = indexInventory(shInv.commands, shInv.adapterBoundary.unsafeOverrides), shAllFlags = Object.keys(shIndex.allFlags), shFacets = new Set(shInv.publicFacets), shCeil: Record<string, number> = { 'max-requests': 1000, 'max-bytes': 10 * 1024 * 1024, timeout: 300000, page: 1000000, size: 1000, 'poll-attempts': 100 }, shEnums: Record<string, readonly string[]> = { output: ['json', 'toon'], format: ['pretty', 'tsv'], sort: ['votes', 'timestamp'], order: ['asc', 'desc'], minify: ['true', 'false'], expired: ['true', 'false'] }
let shAjv: Ajv2020 | undefined
const shOutCompiled = new Map<string, ValidateFunction | null>(), shOutRaw = new Map<string, Record<string, unknown>>([...shInv.commands.filter(e => 'outputSchema' in e).map(e => [e.command || 'home', e.outputSchema!] as [string, Record<string, unknown>]), ['myip --ipv6', shInv.ipv6Schema], ['data list', shInv.datasetSchemas[0]], ['data list --dataset', shInv.datasetSchemas[1]]])
const shGetOut = (c: string) => { if (!shOutCompiled.has(c)) { const r = shOutRaw.get(c); shOutCompiled.set(c, r ? (shAjv ??= new Ajv2020()).compile(r) : null) } return shOutCompiled.get(c) ?? undefined }
const validDom = (n: string) => n.length <= 253 && n.split('.').every(l => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(l))
export function createShodanAdapter(source: SecretSource): Adapter<unknown> {
  return createInventoryAdapter({
    name: 'shodan-axi', sendsCallerData: [], argumentDependentCommands: [], index: shIndex, credentialProfile: shodanProfile, sensitiveArguments: 'dynamic-flags-and-positions',
    parse(args, input = {}) {
      if (input.stdin !== undefined || input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
      if (args.length === 1 && ['version', '--version', '-v', '-V'].includes(args[0])) return { args: [...args], invocation: { command: 'version', help: false }, operation: undefined, effect: 'read' as const }
      const words: string[] = [], norm: string[] = [], seen = new Set<string>()
      for (let i = 0; i < args.length; i++) {
        const tok = args[i]; if (!tok.startsWith('-')) { words.push(tok); norm.push(tok); continue }
        const m = /^--([a-z][a-z0-9-]*)(?:=(.*))?$/s.exec(tok); if (m && shIndex.unsafeSet.has(m[1])) throw new ArtiumError('FLAG_BLOCKED'); if (!m || !Object.hasOwn(shIndex.allFlags, m[1])) throw unknownFlag('shodan-axi', words.join(' '), tok, shAllFlags)
        const [, name, inline] = m; if (seen.has(name)) throw new ArtiumError('INVALID_INPUT'); seen.add(name); norm.push(`--${name}`)
        if (shIndex.allFlags[name] === 'boolean') { if (inline !== undefined) throw new ArtiumError('INVALID_INPUT') }
        else { const v = inline ?? args[++i], ceil = shCeil[name]; if (!v || v.startsWith('-') && !(name === 'limit' && v === '-1') || shEnums[name] && !shEnums[name].includes(v) || name === 'dataset' && !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(v) || name === 'limit' && v !== '-1' && (!/^[1-9]\d*$/.test(v) || Number(v) > 1000) || name === 'poll-interval-ms' && (!/^\d+$/.test(v) || Number(v) > 30000) || ceil !== undefined && (!/^[1-9]\d*$/.test(v) || Number(v) > ceil)) throw new ArtiumError('INVALID_INPUT'); norm.push(v) }
      }
      const matched = shIndex.sorted.find(({ route, words: p }) => p.every((x, idx) => words[idx] === x) && (words.length === p.length + route.arguments.length || seen.has('help') && words.length === p.length))
      if (!matched) throw invalidCommand('shodan-axi', args, shInv.discovery.commands)
      const { route } = matched; for (const f of seen) if (!Object.hasOwn(route.flags, f)) throw unknownFlag('shodan-axi', route.command, `--${f}`, Object.keys(route.flags))
      if (route.operation === 'OP-012') { const opt = (n: string) => { const idx = norm.indexOf(`--${n}`); return idx < 0 ? 1 : Number(norm[idx + 1]) }; if (opt('poll-attempts') > opt('max-requests')) throw new ArtiumError('INVALID_INPUT') }
      if (route.operation === 'CLI-025') { const fi = norm.indexOf('--facets'), li = norm.indexOf('--limit'); if (fi >= 0 && !norm[fi + 1].split(',').every(f => { const [n, lim, ex] = f.split(':'); return shFacets.has(n) && ex === undefined && (lim === undefined || /^[1-9]\d*$/.test(lim) && Number(lim) <= 1000) }) || li >= 0 && norm[li + 1] === '-1') throw new ArtiumError('INVALID_INPUT') }
      const sel = route.arguments.length && words.length > matched.words.length ? words.at(-1) : undefined, sk = route.arguments[0]?.name
      if (sel !== undefined && (!sel || sel.length > 4096 || sk === 'ip' && !isIP(sel) || sk === 'id' && !/^[A-Za-z0-9_-]{1,128}$/.test(sel) || sk === 'ips' && !sel.split(',').every(ip => isIP(ip)) || sk === 'domain' && !validDom(sel) || sk === 'names' && !sel.split(',').every(validDom))) throw new ArtiumError('INVALID_INPUT')
      return { args: norm, invocation: { command: route.command || 'home', help: seen.has('help') }, operation: route.operation === 'OP-034' && seen.has('dataset') ? 'OP-035' : route.operation, effect: 'read' as const }
    },
    async prepare(call, _a, ref) {
      if (ref.tool !== 'shodan-axi') throw new ArtiumError('CREDENTIAL_INVALID'); verifyShodanPackage()
      const profile = call.operation === 'OP-059' ? shKeyless.prepare('shodan-axi', { auth: 'none', origin: 'https://api.shodan.io' }, undefined, true) : shodanProfile.prepare('shodan-axi', await source.getCredential(ref), undefined, true)
      const outCmd = call.invocation.command === 'myip' && call.args.includes('--ipv6') ? 'myip --ipv6' : call.operation === 'OP-035' ? 'data list --dataset' : call.invocation.command, schema = !call.invocation.help && shGetOut(outCmd)
      const validateOutput = schema ? (stdout: string) => { const v: unknown = stdout.trimStart().startsWith('{') ? JSON.parse(stdout) : decode(stdout); if (!schema(v)) throw new Error('Invalid Shodan output'); if (outCmd === 'alert stats' && v !== null && typeof v === 'object' && Object.hasOwn(v, 'saved')) throw new Error('Unexpected file output') } : undefined
      return { executable: process.execPath, args: [toolPaths['shodan-axi'], ...call.args], invocation: call.invocation, effect: 'read', ...profile, limits: { timeoutMs: runnerLimits.timeoutMs, validateOutput } }
    },
  })
}

// Kubernetes
export const kubernetesProfile = new CredentialProfile(kbInv.credentialSchema, 'kubernetes-axi'), kubernetesWritePolicy = writePolicy({ unlocks: 'Prepare resource mutations, inspect saved previews, confirm exact digests and explicitly request server dry run. Bounded byte operations additionally require explicit per-caller session-kind grants in advanced native settings.', blocked: 'Bulk deletion additionally requires collectionDelete=true; service-account token issuance requires acquireCredential=true and private-pipe delivery. Use owned workspaces for file input and explicitly granted sessions for bounded execution, copy and authenticated port forwarding. Native passthrough writes require Raw API read-writes mode, a role raw grant, a match to any configured write route and writable access. Local configuration and interactive execution remain unavailable.' })
const kbOpen = kbInv.commands.filter(r => r.effect === 'write').map(r => r.command), kbOpenSet = new Set(kbOpen), kbIndex = indexInventory(kbInv.commands, kbInv.adapterBoundary.unsafeOverrides), kbBlocked = new Set(kbInv.adapterBoundary.blockedCommands), kbWrites = new Map(kbInv.writeCommands.map(r => [r.command, r])), kbWfs = new Set(kbInv.workflows.map(w => w.command)), kbClassify = [...kbInv.commands, ...kbInv.writeCommands, ...kbInv.workflows, ...kubernetesHostedRoutes]
const kbAuth = (c: string, s: Record<string, unknown>) => { if (c === 'create token' && s.acquireCredential !== true) throw new ArtiumError('FLAG_BLOCKED') }
// The tool's parser runs in Artium's own process here, where no process start sets the hosted marker. It reads the marker at every call, so parseKube sets it around the call and not when the module loads.
const kbParserEnvironment = { [hostedMarker('kubernetes-axi')]: '1', KUBERNETES_AXI_READ_ONLY: 'false', KUBERNETES_AXI_ACQUIRE_CREDENTIAL: 'true' }
interface KubeInv { native: boolean; command: { path: string }; flags: Map<string, string>; positionals: string[]; help: boolean; home: boolean; workflow?: { kind: 'prepare' | 'server-dry-run' } | { kind: 'preview' | 'confirm', key: string } }
export async function createKubernetesAdapter(source: SecretSource, executable: string = toolPaths['kubernetes-axi'], workflowRoot?: string): Promise<Adapter<unknown>> {
  const parser = existsSync(executable) ? (await import(new URL('../dist/grammar.js', pathToFileURL(executable)).href) as { parse: (a: string[]) => KubeInv }).parse : undefined
  const parseKube = memoizeParse((args: readonly string[], input: RunnerInput = {}) => {
    if (input.stdin !== undefined || input.files?.length) throw new ArtiumError('UNSUPPORTED_INPUT')
    if (args.some(a => a.startsWith('--') && kbIndex.unsafeSet.has(a.slice(2).split('=')[0])) || kbBlocked.has(args[0] ?? '') || args.some((a, i) => a === '--' && !(i === 1 && ['native', 'prepare', 'server-dry-run'].includes(args[0])))) throw new ArtiumError('FLAG_BLOCKED')
    if (!parser) throw new ArtiumError('SPAWN_FAILED')
    let parsed: KubeInv; const previous = Object.keys(kbParserEnvironment).map(name => [name, process.env[name]] as const)
    try { Object.assign(process.env, kbParserEnvironment); parsed = parser([...args]) } catch { throw new ArtiumError('INVALID_INPUT') }
    finally { for (const [name, value] of previous) { if (value === undefined) delete process.env[name]; else process.env[name] = value } }
    const cmd = (parsed.native ? 'native -- ' : '') + (parsed.home ? 'home' : parsed.command.path), wf = parsed.workflow?.kind
    const route = wf === 'prepare' || wf === 'server-dry-run' ? kbWrites.get(parsed.command.path) : wf === 'confirm' ? { flags: { digest: 'value' } } : wf || parsed.help && kbWfs.has(parsed.command.path) ? { flags: {} } : kbIndex.byCommand.get(cmd)
    if (!route || (parsed.command.path === 'describe' || parsed.command.path === 'apply view-last-applied' || parsed.native && parsed.command.path === 'get') && parsed.positionals.some((v, i) => v.split(',').some(r => (i === 0 || r.includes('/')) && /^secrets?(?:$|[/.])/i.test(r))) || [...parsed.flags.keys()].some(n => !Object.hasOwn(route.flags, n))) throw new ArtiumError('FLAG_BLOCKED')
    const invocation = { command: wf === 'prepare' || wf === 'server-dry-run' ? `${wf} -- ${parsed.command.path}` : wf ?? cmd, help: parsed.help }, pw = !parsed.help && kbOpenSet.has(cmd), activeWf = parsed.help ? undefined : parsed.workflow
    return { args: [...args], invocation, workflow: activeWf, acquisition: parsed.command.path === 'create token' && !parsed.help, passthroughWrite: pw, effect: activeWf?.kind === 'confirm' || pw ? 'write' as const : 'read' as const }
  })
  // A workflow other than a preview writes, and a credential acquisition needs its own grant, whatever the request executes.
  const kbLimits = ({ workflow, acquisition }: Pick<ReturnType<typeof parseKube>, 'workflow' | 'acquisition'>, s: Record<string, unknown>) => {
    if (workflow && workflow.kind !== 'preview' && !kubernetesWritePolicy.read(s).enabled) throw new ArtiumError('FLAG_BLOCKED')
    if (acquisition) kbAuth('create token', s)
  }
  return createInventoryAdapter({
    name: 'kubernetes-axi', sendsCallerData: [], argumentDependentCommands: [], executable, index: kbIndex, credentialProfile: kubernetesProfile, timeoutMs: kbInv.requirements.timeoutMs, openPassthroughs: kbOpen, rawApi: { commands: ['native'], writes: true }, authorizeOperation: kbAuth, prepareLimits: kbLimits, parse: parseKube,
    kubernetesContinuation(a, i) { const { invocation, workflow } = parseKube(a, i); if (invocation.help && (invocation.command === 'preview' || invocation.command === 'confirm')) return { command: invocation.command, help: true }; if (workflow && 'key' in workflow) return { command: workflow.kind, help: false, root: workflowRoot, key: workflow.key } },
    classify: (a, i) => classifyCommand(kbClassify, (x, y) => { const c = resolveKubernetesHostedCommand(x); return c ? { command: c, help: ['workspace', 'session'].includes(c) } : parseKube(x, y).invocation }, a, i),
    async prepare({ workflow: selWf, acquisition, passthroughWrite, ...call }, _a, ref) {
      const wf = selWf?.kind; if (ref.tool !== 'kubernetes-axi') throw new ArtiumError('CREDENTIAL_INVALID')
      const settings = source.getSettings?.(ref) ?? {}, writable = wf && wf !== 'preview'
      kbLimits({ workflow: selWf, acquisition }, settings); if (wf && !workflowRoot) throw new ArtiumError('TEMP_UNAVAILABLE')
      const value = await source.getCredential(ref), profile = kubernetesProfile.prepare('kubernetes-axi', value, undefined, !writable && !passthroughWrite), c = value as { origin: string, auth: string, clientCertificate: string, privateKey: string, tlsServerName?: string }
      return { ...call, executable: process.execPath, args: [executable, ...call.args], ...profile, ...(wf === 'prepare' || wf === 'server-dry-run' ? { nativeReadOnlyPreview: true } : {}), ...(wf ? { kubernetesWorkflowRoot: workflowRoot } : {}),
        ...(wf === 'confirm' && settings.acquireCredential === true ? { protectedResult: { source: 'pipe' as const, operation: 'token-create', flag: '--credential-fd', argumentIndex: 1 } } : {}),
        environment: { ...profile.environment, KUBERNETES_AXI_ACQUIRE_CREDENTIAL: String(Boolean(writable && settings.acquireCredential === true)), KUBERNETES_AXI_COLLECTION_DELETE: String(Boolean(writable && settings.collectionDelete === true)) },
        limits: { timeoutMs: kbInv.requirements.timeoutMs, systemCaBundle: { endpoint: c.origin, transport: 'kubectl', ...(c.tlsServerName ? { serverName: c.tlsServerName } : {}), hostModule: new URL('../dist/cli.js', pathToFileURL(executable)).href, ...(c.auth === 'certificate' ? { clientIdentity: { certificate: c.clientCertificate, privateKey: c.privateKey } } : {}) } } }
    },
  })
}
