import { randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, open, readFile, readdir, rm, stat } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { decode } from '@toon-format/toon'
import ldapInventory from '../../../tools/inventories/ldap-axi.json' with { type: 'json' }
import type { ToolName } from '../store/credential-store.js'
import type { PreparedCall } from './types.js'

export type RunAction = 'read' | 'write' | 'unknown'
interface RunJournal { environment: Record<string, string>; action(succeeded: boolean, stdout?: string): Promise<RunAction>; auditId?(): Promise<string> }
const journalVars = ['AZ_AXI_WRITE_LOG', 'MG_AXI_WRITE_LOG', 'VECTRA_AXI_WRITE_LOG', 'FALCON_AXI_WRITE_LOG']
const classifiedOnly = new Set<ToolName>(['gitea-axi', 'kubernetes-axi', 'unifi-axi', 'proxmox-axi', 'technitium-axi', 'ha-axi', 'ado-axi', 'awx-axi', 'gh-axi'])
const hostClassified = new Set<ToolName>(['ado-axi', 'awx-axi', 'gh-axi']), readOnlyTools = new Set<ToolName>(['ssh-axi', 'shodan-axi']), intentLogTools = new Set<ToolName>(['tenable-axi', 'hybrid-axi', 'checkpoint-axi'])

export async function prepareRunJournal(environment: Record<string, string>, tool: ToolName, effect?: 'read' | 'write', write?: PreparedCall['write'], passthrough = false): Promise<RunJournal> {
  if (classifiedOnly.has(tool)) { if (!effect) throw new TypeError(hostClassified.has(tool) ? 'Missing host-classified effect' : 'Missing classified native effect'); return { environment, action: async ok => effect === 'read' ? 'read' : ok && !passthrough ? 'write' : 'unknown' } }
  if (readOnlyTools.has(tool)) { if (effect !== 'read') throw new TypeError('Missing read-only admission contract'); return { environment, action: async () => 'read' } }
  if (tool === 'beyondtrust-axi') {
    const path = environment.BEYONDTRUST_AXI_WRITE_LOG; if (!path || !effect) throw new TypeError('Missing native write journal contract')
    if (effect === 'read') return { environment, action: async ok => ok ? 'read' : 'unknown' }
    if (!write) throw new TypeError('Missing host write contract')
    const root = `${path}.runs`, firstCreated = await mkdir(root, { recursive: true, mode: 0o700 }), dir = await mkdtemp(join(root, 'run-')), auditId = randomUUID()
    const file = await open(join(dir, 'intent.json'), 'wx', 0o600)
    try { await file.writeFile(JSON.stringify({ auditId, operation: write.operation, state: 'intent', time: new Date().toISOString() })); await file.sync() } finally { await file.close() }
    for (let cur = dir, last = firstCreated ? dirname(firstCreated) : root;; cur = dirname(cur)) { const h = await open(cur, 'r'); try { await h.sync() } finally { await h.close() } if (cur === last) break }
    const nativeDir = join(dir, 'beyondtrust-axi', 'writes')
    const nativeIntent = async (): Promise<string | undefined> => {
      try { const names = (await readdir(nativeDir)).filter(n => /^[a-f0-9-]{36}\.json$/.test(n)); if (names.length !== 1) return; const i = JSON.parse(await readFile(join(nativeDir, names[0]), 'utf8')); if (i.state === 'intent' && names[0] === `${i.auditId}.json`) return i.auditId } catch { return }
    }
    return { environment: { ...environment, BEYONDTRUST_AXI_WRITE_LOG: join(dir, 'writes.log') }, auditId: async () => await nativeIntent() ?? auditId, action: async () => await nativeIntent() ? 'write' : 'unknown' }
  }
  if (intentLogTools.has(tool)) {
    const path = environment[`${tool.toUpperCase().replaceAll('-', '_')}_WRITE_LOG`]; if (!path || !effect) throw new TypeError('Missing native write journal contract')
    return { environment, async action(ok, stdout) {
      if (effect === 'read') return ok ? 'read' : 'unknown'
      try { const out = decode(stdout ?? '') as { auditId?: string, error?: { auditId?: string } }, aid = out?.auditId ?? out?.error?.auditId; if (!aid) return 'unknown'; const c = await readFile(path, 'utf8'); return c.endsWith('\n') && c.trim().split('\n').map(l => JSON.parse(l)).some(r => r.auditId === aid && r.kind === 'intent') ? 'write' : 'unknown' } catch { return 'unknown' }
    } }
  }
  const variable = journalVars.find(n => environment[n])
  if (tool === 'falcon-axi' && effect === 'read' && variable === 'FALCON_AXI_WRITE_LOG') return { environment, action: async () => 'read' }
  if (!variable) { if (tool === 'ldap-axi' && ldapInventory.adapterBoundary.nativeWrites === 'read-only upstream design') return { environment, action: async () => 'read' }; throw new TypeError('Missing native write journal contract') }
  const root = `${environment[variable]}.runs`; await mkdir(root, { recursive: true, mode: 0o700 }); const path = join(await mkdtemp(join(root, 'run-')), 'writes.log')
  return { environment: { ...environment, [variable]: path }, async action(ok) {
    const absent = ok && !((tool === 'falcon-axi' && variable === 'FALCON_AXI_WRITE_LOG' || passthrough) && effect === 'write') ? 'read' : 'unknown'
    try { const c = await readFile(path, 'utf8'); if (!c.trim()) return absent; return c.endsWith('\n') && c.trim().split('\n').map(l => JSON.parse(l)).every(r => r && typeof r === 'object' && !Array.isArray(r)) ? 'write' : 'unknown' }
    catch (e) { return (e as NodeJS.ErrnoException).code === 'ENOENT' ? absent : 'unknown' }
  } }
}

const validIso = (v: unknown) => typeof v === 'string' && Number.isFinite(Date.parse(v))
const validIntent = (r: Record<string, unknown>) => validIso(r.time) && ['intent', 'outcome'].includes(String(r.kind)) && typeof r.intentKey === 'string' && /^[a-f0-9]{64}$/.test(r.intentKey)
const validRecordForTool: Record<'az-axi' | 'mg-axi' | 'vectra-axi' | 'falcon-axi', (r: Record<string, unknown>) => boolean> = {
  'az-axi': r => validIso(r.time) && ['profile', 'identity', 'class', 'method', 'url', 'outcome'].every(f => typeof r[f] === 'string') && Number.isInteger(r.httpStatus),
  'falcon-axi': r => validIso(r.timestamp) && typeof r.run === 'string' && ['intent', 'init', 'execute', 'outcome'].includes(String(r.phase)),
  'mg-axi': validIntent, 'vectra-axi': validIntent,
}

export async function retainRunJournals(writeLog: string, tool: 'az-axi' | 'mg-axi' | 'vectra-axi' | 'falcon-axi' | 'beyondtrust-axi', now = Date.now()): Promise<void> {
  const root = `${writeLog}.runs`; let entries
  try { entries = await readdir(root, { withFileTypes: true }) } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return; throw e }
  let failure: unknown
  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.startsWith('run-')) continue
    const path = join(root, entry.name)
    try {
      if ((await stat(path)).mtimeMs >= now - 90 * 24 * 60 * 60 * 1000) continue
      if (tool === 'beyondtrust-axi') {
        const host = JSON.parse(await readFile(join(path, 'intent.json'), 'utf8'))
        if (host?.state !== 'intent' || typeof host.auditId !== 'string' || typeof host.operation !== 'string' || !validIso(host.time)) throw new Error('Invalid native write journal')
        let names: string[] = []; try { names = await readdir(join(path, 'beyondtrust-axi', 'writes')) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
        for (const n of names) { const i = JSON.parse(await readFile(join(path, 'beyondtrust-axi', 'writes', n), 'utf8')); if (!/^[a-f0-9-]{36}\.json$/.test(n) || n !== `${i?.auditId}.json` || i.state !== 'intent' || typeof i.operation !== 'string' || !validIso(i.time)) throw new Error('Invalid native write journal') }
      } else {
        let content = ''; try { content = await readFile(join(path, 'writes.log'), 'utf8') } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
        if (content && !content.endsWith('\n')) throw new Error('Incomplete native write journal')
        const check = validRecordForTool[tool]
        for (const line of content.split('\n').filter(Boolean)) { const r = JSON.parse(line); if (!r || typeof r !== 'object' || Array.isArray(r) || !check(r)) throw new Error('Invalid native write journal') }
      }
      await rm(path, { recursive: true })
    } catch (e) { failure ??= e }
  }
  if (failure) throw failure
}
