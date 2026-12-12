import { createHash, randomUUID } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import type { IncomingMessage } from 'node:http'
import type { Duplex } from 'node:stream'
import type Database from 'better-sqlite3'
import type { FastifyRequest } from 'fastify'
import { ArtiumError } from '../shared/errors.js'
import { acceptsCliVersion } from '../shared/version.js'
import type { Audit } from './audit/audit.js'
import { registerReconciler, stmt, verifiedPrincipal, type PluginApp } from './shell.js'
import type { ToolName } from './store/credential-store.js'

export class SessionLeaseManager<T extends { id: string; timer?: NodeJS.Timeout }> {
  readonly entries = new Map<string, T>()
  private reconciler?: ReturnType<typeof registerReconciler>

  get size() { return this.entries.size }
  get = (id: string) => this.entries.get(id)
  values = () => this.entries.values()
  touch = () => this.reconciler?.touch()

  set(entry: T, ttlMs?: number, onExpire?: (entry: T) => void) {
    this.entries.set(entry.id, entry)
    if (ttlMs !== undefined && onExpire) {
      clearTimeout(entry.timer)
      entry.timer = setTimeout(() => onExpire(entry), Math.max(0, ttlMs)).unref()
    }
    this.reconciler?.touch()
  }

  delete(id: string) {
    const e = this.entries.get(id)
    if (e) { clearTimeout(e.timer); this.entries.delete(id) }
  }

  attach(app: PluginApp, reconcile: () => Promise<void>, onClose: () => Promise<void>, hasActive = () => this.entries.size > 0) {
    this.reconciler = registerReconciler(app, { hasActive, reconcile })
    app.addHook('preClose', async () => { this.reconciler?.unregister(); await onClose() })
    return this.reconciler
  }
}

export async function prepareXdgEnv(baseDir: string, files: readonly { name: string; content: string | Uint8Array }[], includeTmp = false, transform?: (name: string, content: string | Uint8Array) => string | Uint8Array) {
  const names: Record<string, string> = { HOME: 'home', XDG_CONFIG_HOME: 'config', XDG_STATE_HOME: 'state', XDG_DATA_HOME: 'data', XDG_CACHE_HOME: 'cache', XDG_RUNTIME_DIR: 'runtime', ...(includeTmp ? { TMPDIR: 'tmp' } : {}) }
  const dirs = Object.fromEntries(Object.entries(names).map(([k, leaf]) => [k, join(baseDir, leaf)]))
  await Promise.all(Object.values(dirs).map(p => mkdir(p, { recursive: true, mode: 0o700 })))
  for (const f of files) {
    const p = join(dirs.XDG_CONFIG_HOME, f.name)
    await mkdir(dirname(p), { recursive: true, mode: 0o700 })
    await writeFile(p, transform ? transform(f.name, f.content) : f.content, { mode: 0o600, flag: 'wx' })
  }
  return dirs
}

export function singleEnabledCandidate(db: Database.Database, tool: ToolName) {
  const rows = stmt(db, 'SELECT id, name FROM credentials WHERE tool = ? AND enabled = 1 LIMIT 2').all(tool) as { id: string; name: string }[]
  return rows.length === 1 ? { credentialId: rows[0]!.id, instance: rows[0]!.name } : {}
}

export function registerDenialHook(app: PluginApp, db: Database.Database, audit: Audit, opts: {
  prefixes: readonly string[]; tool: ToolName; fallbackCode?: string
  identityFor?: (req: FastifyRequest, userId: string | null, familyId: string | undefined) => { credentialId?: string; instance?: string }
}) {
  app.addHook('onError', async (request, _reply, error) => {
    const path = request.url.split('?')[0]!
    if (!opts.prefixes.some(p => path === p || path.startsWith(p + '/'))) return
    let userId: string | null = null, delegationId: string | undefined, familyId: string | undefined
    try { const p = verifiedPrincipal(db, request); userId = p.userId; delegationId = p.delegation?.id; familyId = p.familyId } catch {}
    const identity = opts.identityFor?.(request, userId, familyId) ?? {}
    audit.record({ ...identity, event: 'denial', userId, delegationId, tool: opts.tool, requestId: request.id,
      clientAddress: request.ip, outcome: (error instanceof ArtiumError ? error.code : (opts.fallbackCode ?? 'INTERNAL_ERROR')) as import('../shared/errors.js').ErrorCode })
  })
}

export function registerUpgradeRoute(app: PluginApp, db: Database.Database, audit: Audit, opts: {
  prefix: string; suffix: string; tool: ToolName; proxies: readonly string[]; rejectExtensions?: boolean
  identityFor?: (id: string | undefined, userId: string, familyId: string) => { credentialId?: string; instance?: string }
  handle: (req: IncomingMessage, socket: Duplex, head: Buffer, id: string, accept: string) => Promise<void>
}) {
  const pattern = new RegExp(`^${opts.prefix}/([a-f0-9-]{36})/${opts.suffix}$`)
  app.server.on('upgrade', (request, socket, head) => {
    const url = request.url ?? ''
    if (!url.startsWith(opts.prefix + '/')) return
    void (async () => {
      const match = pattern.exec(url), key = request.headers['sec-websocket-key'], version = request.headers['x-artium-cli-version']
      if (!match || request.method !== 'GET' || request.headers.upgrade?.toLowerCase() !== 'websocket'
        || request.headers['sec-websocket-version'] !== '13' || typeof key !== 'string'
        || !/^[A-Za-z0-9+/]{22}==$/.test(key) || Buffer.from(key, 'base64').length !== 16 || request.headers.origin
        || (opts.rejectExtensions && request.headers['sec-websocket-extensions'])) throw new ArtiumError('INVALID_INPUT')
      if (version !== undefined && (typeof version !== 'string' || !acceptsCliVersion(version))) throw new ArtiumError('CLI_OUTDATED')
      if (!opts.proxies.includes(request.socket.remoteAddress ?? '') && Object.keys(request.headers).some(n => n === 'forwarded' || n.startsWith('x-forwarded-'))) throw new ArtiumError('PROXY_HEADERS_UNTRUSTED')
      const accept = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
      await opts.handle(request, socket, head, match[1]!, accept)
    })().catch(error => {
      try {
        let userId: string | null = null, delegationId: string | undefined, identity: { credentialId?: string; instance?: string } = {}
        try {
          const p = verifiedPrincipal(db, request); userId = p.userId; delegationId = p.delegation?.id
          identity = opts.identityFor?.(pattern.exec(url)?.[1], p.userId, p.familyId) ?? {}
        } catch {}
        audit.record({ ...identity, event: 'denial', userId, delegationId, tool: opts.tool, requestId: randomUUID(),
          clientAddress: request.socket.remoteAddress ?? null, outcome: error instanceof ArtiumError ? error.code : 'INTERNAL_ERROR' })
        socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
      } catch { socket.destroy() }
    })
  })
}
