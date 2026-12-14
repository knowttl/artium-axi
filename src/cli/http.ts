import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import type { Duplex } from 'node:stream'
import type { TLSSocket } from 'node:tls'
import type { IncomingMessage } from 'node:http'
import { ArtiumError, errors, type ErrorCode } from '../shared/errors.js'
import { cliVersion } from '../shared/version.js'
import { SessionStore, sessionPath, readClientConfig, parseLoginResponse, type StoredSession } from './session.js'
import type { ManagedSession } from './managed-session.js'

export const httpClientRequest = (protocol: string) => process.getBuiltinModule(protocol === 'https:' ? 'node:https' : 'node:http').request
export const tlsRootCertificates = () => process.getBuiltinModule('node:tls').rootCertificates
export function openWebSocketUpgrade(url: URL, token: string, caFile: string | undefined, signal: AbortSignal, verify?: (reply: IncomingMessage) => void): Promise<{ socket: Duplex, head: Buffer }> {
  const key = randomBytes(16).toString('base64'), expected = createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
  return new Promise((res, rej) => {
    const req = httpClientRequest(url.protocol)(url, { signal, rejectUnauthorized: true, ca: caFile ? [...tlsRootCertificates(), readFileSync(caFile, 'utf8')] : undefined, headers: { authorization: `Bearer ${token}`, connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': key, 'x-artium-cli-version': cliVersion } })
    const timer = setTimeout(() => req.destroy(new ArtiumError('SERVER_UNAVAILABLE')), 10000)
    req.once('upgrade', (r, socket, head) => {
      clearTimeout(timer)
      if (r.statusCode !== 101 || r.headers['sec-websocket-accept'] !== expected) { socket.destroy(); rej(new ArtiumError('INVALID_RESPONSE')); return }
      try { verify?.(r) } catch (e) { socket.destroy(); rej(e); return }
      res({ socket, head })
    })
    req.once('response', r => { clearTimeout(timer); r.resume(); rej(new ArtiumError('TOOL_NOT_GRANTED')) })
    req.once('error', () => { clearTimeout(timer); rej(new ArtiumError('SERVER_UNAVAILABLE')) }).end()
  })
}
const ACCESS_EXPIRY_SKEW_MS = 30_000, CERT_ERRORS = new Set(['CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'ERR_TLS_CERT_ALTNAME_INVALID'])
export const DEFAULT_REQUEST_DEADLINE_MS = 90_000

function parseErrorBody(body: unknown): { code: ErrorCode, message: string, next: string, requestId: string, recovery?: unknown } | undefined {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return undefined
  const e = (body as Record<string, unknown>).error as Record<string, unknown> | undefined
  if (!e || typeof e !== 'object' || Array.isArray(e) || typeof e.code !== 'string' || !Object.hasOwn(errors, e.code) || typeof e.message !== 'string' || typeof e.next !== 'string' || typeof e.requestId !== 'string') return undefined
  return { code: e.code as ErrorCode, message: e.message, next: e.next, requestId: e.requestId, ...(e.recovery !== undefined ? { recovery: e.recovery } : {}) }
}

export class Client {
  private readonly cancellation = new AbortController(); private cachedCa?: string[]; private agent?: { destroy(): void }; private readonly storedSessions?: SessionStore
  readonly serverUrl: string; readonly serverUrlSource: 'ARTIUM_AXI_URL' | 'config.json'; readonly caFile?: string
  certificateVerified = false; requestId?: string
  cancel() { this.cancellation.abort(); this.agent?.destroy() }
  destroy() { this.agent?.destroy() }
  get executionReceiptDirectory(): string { return dirname(sessionPath(process.platform, this.environment)) }
  get sessions(): SessionStore { if (!this.storedSessions) throw new ArtiumError('INVALID_INPUT', 'Session-file operations are unavailable in managed mode.'); return this.storedSessions }
  constructor(private readonly environment = process.env, private readonly managed?: ManagedSession, private readonly requestDeadlineMs = DEFAULT_REQUEST_DEADLINE_MS) {
    try {
      const cfg = !managed && (environment.ARTIUM_AXI_URL === undefined || environment.ARTIUM_AXI_CA_FILE === undefined) ? readClientConfig(environment) : undefined
      this.serverUrlSource = environment.ARTIUM_AXI_URL === undefined ? 'config.json' : 'ARTIUM_AXI_URL'
      const caFile = environment.ARTIUM_AXI_CA_FILE ?? cfg?.caFile; this.caFile = caFile ? resolve(caFile) : undefined
      const url = new URL(environment.ARTIUM_AXI_URL ?? cfg?.serverUrl ?? '')
      if (url.username || url.password || url.href.includes('?') || url.href.includes('#') || (url.protocol !== 'https:' && !(url.protocol === 'http:' && environment.ARTIUM_AXI_TEST_HTTP === '1' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)))) throw new Error()
      this.serverUrl = url.href.replace(/\/$/, '')
      if (!managed) this.storedSessions = new SessionStore(this.serverUrl, sessionPath(process.platform, environment))
    } catch (e) { if (e instanceof ArtiumError) throw e; throw new ArtiumError('CLIENT_CONFIG_INVALID') }
    managed?.checkServer(this.serverUrl)
  }
  private resolveCa(): string[] | undefined { if (!this.caFile) return undefined; try { return this.cachedCa ??= [...tlsRootCertificates(), readFileSync(this.caFile, 'utf8')] } catch { throw new ArtiumError('CLIENT_CONFIG_INVALID') } }
  private resolveAgent(protocol: string, ca?: string[]) { return this.agent ??= new (process.getBuiltinModule(protocol === 'https:' ? 'node:https' : 'node:http')).Agent({ keepAlive: true, keepAliveMsecs: 1000, maxSockets: 6, ...(ca ? { ca, rejectUnauthorized: true } : {}) }) }

  async request(path: string, method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', input: undefined, token: undefined, bytes: true): Promise<Buffer>
  async request(path: string, method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', input?: unknown, token?: string, bytes?: false, headers?: Record<string, string>, deadlineMs?: number): Promise<unknown>
  async request(path: string, method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', input?: unknown, token?: string, bytes = false, headers: Record<string, string> = {}, deadlineMs = this.requestDeadlineMs): Promise<unknown> {
    this.requestId = undefined; this.certificateVerified = false
    const ca = this.resolveCa(), body = input === undefined ? undefined : Buffer.isBuffer(input) ? input : JSON.stringify(input)
    const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), deadlineMs), url = new URL(`${this.serverUrl}${path}`), agent = this.resolveAgent(url.protocol, ca)
    const result = await new Promise<{ status: number, body: unknown, serverVersion?: string }>((res, rej) => {
      const req = httpClientRequest(url.protocol)(url, { method, ca, agent: agent as never, rejectUnauthorized: true, signal: AbortSignal.any([ctl.signal, this.cancellation.signal]), headers: { ...headers, 'x-artium-cli-version': cliVersion, ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body !== undefined ? { 'content-type': Buffer.isBuffer(body) ? 'application/octet-stream' : 'application/json', 'content-length': Buffer.byteLength(body) } : {}) } }, response => {
        const rid = response.headers['x-artium-request-id']; if (typeof rid === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(rid)) this.requestId = rid
        if (response.statusCode! >= 300 && response.statusCode! < 400) { response.destroy(); rej(new ArtiumError('INVALID_RESPONSE', 'Authenticated redirects are refused.')); return }
        const chunks: Buffer[] = []
        response.on('data', c => chunks.push(c)).on('error', () => rej(new ArtiumError('SERVER_UNAVAILABLE'))).on('end', () => { try { res({ status: response.statusCode!, body: bytes ? Buffer.concat(chunks) : response.statusCode === 204 ? undefined : JSON.parse(Buffer.concat(chunks).toString('utf8')), serverVersion: typeof response.headers['x-artium-cli-version'] === 'string' ? response.headers['x-artium-cli-version'] : undefined }) } catch { rej(new ArtiumError('INVALID_RESPONSE')) } })
      })
      if (url.protocol === 'https:') req.on('socket', s => { const ts = s as TLSSocket; this.certificateVerified = ts.authorized; if (!ts.authorized) ts.once('secureConnect', () => { this.certificateVerified = ts.authorized }) })
      req.on('error', e => rej(new ArtiumError(CERT_ERRORS.has((e as NodeJS.ErrnoException).code ?? '') ? 'CERTIFICATE_INVALID' : 'SERVER_UNAVAILABLE'))).end(body)
    }).finally(() => clearTimeout(timer))
    const failure = parseErrorBody(result.body)
    if (failure) throw Object.assign(new ArtiumError(failure.code, failure.message, failure.next, failure.requestId), { recovery: failure.recovery })
    if (result.status !== 200 && result.status !== 201 && result.status !== 204) throw new ArtiumError('INVALID_RESPONSE')
    if ((path === '/v1/auth/login' || path === '/v1/auth/device') && result.serverVersion && result.serverVersion !== cliVersion) {
      const v = result.serverVersion.replace(/[\x00-\x1f\x7f]/g, ''), w = `warning: CLI ${cliVersion} differs from server ${v}; run artium-axi update, or run npm install -g @knowttl/artium-axi@${v}.\n`
      this.managed ? this.managed.write('stderr', w) : process.stderr.write(w)
    }
    return result.body
  }

  async authenticated(path: string, method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', input?: unknown, previous?: StoredSession, headers?: Record<string, string>): Promise<unknown> {
    if (this.managed) return this.managed.authenticated(t => this.request(path, method, input, t, false, headers), rt => this.request('/v1/auth/refresh', 'POST', { refreshToken: rt }))
    const session = await this.freshSession(previous); let result: unknown
    try { result = await this.request(path, method, input, session.accessToken, false, headers) }
    catch (e) { if (!(e instanceof ArtiumError) || e.code !== 'TOKEN_EXPIRED' || e.recovery) throw e; result = await this.request(path, method, input, (await this.sessions.locked(() => this.refresh(session), this.cancellation.signal)).accessToken, false, headers) }
    if (previous) this.reload(previous)
    return result
  }
  async freshSession(previous?: StoredSession) {
    let s = previous ? this.reload(previous) : this.sessions.read()
    if (!s) throw new ArtiumError('TOKEN_INVALID', undefined, 'Run artium-axi login --username <username> --password-stdin.')
    if (s.status === 'password-change-required') throw new ArtiumError('PASSWORD_CHANGE_REQUIRED')
    if (s.accessExpiresAt <= Date.now() + ACCESS_EXPIRY_SKEW_MS) { const exp = s; s = await this.sessions.locked(() => this.refresh(exp), this.cancellation.signal) }
    return s
  }
  async ensureFreshSession(): Promise<void> { if (this.managed) await this.authenticated('/v1/me', 'GET'); else await this.freshSession() }
  async transferSession<T>(work: (token: string) => Promise<T>): Promise<T> {
    if (this.managed) return this.managed.once(work)
    const s = this.sessions.read(); if (!s) throw new ArtiumError('TOKEN_INVALID'); if (s.status !== 'authenticated') throw new ArtiumError('PASSWORD_CHANGE_REQUIRED'); return work(s.accessToken)
  }

  async artifact(path: string, input: unknown, token: string, ticket: string, expiresAt: number, consume: (res: IncomingMessage, signal: AbortSignal) => Promise<void>, method: 'POST' | 'GET' = 'POST'): Promise<void> {
    const ca = this.resolveCa(), url = new URL(`${this.serverUrl}${path}`), agent = this.resolveAgent(url.protocol, ca), ctl = new AbortController(), signal = AbortSignal.any([ctl.signal, this.cancellation.signal])
    const timer = setTimeout(() => ctl.abort(), Math.max(0, expiresAt - Date.now()))
    try {
      await new Promise<void>((res, rej) => {
        let incoming: IncomingMessage | undefined
        const req = httpClientRequest(url.protocol)(url, { method, ca, agent: agent as never, rejectUnauthorized: true, signal, headers: { authorization: `Bearer ${token}`, 'x-artium-cli-version': cliVersion, ...(ticket ? { 'x-artium-reauth-ticket': ticket } : {}), 'accept-encoding': 'identity', 'content-type': 'application/json' } }, response => {
          incoming = response
          void (async () => {
            if (response.statusCode !== 200) {
              const chunks: Buffer[] = []; let size = 0; for await (const c of response) { if ((size += c.length) > 65536) throw new ArtiumError('INVALID_RESPONSE'); chunks.push(c) }
              const f = parseErrorBody(JSON.parse(Buffer.concat(chunks).toString('utf8')))
              throw f ? Object.assign(new ArtiumError(f.code, f.message, f.next), { recovery: f.recovery }) : new ArtiumError('INVALID_RESPONSE')
            }
            await consume(response, signal)
          })().then(res, rej).finally(() => response.destroy())
        })
        req.on('error', () => { const e = new ArtiumError('SERVER_UNAVAILABLE'); incoming ? incoming.destroy(e) : rej(e) }).end(method === 'POST' ? JSON.stringify(input) : undefined)
      })
    } finally { clearTimeout(timer) }
  }
  private async refresh(previous: Extract<StoredSession, { status: 'authenticated' }>) {
    const cur = this.reload(previous); if (cur.status !== 'authenticated') throw new ArtiumError('TOKEN_INVALID'); if (cur.accessToken !== previous.accessToken) return cur
    const res = parseLoginResponse(await this.request('/v1/auth/refresh', 'POST', { refreshToken: cur.refreshToken })); if (!res || res.status !== 'authenticated') throw new ArtiumError('INVALID_RESPONSE')
    return this.sessions.write(res, previous.loginGeneration, previous.delegated) as Extract<StoredSession, { status: 'authenticated' }>
  }
  private reload(previous: StoredSession) { const cur = this.sessions.read(); if (!cur || cur.loginGeneration !== previous.loginGeneration) throw new ArtiumError('SESSION_CHANGED'); return cur }
  async changePassword(readPasswords: (s: StoredSession) => Promise<{ newPassword: string, currentPassword?: string }>) {
    const prev = this.sessions.read(); if (!prev) throw new ArtiumError('TOKEN_INVALID'); const input = await readPasswords(prev)
    await this.sessions.locked(async () => {
      const s = this.reload(prev), tok = s.status === 'authenticated' ? s.accessToken : s.passwordChangeToken
      try { await this.request('/v1/auth/password', 'POST', input, tok) }
      catch (e) { if (s.status !== 'authenticated' || !(e instanceof ArtiumError) || e.code !== 'TOKEN_EXPIRED') throw e; await this.request('/v1/auth/password', 'POST', input, (await this.refresh(s)).accessToken) }
      this.sessions.remove()
    }, this.cancellation.signal)
  }
}
