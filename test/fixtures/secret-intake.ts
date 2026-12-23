import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type Database from 'better-sqlite3'
import { createAppShell } from '../../src/server/app.js'
import { Audit } from '../../src/server/audit/audit.js'
import { issueLoginTokens, issueRecentAuthTicket } from '../../src/server/auth/tokens.js'
import { SharedIdentityResolver } from '../../src/server/policy/identity-resolver.js'
import { Runner } from '../../src/server/runner/runner.js'
import { createCredentialStore, openStore } from '../../src/server/store/db.js'
import { EnvironmentKeyProvider } from '../../src/server/store/key-provider.js'
import { ProviderCredentials } from '../../src/server/store/provider-credentials.js'
import { SshHosts } from '../../src/server/store/ssh-hosts.js'
import { seedToolUser } from './tokens.js'

export const adminId = 'synthetic-development-user'
export const adminPassword = 'CANARY-local-password'
export const otherAdminId = '00000000-0000-4000-8000-000000000501'

export type IntakeServer = Awaited<ReturnType<typeof createIntakeServer>>

export async function createIntakeServer(options: { ssoFetch?: Parameters<typeof createAppShell>[0]['ssoFetch'], environment?: NodeJS.ProcessEnv } = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'artium-intake-'))
  const key = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 41).toString('base64') })
  const databasePath = join(directory, 'artium.db')
  const db: Database.Database = openStore(databasePath, key)
  await seedToolUser(db)
  db.exec(`
    UPDATE users SET administrator = 1, break_glass = 1 WHERE id = '${adminId}';
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change, updated_at, updated_by)
      SELECT '${otherAdminId}', 'other-admin', 'Other Admin', password_hash, 1, 0, 0, '${adminId}' FROM users WHERE id = '${adminId}';
  `)
  const store = createCredentialStore(db, key)
  const providerCredentials = new ProviderCredentials(db, key)
  const sshHosts = new SshHosts(db, key)
  const runner = await Runner.create(join(directory, 'calls'))
  const start = async () => {
    const shell = createAppShell({
      db, runner, audit: new Audit(db), adapters: [], credentialStore: store, providerCredentials, sshHosts,
      resolver: new SharedIdentityResolver(store, db), environment: options.environment ?? {}, ssoFetch: options.ssoFetch,
    })
    await shell.app.ready()
    return shell.app
  }
  const server = {
    directory, databasePath, db, store, providerCredentials, sshHosts,
    app: await start(),
    async restart() { await server.app.close(); server.app = await start() },
    async close() { await server.app.close(); db.close(); rmSync(directory, { recursive: true, force: true }) },
  }
  return server
}

export function cliHeaders(server: IntakeServer, userId = adminId) {
  const login = issueLoginTokens(server.db, userId)
  if (login.status !== 'authenticated') throw new Error('expected authenticated')
  return { authorization: `Bearer ${login.accessToken}`, 'x-artium-reauth-ticket': issueRecentAuthTicket(server.db, login.accessToken).ticket }
}

type Response = Awaited<ReturnType<IntakeServer['app']['inject']>>

export class Browser {
  readonly cookies = new Map<string, string>()
  constructor(private readonly server: IntakeServer, readonly address = '198.51.100.7') {}

  private headers(extra: Record<string, string> = {}) {
    return { host: 'localhost', cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '), ...extra }
  }
  private keep(response: Response): Response {
    for (const raw of [response.headers['set-cookie'] ?? []].flat()) {
      const [name, ...value] = String(raw).split(';')[0]!.split('=')
      if (value.join('=')) this.cookies.set(name!, value.join('='))
      else this.cookies.delete(name!)
    }
    return response
  }
  async get(url: string, extra?: Record<string, string>) {
    return this.keep(await this.server.app.inject({ url, headers: this.headers(extra), remoteAddress: this.address }))
  }
  async post(url: string, fields: Record<string, string>, extra: Record<string, string> = {}) {
    return this.keep(await this.server.app.inject({
      method: 'POST', url, remoteAddress: this.address,
      headers: this.headers({ origin: 'http://localhost', 'content-type': 'application/x-www-form-urlencoded', ...extra }),
      payload: new URLSearchParams(fields).toString(),
    }))
  }
  async signIn(username = 'synthetic-user', password = adminPassword) {
    const page = await this.get('/login')
    const response = await this.post('/login', { _csrf: csrfOf(page), username, password })
    if (response.statusCode !== 303) throw new Error(`sign-in failed: ${response.statusCode}`)
    return this
  }
  async submit(code: string, secrets: Record<string, string>) {
    const page = await this.get(`/admin/secret-intake?code=${code}`)
    return this.confirmAccess(code, await this.post('/admin/secret-intake', { _csrf: csrfOf(page), code, ...Object.fromEntries(Object.entries(secrets).map(([k, v]) => [`secret.${k}`, v])) }))
  }
  /** Confirms the access preview when a submit stopped to show it, as an administrator who read it does. */
  async confirmAccess(code: string, response: Response) {
    const fingerprint = accessFingerprintOf(response)
    return fingerprint ? this.post('/admin/secret-intake', { _csrf: csrfOf(response), code, accessFingerprint: fingerprint }) : response
  }
}

export const accessFingerprintOf = (response: { body: string }) => /name="accessFingerprint" value="([^"]+)"/.exec(response.body)?.[1]

export function csrfOf(response: { body: string, statusCode: number }): string {
  const match = /name="_csrf" value="([^"]+)"/.exec(response.body)
  if (!match) throw new Error(`no CSRF token in ${response.statusCode} response`)
  return match[1]!
}

export async function startIntake(server: IntakeServer, headers: Record<string, string>, payload: Record<string, unknown>) {
  const response = await server.app.inject({ method: 'POST', url: '/v1/admin/secret-intake', headers, payload, remoteAddress: '192.0.2.44' })
  if (response.statusCode !== 200) throw new Error(`intake create failed: ${response.body}`)
  return response.json() as { intakeToken: string, userCode: string, verificationUri: string, expiresAt: number, intervalMs: number }
}

export async function pollIntake(server: IntakeServer, headers: Record<string, string>, intakeToken: string) {
  return server.app.inject({ method: 'POST', url: '/v1/admin/secret-intake/poll', headers, payload: { intakeToken } })
}

export function falconCreate(server: IntakeServer, name = 'prod') {
  const revision = (server.db.prepare("SELECT revision FROM tools WHERE name = 'falcon-axi'").get() as { revision: number }).revision
  return { target: { kind: 'tool-instance-create', tool: 'falcon-axi', name }, nonSecretFields: { clientId: 'synthetic-client', region: 'us-1' }, expectedToolRevision: revision }
}

export function auditRows(server: IntakeServer) {
  return server.db.prepare('SELECT event, action, user_id, outcome, target_id, arguments, client_address FROM audit ORDER BY id').all() as
    { event: string, action: string | null, user_id: string | null, outcome: string, target_id: string | null, arguments: string | null, client_address: string | null }[]
}
