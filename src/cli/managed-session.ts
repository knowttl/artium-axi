import { fstatSync, writeSync } from 'node:fs'
import { Socket } from 'node:net'
import { z } from 'zod'
import { loginResponseSchema, type LoginResponse } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'
import { SecretScanner } from '../server/runner/scan.js'

const sessionSchema = z.strictObject({ serverUrl: z.string().url(), accessToken: z.string().min(1), refreshToken: z.string().min(1).optional(), status: z.literal('authenticated').optional(), accessExpiresAt: z.number().int().optional(), familyExpiresAt: z.number().int().optional() })

export class ManagedSession {
  private refreshing?: Promise<void>; private readonly secrets: string[] = []; private readonly output = { stdout: '', stderr: '' }
  private constructor(private readonly channel: Socket, private session?: z.infer<typeof sessionSchema>) { if (session) this.protect(session.accessToken, ...(session.refreshToken ? [session.refreshToken] : [])) }
  static async read(signIn = false): Promise<ManagedSession> {
    try {
      for (const fd of signIn ? [4] : [3, 4]) { const st = fstatSync(fd); if (!st.isFIFO() && !st.isSocket()) throw new Error() }
      writeSync(4, Buffer.alloc(0)); let session: z.infer<typeof sessionSchema> | undefined
      if (!signIn) {
        const input = new Socket({ fd: 3, readable: true, writable: false }), chunks: Buffer[] = []; let bytes = 0
        for await (const c of input) { if ((bytes += c.length) > 65536) { input.destroy(); throw new Error() }; chunks.push(c) }
        session = sessionSchema.parse(JSON.parse(Buffer.concat(chunks).toString('utf8')))
      }
      const ch = new Socket({ fd: 4, readable: false, writable: true }); ch.on('error', () => {}); return new ManagedSession(ch, session)
    } catch { throw new ArtiumError('INVALID_INPUT', 'Managed session input or private descriptors are invalid.', signIn ? 'Supply a writable private pipe on fd 4 for the new session.' : 'Supply session JSON on inherited pipe fd 3 and a writable private pipe on fd 4; close fd 3 after sending JSON.') }
  }
  checkServer(serverUrl: string) { if (this.session && this.session.serverUrl.replace(/\/$/, '') !== serverUrl) throw new ArtiumError('SESSION_SERVER_MISMATCH') }
  async once<T>(request: (token: string) => Promise<T>): Promise<T> { if (!this.session) throw new ArtiumError('TOKEN_INVALID'); return request(this.session.accessToken) }
  async authenticated(request: (token: string) => Promise<unknown>, refresh: (token: string) => Promise<unknown>) {
    if (!this.session) throw new ArtiumError('TOKEN_INVALID'); const s = this.session
    try { return await request(s.accessToken) } catch (e) { if (!(e instanceof ArtiumError) || e.code !== 'TOKEN_EXPIRED' || e.recovery || !this.session.refreshToken) throw e }
    if (!this.refreshing && this.session.accessToken === s.accessToken) {
      this.refreshing = (async () => {
        const p = loginResponseSchema.safeParse(await refresh(s.refreshToken!)); if (!p.success || p.data.status !== 'authenticated' || !p.data.accessToken || !p.data.refreshToken) throw new ArtiumError('INVALID_RESPONSE')
        await this.emit(s.serverUrl, p.data); this.session = { serverUrl: s.serverUrl, ...p.data }
      })().finally(() => { this.refreshing = undefined })
    }
    await this.refreshing; return request(this.session.accessToken)
  }
  protect(...secrets: string[]) { this.secrets.push(...secrets.filter(Boolean)) }
  async emit(serverUrl: string, session: LoginResponse) {
    if (session.status === 'authenticated') this.protect(session.accessToken, session.refreshToken); else this.protect(session.passwordChangeToken)
    try { await new Promise<void>((r, j) => { this.channel.write(`${JSON.stringify({ serverUrl, ...session })}\n`, e => e ? j(e) : r()) }) }
    catch { throw new ArtiumError('INVALID_INPUT', 'Managed session could not be returned.', 'Recover the session through the caller; do not reuse a consumed refresh token.') }
  }
  write(stream: 'stdout' | 'stderr', text: string) { this.output[stream] += text }
  notice(text: string, stream: 'stdout' | 'stderr' = 'stdout') { if (new SecretScanner(this.secrets).scan(stream, Buffer.from(text))) throw new ArtiumError('SECRET_IN_OUTPUT'); process[stream].write(text) }
  flush() {
    this.channel.destroy(); const scanner = new SecretScanner(this.secrets)
    if (scanner.scan('stdout', Buffer.from(this.output.stdout)) || scanner.scan('stderr', Buffer.from(this.output.stderr))) throw new ArtiumError('SECRET_IN_OUTPUT')
    process.stdout.write(this.output.stdout); process.stderr.write(this.output.stderr)
  }
}
