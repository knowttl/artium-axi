import { fstatSync, writeSync } from 'node:fs'
import { Socket } from 'node:net'
import type { Readable, Writable } from 'node:stream'
import { z } from 'zod'
import { loginResponseSchema } from '../shared/api.js'
import type { LoginResponse } from '../shared/api.js'
import { ArtiumError } from '../shared/errors.js'
import { SecretScanner } from '../server/runner/scan.js'

export interface ManagedSessionChannels {
  input?: Readable
  output: Writable
}

const sessionSchema = z.strictObject({
  serverUrl: z.string().url(), accessToken: z.string().min(1), refreshToken: z.string().min(1).optional(),
  status: z.literal('authenticated').optional(), accessExpiresAt: z.number().int().optional(), familyExpiresAt: z.number().int().optional(),
})

export class ManagedSession {
  private refreshing?: Promise<void>
  private readonly secrets: string[] = []
  private readonly output = { stdout: '', stderr: '' }
  private constructor(private readonly channel: Writable, private session?: z.infer<typeof sessionSchema>) {
    if (session) this.protect(session.accessToken, ...(session.refreshToken ? [session.refreshToken] : []))
  }

  static async read(signIn = false, channels?: ManagedSessionChannels): Promise<ManagedSession> {
    try {
      let input: Readable | undefined
      let channel: Writable
      if (channels) {
        if (!channels.output || (!signIn && !channels.input)) throw new Error()
        input = channels.input
        channel = channels.output
      } else {
        for (const fd of signIn ? [4] : [3, 4]) {
          const stat = fstatSync(fd)
          if (!stat.isFIFO() && !stat.isSocket()) throw new Error()
        }
        writeSync(4, Buffer.alloc(0))
        if (!signIn) input = new Socket({ fd: 3, readable: true, writable: false })
        channel = new Socket({ fd: 4, readable: false, writable: true })
      }
      let session: z.infer<typeof sessionSchema> | undefined
      if (!signIn && input) {
        const chunks: Buffer[] = []
        let bytes = 0
        for await (const chunk of input) {
          const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
          bytes += buffer.length
          if (bytes > 64 * 1024) { input.destroy(); throw new Error() }
          chunks.push(buffer)
        }
        session = sessionSchema.parse(JSON.parse(Buffer.concat(chunks).toString('utf8')))
      }
      channel.on('error', () => {})
      return new ManagedSession(channel, session)
    } catch {
      throw new ArtiumError('INVALID_INPUT', 'Managed session input or private descriptors are invalid.',
        signIn ? 'Supply a writable private pipe on fd 4 for the new session.' :
          'Supply session JSON on inherited pipe fd 3 and a writable private pipe on fd 4; close fd 3 after sending JSON.')
    }
  }

  checkServer(serverUrl: string) {
    if (this.session && this.session.serverUrl.replace(/\/$/, '') !== serverUrl) throw new ArtiumError('SESSION_SERVER_MISMATCH')
  }

  async once<T>(request: (token: string) => Promise<T>): Promise<T> {
    if (!this.session) throw new ArtiumError('TOKEN_INVALID')
    return request(this.session.accessToken)
  }

  async authenticated(request: (token: string) => Promise<unknown>, refresh: (token: string) => Promise<unknown>) {
    if (!this.session) throw new ArtiumError('TOKEN_INVALID')
    const session = this.session
    try { return await request(session.accessToken) }
    catch (error) {
      if (!(error instanceof ArtiumError) || error.code !== 'TOKEN_EXPIRED' || error.recovery || !this.session.refreshToken) throw error
    }
    if (!this.refreshing && this.session.accessToken === session.accessToken) {
      this.refreshing = (async () => {
        const parsed = loginResponseSchema.safeParse(await refresh(session.refreshToken!))
        if (!parsed.success || parsed.data.status !== 'authenticated' || !parsed.data.accessToken || !parsed.data.refreshToken) {
          throw new ArtiumError('INVALID_RESPONSE')
        }
        await this.emit(session.serverUrl, parsed.data)
        this.session = { serverUrl: session.serverUrl, ...parsed.data }
      })().finally(() => { this.refreshing = undefined })
    }
    await this.refreshing
    return request(this.session.accessToken)
  }

  protect(...secrets: string[]) { this.secrets.push(...secrets.filter(secret => secret.length > 0)) }

  async emit(serverUrl: string, session: LoginResponse) {
    if (session.status === 'authenticated') this.protect(session.accessToken, session.refreshToken)
    else this.protect(session.passwordChangeToken)
    try {
      await new Promise<void>((resolve, reject) => {
        this.channel.write(`${JSON.stringify({ serverUrl, ...session })}\n`, error => error ? reject(error) : resolve())
      })
    } catch {
      throw new ArtiumError('INVALID_INPUT', 'Managed session could not be returned.',
        'Recover the session through the caller; do not reuse a consumed refresh token.')
    }
  }

  write(stream: 'stdout' | 'stderr', text: string) { this.output[stream] += text }

  // Identity approval and pre-execution notices must reach the caller before
  // the pending operation. Tool output retains the buffered flush contract.
  notice(text: string, stream: 'stdout' | 'stderr' = 'stdout') {
    if (new SecretScanner(this.secrets).scan(stream, Buffer.from(text))) throw new ArtiumError('SECRET_IN_OUTPUT')
    process[stream].write(text)
  }

  flush() {
    this.channel.destroy()
    const scanner = new SecretScanner(this.secrets)
    if (scanner.scan('stdout', Buffer.from(this.output.stdout)) || scanner.scan('stderr', Buffer.from(this.output.stderr))) {
      throw new ArtiumError('SECRET_IN_OUTPUT')
    }
    process.stdout.write(this.output.stdout)
    process.stderr.write(this.output.stderr)
  }
}
