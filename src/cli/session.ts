import { chmodSync, existsSync, mkdirSync, openSync, closeSync, fchmodSync, readFileSync, renameSync, rmSync, statSync, fsyncSync, writeFileSync, watch } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, win32 } from 'node:path'
import { randomUUID } from 'node:crypto'
import type { LoginResponse } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'

export type StoredSession = LoginResponse & { loginGeneration: string, delegated?: boolean }
const UUID_RE = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$/i
export const isUuid = (v: unknown): v is string => typeof v === 'string' && UUID_RE.test(v)

export function parseLoginResponse(value: unknown): LoginResponse | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
  const o = value as Record<string, unknown>, n = Object.keys(o).length
  if (o.status === 'authenticated' && n === 5 && typeof o.accessToken === 'string' && typeof o.refreshToken === 'string' && Number.isSafeInteger(o.accessExpiresAt) && Number.isSafeInteger(o.familyExpiresAt)) return { status: 'authenticated', accessToken: o.accessToken, refreshToken: o.refreshToken, accessExpiresAt: o.accessExpiresAt as number, familyExpiresAt: o.familyExpiresAt as number }
  if (o.status === 'password-change-required' && n === 3 && typeof o.passwordChangeToken === 'string' && Number.isSafeInteger(o.passwordChangeExpiresAt)) return { status: 'password-change-required', passwordChangeToken: o.passwordChangeToken, passwordChangeExpiresAt: o.passwordChangeExpiresAt as number }
  return undefined
}
export function sessionPath(platform = process.platform, env = process.env, home = homedir()) {
  const base = platform === 'win32' ? env.APPDATA : env.XDG_CONFIG_HOME || join(home, '.config')
  if (!base) throw new ArtiumError('CLIENT_CONFIG_INVALID', undefined, 'Set APPDATA to your writable roaming configuration folder, then sign in again.')
  return (platform === 'win32' ? win32 : { join }).join(base, 'artium-axi', 'session.json')
}
export const clientConfigPath = (platform = process.platform, env = process.env, home = homedir()) => sessionPath(platform, env, home).replace(/session\.json$/, 'config.json')
export function readClientConfig(env = process.env): { serverUrl: string, caFile?: string } | undefined {
  try {
    const raw = JSON.parse(readFileSync(clientConfigPath(process.platform, env), 'utf8'))
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) || typeof raw.serverUrl !== 'string' || (raw.caFile !== undefined && typeof raw.caFile !== 'string')) throw new Error()
    return { serverUrl: raw.serverUrl, ...(raw.caFile !== undefined ? { caFile: raw.caFile } : {}) }
  } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined; if (e instanceof ArtiumError) throw e; throw new ArtiumError('CLIENT_CONFIG_INVALID') }
}
export function restrictWindowsAcl(path: string, directory: boolean) {
  const script = `$ErrorActionPreference='Stop'; $path=$env:ARTIUM_AXI_SESSION_ACL_PATH; $directory=$env:ARTIUM_AXI_SESSION_ACL_KIND -eq 'directory'; $acl=if ($directory) { [System.Security.AccessControl.DirectorySecurity]::new() } else { [System.Security.AccessControl.FileSecurity]::new() }; $acl.SetAccessRuleProtection($true,$false); $user=[System.Security.Principal.WindowsIdentity]::GetCurrent().User; $inherit=if ($directory) { [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' } else { [System.Security.AccessControl.InheritanceFlags]::None }; foreach ($sid in @($user,[System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) { $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow')) }; $item=if ($directory) { [System.IO.DirectoryInfo]::new($path) } else { [System.IO.FileInfo]::new($path) }; $item.SetAccessControl($acl)`
  process.getBuiltinModule('node:child_process').execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { stdio: 'ignore', env: { ...process.env, ARTIUM_AXI_SESSION_ACL_PATH: path, ARTIUM_AXI_SESSION_ACL_KIND: directory ? 'directory' : 'file' } })
}
export function readStoredSession(file = sessionPath(), platform = process.platform, _acl = restrictWindowsAcl) {
  try {
    if (!existsSync(file)) return undefined
    const st = statSync(file); if (!st.isFile() || (platform !== 'win32' && ((st.mode & 0o777) !== 0o600 || (statSync(dirname(file)).mode & 0o777) !== 0o700))) throw new Error()
    const { serverUrl, loginGeneration, delegated, ...tokens } = JSON.parse(readFileSync(file, 'utf8')), parsed = parseLoginResponse(tokens)
    if (typeof serverUrl !== 'string' || !parsed || !isUuid(loginGeneration) || (delegated !== undefined && typeof delegated !== 'boolean')) throw new Error()
    return { serverUrl, session: { ...parsed, loginGeneration, ...(delegated === undefined ? {} : { delegated }) } }
  } catch (e) { if (e instanceof ArtiumError) throw e; throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE') }
}

export class SessionStore {
  readonly directory: string
  constructor(private readonly serverUrl: string, readonly file = sessionPath(), private readonly platform = process.platform, private readonly acl = restrictWindowsAcl) { this.directory = dirname(file) }
  private secureDirectory() { try { mkdirSync(this.directory, { recursive: true, mode: 0o700 }); this.platform === 'win32' ? this.acl(this.directory, true) : chmodSync(this.directory, 0o700) } catch { throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE') } }
  private writeAtomic(target: string, payload: string) {
    this.secureDirectory(); const tmp = join(this.directory, `${randomUUID()}.tmp`)
    try { const fd = openSync(tmp, 'wx', 0o600); try { this.platform === 'win32' ? this.acl(tmp, false) : fchmodSync(fd, 0o600); writeFileSync(fd, payload); fsyncSync(fd) } finally { closeSync(fd) }; renameSync(tmp, target) }
    catch { throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE') } finally { rmSync(tmp, { force: true }) }
  }
  read(): StoredSession | undefined { const s = readStoredSession(this.file, this.platform, this.acl); if (!s) return undefined; if (s.serverUrl !== this.serverUrl) throw new ArtiumError('SESSION_SERVER_MISMATCH'); return s.session }
  write(session: LoginResponse, loginGeneration?: string, delegated?: boolean): StoredSession {
    const isNewLogin = loginGeneration === undefined
    const generation = loginGeneration ?? randomUUID()
    const parsed = parseLoginResponse(session); if (!parsed || !isUuid(generation)) throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE')
    const stored: StoredSession = { ...parsed, loginGeneration: generation, ...(delegated === undefined ? {} : { delegated }) }
    this.writeAtomic(this.file, JSON.stringify({ serverUrl: this.serverUrl, ...stored }))
    if (isNewLogin) rmSync(join(this.directory, 'reauth.json'), { force: true })
    return stored
  }
  writeClientConfig(caFile?: string) { this.writeAtomic(join(this.directory, 'config.json'), JSON.stringify({ serverUrl: this.serverUrl, caFile })) }
  remove() { try { rmSync(this.file, { force: true }); rmSync(join(this.directory, 'reauth.json'), { force: true }) } catch { throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE') } }
  async locked<T>(action: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    this.secureDirectory(); const lock = join(this.directory, 'session.lock'), deadline = Date.now() + 100_000
    while (true) {
      if (signal?.aborted) throw new ArtiumError('SERVER_UNAVAILABLE')
      const watcher = watch(this.directory); let timer: NodeJS.Timeout | undefined, cancel: (() => void) | undefined
      const changed = new Promise<void>((res, rej) => {
        cancel = () => rej(new ArtiumError('SERVER_UNAVAILABLE')); signal?.addEventListener('abort', cancel, { once: true })
        watcher.once('change', () => res()).once('error', () => rej(new ArtiumError('SESSION_STORAGE_UNAVAILABLE')))
        timer = setTimeout(() => rej(new ArtiumError('SESSION_BUSY')), Math.max(0, deadline - Date.now()))
      })
      try { try { mkdirSync(lock, { mode: 0o700 }) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw new ArtiumError('SESSION_STORAGE_UNAVAILABLE'); await changed; continue } }
      finally { watcher.close(); clearTimeout(timer); if (cancel) signal?.removeEventListener('abort', cancel) }
      try { return await action() } finally { rmSync(lock, { recursive: true }) }
    }
  }
}
