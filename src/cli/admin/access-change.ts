import { isAccessChangeRoute, previewPath } from '../../shared/access-change-routes.js'
import { ArtiumError } from '../../shared/errors.js'
import { Client } from '../http.js'
import type { AdminOutputGuard } from '../secrets.js'
import { jsonFields } from './fields.js'
import { emitStructured, type PlannedChange } from './plan.js'

// The admin commands that save through a route in accessChangeRoutes. A save there needs the fingerprint of its preview (proposal section 6.3).
export const accessChangingCommands = [
  'users create', 'users update', 'users archive', 'roles delete',
  'tools enable', 'tools disable', 'tools settings', 'tools write-access', 'tools raw-api', 'tools raw-api-routes',
  'instances create', 'instances update', 'instances credential', 'instances delete', 'instances awx-origin', 'instances gh-connect',
  'sso rules create', 'sso rules update', 'sso rules delete', 'sso invitations create', 'sso invitations resend',
  'ssh hosts save', 'ssh hosts delete', 'ssh credentials delete', 'ssh bindings save',
] as const

export type AccessChangeMode = { command: string; preview: true; args: string[]; confirm?: string; changes?: readonly PlannedChange[] } | { command: string; preview: false; fingerprint: string | undefined; again: string }
export interface AccessCommand { args: string[]; mode?: AccessChangeMode; help?: boolean }

/**
 * How a handler runs: a dry run changes nothing, so it needs no confirmation and must not read, prompt for or send a secret.
 * A delete's dry run passes its confirmation name, and one that leaves out a path flag the save needs passes the flag, so the printed next step names it with a placeholder. A dry run with credential input shows the fields and secret markers it would send.
 */
export interface AccessRun { readonly previewing: boolean; confirmWith(name: string): void; showChanges(changes: readonly PlannedChange[]): void; saveNeeds(flag: string): void }
const pathPlaceholder = '<path>'
/** Refuses the placeholder of a printed next step, which would otherwise be a valid file name. */
export function refusePlaceholder(flag: string, value: string | undefined): void {
  if (value === pathPlaceholder) throw new ArtiumError('INVALID_INPUT', `${flag} still has the placeholder ${pathPlaceholder}. Nothing was sent.`, `Replace ${pathPlaceholder} with a file path.`)
}
export const savingRun: AccessRun = { previewing: false, confirmWith: () => {}, showChanges: () => {}, saveNeeds: () => {} }
export const accessRun = (mode: AccessChangeMode | undefined): AccessRun => mode?.preview ? { previewing: true, confirmWith: name => { mode.confirm = name }, showChanges: changes => { mode.changes = changes }, saveNeeds: flag => { mode.args = [...mode.args, flag, pathPlaceholder] } } : savingRun
/** The headers of a delete. A save sends its typed confirmation. A dry run needs none and passes the target's name to its next step. */
export function confirmed(headers: Record<string, string>, access: AccessRun, name: string, confirm: string | undefined): Record<string, string> {
  if (access.previewing) { access.confirmWith(name); return headers }
  return { ...headers, 'x-artium-confirm-name': confirm! }
}

const fingerprintPattern = /^[A-Za-z0-9_-]{43}$/
const fingerprintFlag = '--access-fingerprint'
export const accessChangeHelp = `access: This command changes access. Run it with --dry-run to see who it affects and its fingerprint, then run it again with ${fingerprintFlag} <fp>.\n`

// A secret entered in the browser is saved there, after the browser shows its preview, so only its dry run is previewed here. Cancelling a device sign-in changes nothing.
const shellWord = (word: string) => /^[A-Za-z0-9_@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`
const commandLine = (args: readonly string[]) => ['artium-axi', 'admin', ...args].map(shellWord).join(' ')

const inlineInput = new Map([['--config-json', '<json>'], ['--field', '<key>=<value>']])
const mapInlineInput = (args: readonly string[], show: (flag: string, value: string) => string) => args.map((arg, i) => {
  const before = args[i - 1] ?? '', flag = arg.slice(0, Math.max(arg.indexOf('='), 0))
  return inlineInput.has(before) ? show(before, arg) : inlineInput.has(flag) ? `${flag}=${show(flag, arg.slice(flag.length + 1))}` : arg
})
/** The command line of a refusal's next step. Inline input may not be checked yet and may hold a mistyped secret, so a refusal shows where it goes and never repeats it. */
const againLine = (args: readonly string[]) => commandLine(mapInlineInput(args, flag => inlineInput.get(flag)!))

const headerField = 'defaultHeaders', shownHeaders = (headers: object | null) => headers && `{${Object.keys(headers).map(name => `${JSON.stringify(name)}:<value>`).join(',')}}`
/** The checked inline input of a dry run's next step, with the names of the default headers and not their values. JSON is printed as parsed, because the text can give a key twice and only the last value is checked. The placeholder is not JSON, so a save refuses a line that still has it. */
function shownInput(flag: string, value: string): string {
  if (flag === '--field') {
    const key = value.slice(0, value.indexOf('=')), text = value.slice(key.length + 1)
    if (key === headerField) return `${key}=${shownHeaders(JSON.parse(text) as object | null)}`
    // A list can also be typed as text with commas, which is not JSON.
    try { return jsonFields.has(key) ? `${key}=${JSON.stringify(JSON.parse(text))}` : value } catch { return value }
  }
  return `{${Object.entries(JSON.parse(value) as Record<string, unknown>).map(([k, v]) => `${JSON.stringify(k)}:${k === headerField ? shownHeaders(v as object | null) : JSON.stringify(v)}`).join(',')}}`
}

const browserIntake = (args: readonly string[]) => args.includes('--browser-secret-intake')
const savesElsewhere = (command: string, args: readonly string[]) => (browserIntake(args) && !args.includes('--dry-run')) || (command === 'instances gh-connect' && args.some(a => a === '--cancel' || a.startsWith('--cancel=')))

/** Finds the access-changing command in the arguments and takes `--access-fingerprint` and `--dry-run` off them. */
export function accessCommand(args: readonly string[]): AccessCommand {
  const command = accessChangingCommands.find(c => c.split(' ').every((word, i) => args[i] === word))
  if (!command || savesElsewhere(command, args)) return { args: [...args] }
  if (args.some(a => a === '--help' || a === '-h')) return { args: [...args], help: true }
  let fingerprint: string | undefined, dryRun = false
  const rest: string[] = []
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!
    if (arg === '--dry-run') dryRun = true
    else if (arg === fingerprintFlag || arg.startsWith(`${fingerprintFlag}=`)) {
      const value = arg === fingerprintFlag ? args[++i] : arg.slice(fingerprintFlag.length + 1)
      if (fingerprint !== undefined || !value || !fingerprintPattern.test(value)) throw new ArtiumError('INVALID_INPUT', `${fingerprintFlag} must be given once, with the fingerprint a dry run printed.`, `Run artium-axi admin ${command} with --dry-run to get it.`)
      fingerprint = value
    } else rest.push(arg)
  }
  if (dryRun && fingerprint !== undefined) throw new ArtiumError('INVALID_INPUT', `--dry-run and ${fingerprintFlag} cannot be used together.`, `Run artium-axi admin ${command} with --dry-run to preview, then with ${fingerprintFlag} <fp> to save.`)
  if (dryRun) return { args: rest, mode: { command, preview: true, args: rest } }
  return { args: rest, mode: { command, preview: false, fingerprint, again: againLine([...rest, '--dry-run']) } }
}

interface AccessEffect { peopleAffected: number; groups: unknown[]; operations: unknown[]; laterInstances: unknown[]; fingerprint: string }
export class AccessPreviewed { constructor(readonly effect: AccessEffect) {} }

/**
 * Sends an access-changing save with the fingerprint, or in a dry run to its preview twin, which saves nothing. A dry run makes no other change.
 * Without a fingerprint the command is refused at its first request, before anything is sent, so its own input errors still come first.
 */
export class AccessChangeClient extends Client {
  constructor(environment: NodeJS.ProcessEnv, private readonly mode: AccessChangeMode) { super(environment) }
  override async authenticated(path: string, method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', input?: unknown, previous?: Parameters<Client['authenticated']>[3], headers?: Record<string, string>): Promise<unknown> {
    if (!this.mode.preview && this.mode.fingerprint === undefined) throw new ArtiumError('ACCESS_PREVIEW_REQUIRED', 'This command changes access and needs the fingerprint of its preview.', `Run ${this.mode.again} to see who it affects, then run it again with ${fingerprintFlag} <fp>.`)
    if (method === 'GET') return super.authenticated(path, method, input, previous, headers)
    if (!isAccessChangeRoute(method, path)) {
      if (this.mode.preview) throw new ArtiumError('INTERNAL_ERROR', `The dry run of ${this.mode.command} reached a save that has no preview, so it stopped before saving.`)
      return super.authenticated(path, method, input, previous, headers)
    }
    if (this.mode.preview) throw new AccessPreviewed(await super.authenticated(previewPath({ method, path }), 'POST', input, previous, headers) as AccessEffect)
    const body = { ...(input as Record<string, unknown> | undefined), accessFingerprint: this.mode.fingerprint }
    try { return await super.authenticated(path, method, body, previous, headers) } catch (error) {
      if (error instanceof ArtiumError && error.code === 'ACCESS_PREVIEW_STALE') throw new ArtiumError('ACCESS_PREVIEW_STALE', 'Who this change affects has changed since its dry run, so nothing was saved.', `Run ${this.mode.again} again and check the new effect.`)
      throw error
    }
  }
}

export function emitAccessPreview(guard: AdminOutputGuard, mode: Extract<AccessChangeMode, { preview: true }>, { effect }: AccessPreviewed, json: boolean): void {
  const shown = mapInlineInput(mode.args, shownInput)
  emitStructured(guard, {
    status: 'dry-run', command: mode.command, ...mode.changes && { changes: mode.changes }, peopleAffected: effect.peopleAffected, groups: effect.groups, operations: effect.operations, laterInstances: effect.laterInstances,
    accessFingerprint: effect.fingerprint, next: commandLine(browserIntake(mode.args) ? shown : [...shown, ...mode.confirm === undefined || mode.args.some(a => a === '--confirm' || a.startsWith('--confirm=')) ? [] : [`--confirm=${mode.confirm}`], fingerprintFlag, effect.fingerprint]),
  }, json)
}
