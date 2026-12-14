import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import skill from '../../skill/artium-axi/SKILL.md'
import adminSkill from '../../skill/artium-axi-admin/SKILL.md'
import { ArtiumError } from '../shared/errors.js'
import { meResponseSchema, skillsResponseSchema, toolSchema } from '../shared/cli-api.js'
import { Client } from './http.js'
import { encode } from '@toon-format/toon'

const hosts = { claude: ['.claude'], codex: ['.agents'], opencode: ['.config', 'opencode'], pi: ['.pi', 'agent'] } as const
const hookName = 'artium-axi managed tools', checksum = (s: string) => createHash('sha256').update(s).digest('hex'), quote = (v: string) => `'${v.replaceAll("'", "'\\''")}'`, isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const readOptional = (path: string): string | undefined => { try { return readFileSync(path, 'utf8') } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined; throw e } }
function replaceAtomically(changes: { path: string, content: string }[]) {
  const staged: { path: string, temporary: string, backup: string, previous: string | undefined, committed: boolean }[] = []
  try {
    for (const { path, content } of changes) {
      mkdirSync(dirname(path), { recursive: true })
      const temporary = `${path}.${randomUUID()}.tmp`, backup = `${temporary}.backup`, previous = readOptional(path), mode = existsSync(path) ? statSync(path).mode : 0o600
      staged.push({ path, temporary, backup, previous, committed: false }); writeFileSync(temporary, content, { flag: 'wx', mode }); if (previous !== undefined) writeFileSync(backup, previous, { flag: 'wx', mode })
    }
    for (const e of staged) { renameSync(e.temporary, e.path); e.committed = true }
  } catch (e) { for (const s of [...staged].reverse()) if (s.committed) { if (s.previous === undefined) rmSync(s.path); else renameSync(s.backup, s.path) }; throw e }
  finally { for (const { temporary, backup } of staged) { rmSync(temporary, { force: true }); rmSync(backup, { force: true }) } }
}
function sessionInvocation(executable: string): string[] {
  for (const dir of (process.env.PATH ?? '').split(':').filter(Boolean)) {
    const c = join(dir, 'artium-axi'); if (!existsSync(c) || !statSync(c).isFile() || !(statSync(c).mode & 0o111)) continue
    if (realpathSync(c) === realpathSync(executable)) return ['artium-axi']; break
  }
  return [process.execPath, executable]
}
function sessionSettings(path: string, executable: string, host: string): string {
  const prev = readOptional(path); let settings: unknown
  try { settings = prev === undefined ? {} : JSON.parse(prev) } catch { throw new ArtiumError('INVALID_INPUT', `${host} settings are invalid JSON; no installation was written.`, `Repair ${path}, then rerun setup.`) }
  if (!isObj(settings) || (settings.hooks !== undefined && !isObj(settings.hooks))) throw new ArtiumError('INVALID_INPUT', `${host} settings and hooks must be objects; no installation was written.`)
  const hooks = settings.hooks ?? {}, sessions = hooks.SessionStart === undefined ? [] : hooks.SessionStart
  if (!Array.isArray(sessions) || sessions.some(e => !isObj(e) || !Array.isArray(e.hooks) || e.hooks.some(h => !isObj(h)))) throw new ArtiumError('INVALID_INPUT', `${host} SessionStart hooks have an unsupported shape; no installation was written.`)
  const inv = sessionInvocation(executable), managed = { type: 'command', command: `${inv.length === 1 ? inv[0] : inv.map(quote).join(' ')} session-context`, statusMessage: hookName }
  let found = false
  const merged = sessions.map(e => ({ ...e, hooks: e.hooks.flatMap((h: Record<string, unknown>) => h.statusMessage !== hookName ? [h] : found ? [] : (found = true, [managed])) }))
  if (!found) merged.push({ hooks: [managed] }); settings.hooks = { ...hooks, SessionStart: merged }
  return JSON.stringify(settings, null, 2) + '\n'
}
function checkUnmanaged(previous: string | undefined, installed: string, force: boolean, re: RegExp, kind: string, host: string, hook: boolean, path: string) {
  if (previous === undefined || previous === installed || force) return
  const m = previous.match(re); if (!m || checksum(m[1]) !== m[2]) throw new ArtiumError('INVALID_INPUT', `The installed ${kind} was edited or is unmanaged; no installation was written.`, `Use artium-axi setup --host ${host}${hook ? ' --hook' : ''} --force to explicitly replace ${path}.`)
}

export async function setup(args: string[]): Promise<string> {
  let host: keyof typeof hosts | undefined, hook = false, force = false
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--host' && host === undefined && Object.hasOwn(hosts, args[i + 1] ?? '')) host = args[++i] as keyof typeof hosts
    else if (args[i] === '--hook' && !hook) hook = true
    else if (args[i] === '--force' && !force) force = true
    else throw new ArtiumError('INVALID_INPUT', 'Unknown setup host, argument or flag.', 'Use artium-axi setup --host <claude|codex|opencode|pi> [--hook] [--force].')
  }
  if (!host) throw new ArtiumError('INVALID_INPUT', 'Setup requires --host.', 'Use artium-axi setup --host <claude|codex|opencode|pi> [--hook] [--force].')
  if (hook && host === 'pi') throw new ArtiumError('INVALID_INPUT', `Hook installation is unsupported for ${host}: this installer has no verified ${host} hook implementation. No files were written.`, `Install the skill with artium-axi setup --host ${host} without --hook; Claude Code supports --hook.`)
  if (hook && process.platform !== 'linux') throw new ArtiumError('INVALID_INPUT', 'Ambient hook installation is verified only on Linux; no installation was written.', 'Install skills without --hook on this platform.')
  const executable = resolve(process.argv[1]), gitBashQuote = (p: string) => `"${p.replaceAll('\\', '/').replaceAll(/["$`]/g, '\\$&')}"`
  const invocation = process.platform === 'win32' ? `PowerShell:\n\n\`\`\`powershell\n& '${process.execPath.replaceAll("'", "''")}' '${executable.replaceAll("'", "''")}'\n\`\`\`\n\nGit Bash:\n\n\`\`\`sh\n${gitBashQuote(process.execPath)} ${gitBashQuote(executable)}\n\`\`\`` : `\`\`\`sh\n${quote(process.execPath)} ${quote(executable)}\n\`\`\``
  const executableBlock = `<!-- artium-axi executable -->\n\n${invocation}\n\n<!-- /artium-axi executable -->`
  const content = skill.replace(/<!-- artium-axi executable -->[\s\S]*?<!-- \/artium-axi executable -->/, () => executableBlock)
  const hostDir = host === 'claude' && process.env.CLAUDE_CONFIG_DIR ? resolve(process.env.CLAUDE_CONFIG_DIR) : host === 'pi' && process.env.PI_CODING_AGENT_DIR ? resolve(process.env.PI_CODING_AGENT_DIR.replace(/^~(?=\/|$)/, () => homedir())) : host === 'opencode' ? (process.env.OPENCODE_CONFIG_DIR ? resolve(process.env.OPENCODE_CONFIG_DIR) : join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'opencode')) : join(homedir(), ...hosts[host])
  const client = new Client(), me = meResponseSchema.safeParse(await client.authenticated('/v1/me', 'GET')); if (!me.success) throw new ArtiumError('INVALID_RESPONSE')
  const admin = 'administrator' in me.data && me.data.administrator === true
  const resp = skillsResponseSchema.safeParse(await client.authenticated('/v1/skills', 'GET')); if (!resp.success) throw new ArtiumError('INVALID_RESPONSE')
  const skills = [{ name: 'artium-axi', content }, ...(admin ? [{ name: 'artium-axi-admin', content: adminSkill }] : []), ...resp.data.skills].map(({ name, content: raw }) => {
    const body = name === 'artium-axi' ? raw : raw.replace(/^(---\n[\s\S]*?\n---\n)/, fm => `${fm}\nIf artium-axi is absent from PATH, use the installed command below in place of \`artium-axi\` in every example:\n\n${executableBlock}\n`)
    const path = join(hostDir, 'skills', name, 'SKILL.md'), installed = `${body}\n<!-- artium-axi sha256:${checksum(body)} -->\n`, previous = readOptional(path)
    checkUnmanaged(previous, installed, force, /^([\s\S]*)\n<!-- artium-axi sha256:([a-f0-9]{64}) -->\n$/, 'skill', host!, hook, path)
    return { name, path, installed, previous }
  })
  const retained = toolSchema.options.filter(n => !resp.data.skills.some(s => s.name === n) && /^<!-- artium-axi sha256:[a-f0-9]{64} -->$/m.test(readOptional(join(hostDir, 'skills', n, 'SKILL.md')) ?? ''))
  if (!admin && /^<!-- artium-axi sha256:[a-f0-9]{64} -->$/m.test(readOptional(join(hostDir, 'skills', 'artium-axi-admin', 'SKILL.md')) ?? '')) retained.push('artium-axi-admin' as typeof retained[number])
  const changes = skills.filter(s => s.previous !== s.installed).map(s => ({ path: s.path, content: s.installed }))
  if (hook) {
    if (host === 'opencode') {
      const path = join(hostDir, 'plugins', 'artium-axi.js'), [cmd, ...cmdArgs] = sessionInvocation(executable), plugin = `import { execFile } from 'node:child_process'\nimport { promisify } from 'node:util'\nconst execute = promisify(execFile)\nexport const Artium = async ({ directory }) => ({\n  'experimental.chat.system.transform': async (_input, output) => {\n    let context\n    try {\n      const result = await execute(${JSON.stringify(cmd)}, ${JSON.stringify([...cmdArgs, 'session-context'])}, { cwd: directory, timeout: 8000, maxBuffer: 16384 })\n      context = result.stdout\n    } catch {\n      context = 'artium: unavailable\\nreason: CLIENT_START_FAILED\\nnote: Current tool access could not be verified.\\nnext: artium-axi doctor\\n'\n    }\n    output.system.push(context)\n  }\n})\n`
      const installed = `${plugin}// artium-axi sha256:${checksum(plugin)}\n`, previous = readOptional(path)
      checkUnmanaged(previous, installed, force, /^([\s\S]*)\/\/ artium-axi sha256:([a-f0-9]{64})\n$/, 'plugin', 'opencode', true, path); if (previous !== installed) changes.push({ path, content: installed })
    } else { const path = host === 'claude' ? join(hostDir, 'settings.json') : join(process.env.CODEX_HOME ? resolve(process.env.CODEX_HOME) : join(homedir(), '.codex'), 'hooks.json'), next = sessionSettings(path, executable, host); if (readOptional(path) !== next) changes.push({ path, content: next }) }
  }
  replaceAtomically(changes)
  return encode({ skills: [...skills.map(s => ({ name: s.name, status: s.previous === s.installed ? 'unchanged' : 'installed' })), ...retained.map(n => ({ name: n, status: 'retained (no longer granted)' }))], ...(hook ? { hook: host === 'opencode' ? 'experimental.chat.system.transform' : 'SessionStart', ...(host === 'codex' ? { next: 'Review and trust this hook in Codex. Hooks must be enabled; administrator policy still applies.' } : {}) } : {}) }) + '\n'
}
