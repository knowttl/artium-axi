import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { afterAll, beforeAll, beforeEach, expect, inject, test, vi } from 'vitest'
import { copyClientInput } from './fixtures/client-inputs.js'
import { runInProcessCli } from './fixtures/in-process-cli.js'
import { setup } from '../src/cli/setup.js'
import { SessionStore } from '../src/cli/session.js'
import { loadToolSkill } from '../src/server/tool-skills.js'
import { toolSkillPaths } from '../src/server/config.js'
import { toolSchema } from '../src/shared/api.js'
import type { ToolName } from '../src/server/store/credential-store.js'

vi.mock('../skill/artium-axi/SKILL.md', () => ({ default: readFileSync('skill/artium-axi/SKILL.md', 'utf8') }))

const repoRoot = process.cwd()
const directory = mkdtempSync(join(tmpdir(), "artium-setup-$&-$`-$'-$$-"))
const bundle = join(directory, 'standalone.mjs')
const subprocessMarker = { ARTIUM_TEST_FIXTURE: 'cli-setup' }
const activeSubprocesses = new Set<ChildProcess>()
const cliWorkerScript = `
import { AsyncLocalStorage } from 'node:async_hooks'
import { PassThrough } from 'node:stream'
import { pathToFileURL } from 'node:url'
const runCli = (await import(pathToFileURL(process.argv[1]).href)).runCli
const ioStorage = new AsyncLocalStorage()
const savedStdoutWrite = process.stdout.write
const savedStderrWrite = process.stderr.write
const savedStdoutIsTty = Object.getOwnPropertyDescriptor(process.stdout, 'isTTY')
const savedStderrIsTty = Object.getOwnPropertyDescriptor(process.stderr, 'isTTY')
const savedStdinDescriptor = Object.getOwnPropertyDescriptor(process, 'stdin')
const capture = (target, original) => (chunk, encodingOrCallback, callback) => {
  const active = ioStorage.getStore()
  if (!active) return original.call(process[target], chunk, encodingOrCallback, callback)
  const encoding = typeof encodingOrCallback === 'string' ? encodingOrCallback : 'utf8'
  const text = typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString(encoding)
  if (target === 'stdout') active.stdout += text
  else active.stderr += text
  const done = typeof encodingOrCallback === 'function' ? encodingOrCallback : callback
  done?.(null)
  return true
}
process.on('message', async message => {
  const { id, args, cwd, executable, env } = message
  const savedEnv = { ...process.env }
  const savedArgv = process.argv
  const savedExitCode = process.exitCode
  const savedCwd = process.cwd()
  const captured = { stdout: '', stderr: '' }
  const stdin = Object.assign(new PassThrough(), { isTTY: false })
  stdin.on('error', () => {})
  let changedCwd = false
  try {
    for (const key of Object.keys(process.env)) delete process.env[key]
    for (const [key, value] of Object.entries(env)) {
      if (value !== undefined) process.env[key] = value
    }
    process.argv = [process.execPath, executable, ...args]
    process.exitCode = undefined
    if (cwd !== undefined) {
      process.chdir(cwd)
      changedCwd = true
    }
    process.stdout.write = capture('stdout', savedStdoutWrite)
    process.stderr.write = capture('stderr', savedStderrWrite)
    Object.defineProperty(process.stdout, 'isTTY', { value: false, configurable: true })
    Object.defineProperty(process.stderr, 'isTTY', { value: false, configurable: true })
    Object.defineProperty(process, 'stdin', { value: stdin, configurable: true })
    await ioStorage.run(captured, () => runCli(args))
    process.send?.({ id, ok: true, result: { stdout: captured.stdout, stderr: captured.stderr, code: Number(process.exitCode ?? 0) } })
  } catch (error) {
    process.send?.({ id, ok: false, error: { message: error instanceof Error ? error.message : String(error), code: error?.code } })
  } finally {
    stdin.destroy()
    if (savedStdinDescriptor) Object.defineProperty(process, 'stdin', savedStdinDescriptor)
    if (savedStdoutIsTty) Object.defineProperty(process.stdout, 'isTTY', savedStdoutIsTty)
    else delete process.stdout.isTTY
    if (savedStderrIsTty) Object.defineProperty(process.stderr, 'isTTY', savedStderrIsTty)
    else delete process.stderr.isTTY
    process.stdout.write = savedStdoutWrite
    process.stderr.write = savedStderrWrite
    if (changedCwd) process.chdir(savedCwd)
    process.exitCode = savedExitCode
    process.argv = savedArgv
    for (const key of Object.keys(process.env)) delete process.env[key]
    Object.assign(process.env, savedEnv)
  }
})
process.send?.({ ready: true })
`
let cliWorker: Promise<ChildProcess> | undefined
let cliRequestId = 0
let granted: ToolName[] = []
let skillResponse: unknown
let onSkillsServed: (() => void) | undefined
let verifiedShellInvocation: string | undefined
let url: string
const sessions = new Map<string, string>()
const server = createServer((request, reply) => {
  if (request.url !== '/v1/skills' || request.headers.authorization !== 'Bearer CANARY-access') {
    reply.writeHead(401).end()
    return
  }
  reply.setHeader('content-type', 'application/json')
  reply.end(JSON.stringify(skillResponse ?? { skills: granted.map(name => ({ name,
    content: loadToolSkill(name, join(repoRoot, toolSkillPaths[name].replace(/^\/opt\//, ''))) })) }), () => {
    onSkillsServed?.()
  })
})
beforeAll(async () => {
  copyClientInput('bundle', bundle)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`
})
beforeEach(() => { granted = []; skillResponse = undefined; onSkillsServed = undefined })
afterAll(async () => {
  cliWorker = undefined
  for (const child of activeSubprocesses) killSubprocess(child, 'SIGKILL')
  activeSubprocesses.clear()
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  rmSync(directory, { recursive: true, force: true })
})

function home() { return mkdtempSync(join(directory, 'home-')) }
function read(path: string) { return readFileSync(path, 'utf8') }
const shellQuote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`
function write(path: string, content: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
}

test.skipIf(process.platform !== 'win32')('Windows setup installs labelled PowerShell and Git Bash invocations in every skill', async () => {
  const target = home()
  const execPath = Object.getOwnPropertyDescriptor(process, 'execPath')!
  const executable = process.argv[1]
  vi.stubEnv('CLAUDE_CONFIG_DIR', target)
  vi.stubEnv('ARTIUM_AXI_URL', url)
  vi.stubEnv('ARTIUM_AXI_TEST_HTTP', '1')
  vi.stubEnv('APPDATA', target)
  skillResponse = { skills: [{ name: 'az-axi', content: '---\nname: az-axi\n---\n\nSynthetic tool skill.\n' }] }
  new SessionStore(url, join(target, 'artium-axi/session.json')).write({ status: 'authenticated', accessToken: 'CANARY-access',
    refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 3_600_000, familyExpiresAt: Date.now() + 43_200_000 })
  try {
    Object.defineProperty(process, 'execPath', { value: 'C:\\Program Files\\nodejs\\node.exe' })
    process.argv[1] = 'C:\\synthetic\\artium-axi.mjs'
    await setup(['--host', 'claude'])
    for (const name of ['artium-axi', 'az-axi']) {
      const content = read(join(target, 'skills', name, 'SKILL.md'))
      expect(content.match(/<!-- artium-axi executable -->[\s\S]*?<!-- \/artium-axi executable -->/)?.[0]).toMatchInlineSnapshot(`
        "<!-- artium-axi executable -->

        PowerShell:

        \`\`\`powershell
        & 'C:\\Program Files\\nodejs\\node.exe' 'C:\\synthetic\\artium-axi.mjs'
        \`\`\`

        Git Bash:

        \`\`\`sh
        \"C:/Program Files/nodejs/node.exe\" \"C:/synthetic/artium-axi.mjs\"
        \`\`\`

        <!-- /artium-axi executable -->"
      `)
    }
  } finally {
    Object.defineProperty(process, 'execPath', execPath)
    process.argv[1] = executable
    vi.restoreAllMocks()
    vi.unstubAllEnvs()
  }
})
function killSubprocess(child: ChildProcess, signal: NodeJS.Signals = 'SIGTERM') {
  if (child.pid !== undefined && process.platform !== 'win32') {
    try { process.kill(-child.pid, signal) } catch {}
  }
  if (child.exitCode === null && child.signalCode === null) {
    try { child.kill(signal) } catch {}
  }
}

function runSubprocess(
  command: string,
  args: string[],
  options: { cwd?: string, env: NodeJS.ProcessEnv, timeout: number, startDeadlineAfter?: Promise<void> },
): Promise<{ stdout: string, stderr: string, code: number }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      detached: process.platform !== 'win32',
      env: { ...options.env, ...subprocessMarker },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    activeSubprocesses.add(child)
    let stdout = ''
    let stderr = ''
    let settled = false
    let timedOut = false
    let deadlineTimer: NodeJS.Timeout | undefined
    let safetyTimer: NodeJS.Timeout | undefined
    let forceKillTimer: NodeJS.Timeout | undefined
    const clearTimers = () => {
      if (deadlineTimer !== undefined) clearTimeout(deadlineTimer)
      if (safetyTimer !== undefined) clearTimeout(safetyTimer)
      if (forceKillTimer !== undefined) clearTimeout(forceKillTimer)
    }
    const triggerTimeout = (elapsedMs: number, deadline: 'post-response' | 'safety' | 'timeout') => {
      if (settled || timedOut) return
      timedOut = true
      killSubprocess(child, 'SIGTERM')
      forceKillTimer = setTimeout(() => killSubprocess(child, 'SIGKILL'), 1_000)
      child.once('close', (_code, signal) => {
        if (settled) return
        settled = true
        clearTimers()
        activeSubprocesses.delete(child)
        reject(Object.assign(
          new Error(`Subprocess timed out after ${elapsedMs}ms (${deadline}): ${command}`),
          { code: 'ETIMEDOUT', killed: true, deadline, timeoutMs: elapsedMs, signal: signal ?? 'SIGTERM', stdout, stderr },
        ))
      })
    }
    if (options.startDeadlineAfter) {
      safetyTimer = setTimeout(() => triggerTimeout(10_000, 'safety'), 10_000)
      options.startDeadlineAfter.then(() => {
        if (settled || timedOut) return
        deadlineTimer = setTimeout(() => triggerTimeout(options.timeout, 'post-response'), options.timeout)
      }, () => {})
    } else {
      deadlineTimer = setTimeout(() => triggerTimeout(options.timeout, 'timeout'), options.timeout)
    }
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.once('error', error => {
      if (settled) return
      settled = true
      clearTimers()
      activeSubprocesses.delete(child)
      reject(error)
    })
    child.once('close', (code, signal) => {
      if (settled || timedOut) return
      settled = true
      clearTimers()
      activeSubprocesses.delete(child)
      if (code === 0) {
        resolve({ stdout, stderr, code: 0 })
      } else {
        reject(Object.assign(
          new Error(`Subprocess exited with code ${code ?? 'null'}: ${command}`),
          { code: code ?? 1, signal, stdout, stderr },
        ))
      }
    })
  })
}

function sessionEnv(home: string, claudeConfigDir?: string, piAgentDir?: string): NodeJS.ProcessEnv {
  if (!sessions.has(home)) {
    const config = mkdtempSync(join(directory, 'session-'))
    sessions.set(home, config)
    new SessionStore(url, join(config, 'artium-axi/session.json')).write({ status: 'authenticated', accessToken: 'CANARY-access',
      refreshToken: 'CANARY-refresh', accessExpiresAt: Date.now() + 3_600_000, familyExpiresAt: Date.now() + 43_200_000 })
  }
  return {
    PATH: process.env.PATH, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: sessions.get(home), ARTIUM_AXI_URL: url,
    ARTIUM_AXI_TEST_HTTP: '1', CLAUDE_CONFIG_DIR: claudeConfigDir, PI_CODING_AGENT_DIR: piAgentDir,
    OPENCODE_CONFIG_DIR: join(home, '.config/opencode'),
  }
}

function ensureCliWorker(): Promise<ChildProcess> {
  if (!cliWorker) {
    const started = new Promise<ChildProcess>((resolve, reject) => {
      const child = spawn(process.execPath, ['--input-type=module', '-e', cliWorkerScript, inject('clientInputs').commands], {
        cwd: directory,
        detached: process.platform !== 'win32',
        env: { ...process.env, ...subprocessMarker },
        stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      })
      activeSubprocesses.add(child)
      let stderr = ''
      let settled = false
      const startupTimer = setTimeout(() => {
        if (settled) return
        settled = true
        killSubprocess(child, 'SIGKILL')
        activeSubprocesses.delete(child)
        if (cliWorker === started) cliWorker = undefined
        reject(new Error(`CLI worker startup timed out: ${stderr}`))
      }, 10_000)
      child.stderr?.setEncoding('utf8')
      child.stderr?.on('data', chunk => { stderr += chunk })
      const onMessage = (message: { ready?: boolean }) => {
        if (!message?.ready || settled) return
        settled = true
        clearTimeout(startupTimer)
        child.off('message', onMessage)
        resolve(child)
      }
      child.on('message', onMessage)
      child.once('error', error => {
        if (cliWorker === started) cliWorker = undefined
        activeSubprocesses.delete(child)
        if (settled) return
        settled = true
        clearTimeout(startupTimer)
        reject(error)
      })
      child.once('close', code => {
        if (cliWorker === started) cliWorker = undefined
        activeSubprocesses.delete(child)
        if (settled) return
        settled = true
        clearTimeout(startupTimer)
        reject(new Error(`CLI worker exited during startup with code ${code ?? 'null'}: ${stderr}`))
      })
    })
    cliWorker = started
  }
  return cliWorker
}

async function runWatchedCli(
  args: string[],
  options: { cwd: string, executable: string, env: NodeJS.ProcessEnv, timeout: number, startDeadlineAfter?: Promise<void> },
): Promise<{ stdout: string, stderr: string, code: number }> {
  const child = await ensureCliWorker()
  const id = ++cliRequestId
  return new Promise((resolve, reject) => {
    let settled = false
    let timedOut = false
    let deadlineTimer: NodeJS.Timeout | undefined
    let safetyTimer: NodeJS.Timeout | undefined
    let forceKillTimer: NodeJS.Timeout | undefined
    const clearTimers = () => {
      if (deadlineTimer !== undefined) clearTimeout(deadlineTimer)
      if (safetyTimer !== undefined) clearTimeout(safetyTimer)
      if (forceKillTimer !== undefined) clearTimeout(forceKillTimer)
    }
    const detach = () => {
      child.off('message', onMessage)
      child.off('close', onClose)
      child.off('error', onError)
    }
    const triggerTimeout = (elapsedMs: number, deadline: 'post-response' | 'safety' | 'timeout') => {
      if (settled || timedOut) return
      timedOut = true
      detach()
      cliWorker = undefined
      killSubprocess(child, 'SIGTERM')
      forceKillTimer = setTimeout(() => killSubprocess(child, 'SIGKILL'), 1_000)
      child.once('close', (_code, signal) => {
        if (settled) return
        settled = true
        clearTimers()
        activeSubprocesses.delete(child)
        reject(Object.assign(
          new Error(`CLI invocation timed out after ${elapsedMs}ms (${deadline}): artium-axi ${args.join(' ')}`),
          { code: 'ETIMEDOUT', killed: true, deadline, timeoutMs: elapsedMs, signal: signal ?? 'SIGTERM' },
        ))
      })
    }
    const onMessage = (message: { id?: number, ok?: boolean, result?: { stdout: string, stderr: string, code: number }, error?: { message: string, code?: string } }) => {
      if (message?.id !== id || settled || timedOut) return
      settled = true
      clearTimers()
      detach()
      if (message.ok && message.result) resolve(message.result)
      else reject(Object.assign(new Error(message.error?.message ?? 'CLI worker error'), { code: message.error?.code }))
    }
    const onError = (error: Error) => {
      if (settled || timedOut) return
      settled = true
      clearTimers()
      detach()
      cliWorker = undefined
      activeSubprocesses.delete(child)
      reject(error)
    }
    const onClose = (code: number | null, signal: NodeJS.Signals | null) => {
      if (settled || timedOut) return
      settled = true
      clearTimers()
      detach()
      cliWorker = undefined
      activeSubprocesses.delete(child)
      reject(new Error(`CLI worker exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'})`))
    }
    child.on('message', onMessage)
    child.once('error', onError)
    child.once('close', onClose)
    if (options.startDeadlineAfter) {
      safetyTimer = setTimeout(() => triggerTimeout(10_000, 'safety'), 10_000)
      options.startDeadlineAfter.then(() => {
        if (settled || timedOut) return
        deadlineTimer = setTimeout(() => triggerTimeout(options.timeout, 'post-response'), options.timeout)
      }, () => {})
    } else {
      deadlineTimer = setTimeout(() => triggerTimeout(options.timeout, 'timeout'), options.timeout)
    }
    child.send({ id, args, cwd: options.cwd, executable: options.executable, env: options.env })
  })
}

async function cli(
  home: string,
  args: string[],
  executable = bundle,
  claudeConfigDir?: string,
  piAgentDir?: string,
  options: { timeout?: number, startDeadlineAfter?: Promise<void> } = {},
) {
  return runWatchedCli(args, {
    cwd: directory,
    executable,
    timeout: options.timeout ?? 10_000,
    startDeadlineAfter: options.startDeadlineAfter,
    env: sessionEnv(home, claudeConfigDir, piAgentDir),
  })
}

function cliSubprocess(
  home: string,
  args: string[],
  options: { executable?: string, timeout?: number, startDeadlineAfter?: Promise<void> } = {},
) {
  return runSubprocess(process.execPath, [options.executable ?? bundle, ...args], {
    cwd: directory,
    timeout: options.timeout ?? 10_000,
    startDeadlineAfter: options.startDeadlineAfter,
    env: sessionEnv(home),
  })
}

test.each([
  ['claude', '.claude/skills'], ['codex', '.agents/skills'], ['opencode', '.config/opencode/skills'],
  ['pi', '.pi/agent/skills'],
])('standalone setup installs the base skill with no grants for %s and repeats without writes', async (host, location) => {
  const target = home()
  const args = ['setup', '--host', host]
  expect(await cli(target, args)).toMatchObject({ code: 0, stderr: '', stdout: expect.stringContaining('artium-axi,installed') })
  const path = join(target, location, 'artium-axi/SKILL.md')
  const content = read(path)
  expect(content).toContain('## Investigation quick guide')
  expect(content).toContain(bundle.replaceAll("'", "'\\''"))
  expect(content).not.toContain('The setup command records')
  expect(readdirSync(dirname(path))).toEqual(['SKILL.md'])
  expect(readdirSync(target, { recursive: true }).filter(entry => statSync(join(target, entry.toString())).isFile()))
    .toEqual([join(location, 'artium-axi/SKILL.md')])
  const modified = statSync(path).mtimeMs
  expect(await cli(target, args)).toMatchObject({ code: 0 })
  expect(statSync(path).mtimeMs).toBe(modified)
  expect(read(path)).toBe(content)
})

test.each([
  ['claude', '.claude/skills'], ['codex', '.agents/skills'], ['opencode', '.config/opencode/skills'],
  ['pi', '.pi/agent/skills'],
].map(([host, location]) => ({ host, location })))
('installed $host invocations execute from a replacement-sensitive bundle path', async ({ host, location }) => {
  const target = home()
  granted = [...toolSchema.options]
  expect(await cli(target, ['setup', '--host', host])).toMatchObject({ code: 0 })
  for (const tool of ['artium-axi', ...toolSchema.options]) {
    const content = read(join(target, location, tool, 'SKILL.md'))
    expect(content).toContain('in place of `artium-axi` in every example')
    const match = content.match(process.platform === 'win32' ? /```powershell\n([^\n]+)\n```/ : /```sh\n([^\n]+)\n```/)
    expect(match).not.toBeNull()
    const invocation = match![1]
    if (verifiedShellInvocation === undefined) {
      const result = await runSubprocess(process.platform === 'win32' ? 'powershell.exe' : 'sh',
        process.platform === 'win32' ? ['-NoProfile', '-Command', `${invocation} --help`] : ['-c', `${invocation} --help`],
        { cwd: directory, timeout: 10_000, env: { PATH: process.env.PATH, HOME: target, USERPROFILE: target } })
      expect(result.code).toBe(0)
      expect(result.stderr).toBe('')
      expect(result.stdout).toContain('usage: artium-axi')
      verifiedShellInvocation = invocation
    } else {
      expect(invocation).toBe(verifiedShellInvocation)
      const result = await runInProcessCli(['--help'], {
        cwd: directory,
        executable: bundle,
        timeout: 10_000,
        env: { PATH: process.env.PATH, HOME: target, USERPROFILE: target },
      })
      expect(result.code).toBe(0)
      expect(result.stderr).toBe('')
      expect(result.stdout).toContain('usage: artium-axi')
    }
  }
})

test.each([false, true])('Claude setup uses the active configuration directory with hook=%s', async hook => {
  const target = home()
  const config = home()
  const path = join(config, 'settings.json')
  write(path, JSON.stringify({ custom: { keep: true } }))
  const args = hook ? ['setup', '--host', 'claude', '--hook'] : ['setup', '--host', 'claude']
  expect(await cli(target, args, bundle, config)).toMatchObject({ code: 0 })
  const skillPath = join(config, 'skills/artium-axi/SKILL.md')
  expect(read(skillPath)).toContain(bundle.replaceAll("'", "'\\''"))
  expect(readdirSync(target)).toEqual([])
  const settings = JSON.parse(read(path))
  expect(settings.custom).toEqual({ keep: true })
  expect(settings.hooks).toEqual(hook ? { SessionStart: [{ hooks: [{ type: 'command',
    command: `${shellQuote(process.execPath)} ${shellQuote(bundle)} session-context`, statusMessage: 'artium-axi managed tools' }] }] } : undefined)
  const modified = [statSync(skillPath).mtimeMs, statSync(path).mtimeMs]
  expect(await cli(target, args, bundle, config)).toMatchObject({ code: 0 })
  expect([statSync(skillPath).mtimeMs, statSync(path).mtimeMs]).toEqual(modified)
})

test('invalid relocated Claude settings identify the active file without installing a skill', async () => {
  const target = home()
  const config = home()
  const path = join(config, 'settings.json')
  write(path, 'invalid json')
  expect(await cli(target, ['setup', '--host', 'claude', '--hook'], bundle, config)).toMatchObject({ code: 2,
    stdout: expect.stringContaining(`Repair ${path}, then rerun setup.`) })
  expect(read(path)).toBe('invalid json')
  expect(readdirSync(config)).toEqual(['settings.json'])
  expect(readdirSync(target)).toEqual([])
})

test('setup refuses an edited skill unless replacement is explicit', async () => {
  const target = home()
  const path = join(target, '.claude/skills/artium-axi/SKILL.md')
  await cli(target, ['setup', '--host', 'claude'])
  const edited = read(path).replace('## Investigation quick guide', 'Local customization')
  write(path, edited)
  expect(await cli(target, ['setup', '--host', 'claude', '--hook'])).toMatchObject({ code: 2,
    stdout: expect.stringContaining('--force') })
  expect(read(path)).toBe(edited)
  expect(readdirSync(join(target, '.claude'))).toEqual(['skills'])
  expect(await cli(target, ['setup', '--host', 'claude', '--force'])).toMatchObject({ code: 0 })
  expect(read(path)).toContain('## Investigation quick guide')
})

test('setup refuses an unmanaged skill without explicit replacement', async () => {
  const target = home()
  const path = join(target, '.agents/skills/artium-axi/SKILL.md')
  write(path, 'local skill\n')
  expect(await cli(target, ['setup', '--host', 'codex'])).toMatchObject({ code: 2 })
  expect(read(path)).toBe('local skill\n')
  expect(await cli(target, ['setup', '--host', 'codex', '--force'])).toMatchObject({ code: 0 })
})

test('Claude hook installation preserves unrelated settings and hooks and is idempotent', async () => {
  const target = home()
  const path = join(target, '.claude/settings.json')
  const existing = { permissions: { allow: ['Bash(synthetic *)'] }, custom: { keep: true },
    hooks: { Stop: [{ hooks: [{ type: 'command', command: 'synthetic-stop' }] }],
      SessionStart: [{ matcher: 'resume', hooks: [{ type: 'command', command: 'synthetic-start' }] }] } }
  write(path, JSON.stringify(existing))
  expect(await cli(target, ['setup', '--host', 'claude', '--hook'])).toMatchObject({ code: 0 })
  const installed = JSON.parse(read(path))
  expect(installed.permissions).toEqual(existing.permissions)
  expect(installed.custom).toEqual(existing.custom)
  expect(installed.hooks.Stop).toEqual(existing.hooks.Stop)
  expect(installed.hooks.SessionStart[0]).toEqual(existing.hooks.SessionStart[0])
  expect(installed.hooks.SessionStart).toHaveLength(2)
  expect(installed.hooks.SessionStart[1]).toEqual({ hooks: [{ type: 'command',
    command: `${shellQuote(process.execPath)} ${shellQuote(bundle)} session-context`, statusMessage: 'artium-axi managed tools' }] })
  const modified = statSync(path).mtimeMs
  const content = read(path)
  expect(await cli(target, ['setup', '--host', 'claude', '--hook'])).toMatchObject({ code: 0 })
  expect(read(path)).toBe(content)
  expect(statSync(path).mtimeMs).toBe(modified)
})

test('setup repairs managed skill and hook paths after the bundle moves', async () => {
  const target = home()
  granted = ['az-axi']
  await cli(target, ['setup', '--host', 'claude', '--hook'])
  const relocated = join(directory, 'relocated.mjs')
  copyFileSync(bundle, relocated)
  expect(await cli(target, ['setup', '--host', 'claude', '--hook'], relocated)).toMatchObject({ code: 0 })
  const settings = JSON.parse(read(join(target, '.claude/settings.json')))
  expect(settings.hooks.SessionStart).toHaveLength(1)
  expect(settings.hooks.SessionStart[0].hooks[0].command).toBe(`${shellQuote(process.execPath)} ${shellQuote(relocated)} session-context`)
  expect(read(join(target, '.claude/skills/artium-axi/SKILL.md'))).toContain(relocated.replaceAll("'", "'\\''"))
  expect(read(join(target, '.claude/skills/az-axi/SKILL.md'))).toContain(relocated.replaceAll("'", "'\\''"))
})

test.each(['invalid json', '[]', '{"hooks":[]}', '{"hooks":{"SessionStart":{}}}', '{"hooks":{"SessionStart":null}}', '{"hooks":{"SessionStart":[{"hooks":"invalid"}]}}'])
('invalid Claude settings refuse installation without changing files: %s', async content => {
  const target = home()
  const path = join(target, '.claude/settings.json')
  write(path, content)
  expect(await cli(target, ['setup', '--host', 'claude', '--hook'])).toMatchObject({ code: 2 })
  expect(read(path)).toBe(content)
  expect(readdirSync(join(target, '.claude'))).toEqual(['settings.json'])
})

test.each(['pi'])('unsupported %s hook explains the limit without writing a universal format', async host => {
  const target = home()
  expect(await cli(target, ['setup', '--host', host, '--hook'])).toMatchObject({ code: 2, stderr: '',
    stdout: expect.stringContaining(`no verified ${host} hook implementation`) })
  expect(readdirSync(target)).toEqual([])
})

test.each([[], ['--host', 'unknown'], ['--host', 'claude', '--unknown'], ['--host', 'claude', '--force', '--force']].map(args => ({ args })))
('setup rejects invalid arguments before writing: $args', async ({ args }) => {
  const target = home()
  expect(await cli(target, ['setup', ...args])).toMatchObject({ code: 2 })
  expect(readdirSync(target)).toEqual([])
})

test('setup help is available without server configuration or writes', async () => {
  const target = home()
  expect(await cli(target, ['setup', '--help'])).toMatchObject({ code: 0,
    stdout: expect.stringContaining('usage: artium-axi setup --host') })
  expect(readdirSync(target)).toEqual([])
})

test.each(['absolute', 'relative', 'tilde'])('Pi setup honors a %s PI_CODING_AGENT_DIR', async kind => {
  const target = home()
  const config = kind === 'absolute' ? home() : kind === 'relative' ? 'pi-config' : '~/pi-config'
  const resolved = kind === 'absolute' ? config : kind === 'relative' ? join(directory, config) : join(target, 'pi-config')
  try {
    expect(await cli(target, ['setup', '--host', 'pi'], bundle, undefined, config)).toMatchObject({ code: 0 })
    const path = join(resolved, 'skills/artium-axi/SKILL.md')
    expect(read(path)).toContain('## Investigation quick guide')
    const modified = statSync(path).mtimeMs
    expect(await cli(target, ['setup', '--host', 'pi'], bundle, undefined, config)).toMatchObject({ code: 0 })
    expect(statSync(path).mtimeMs).toBe(modified)
    expect(readdirSync(target)).toEqual(kind === 'tilde' ? ['pi-config'] : [])
  } finally { rmSync(resolved, { recursive: true, force: true }) }
})

test.each(['edited', 'unmanaged'])('Pi setup refuses an %s skill until --force is explicit', async kind => {
  const target = home()
  const path = join(target, '.pi/agent/skills/artium-axi/SKILL.md')
  expect(await cli(target, ['setup', '--host', 'pi'])).toMatchObject({ code: 0 })
  const content = kind === 'edited' ? read(path).replace('## Investigation quick guide', 'Local customization') : 'local skill\n'
  write(path, content)
  expect(await cli(target, ['setup', '--host', 'pi'])).toMatchObject({ code: 2,
    stdout: expect.stringContaining('The installed skill was edited or is unmanaged; no installation was written.') })
  expect(read(path)).toBe(content)
  expect(await cli(target, ['setup', '--host', 'pi', '--force'])).toMatchObject({ code: 0 })
  expect(read(path)).toContain('## Investigation quick guide')
})

test('Pi setup help identifies Pi without installing', async () => {
  const target = home()
  expect(await cli(target, ['setup', '--host', 'pi', '--help'])).toMatchObject({ code: 0,
    stdout: expect.stringContaining('<claude|codex|opencode|pi>') })
  expect(readdirSync(target)).toEqual([])
})

test.each([
  ['claude', '.claude/skills'], ['codex', '.agents/skills'], ['opencode', '.config/opencode/skills'], ['pi', '.pi/agent/skills'],
])('setup installs grants and adds newly granted skills on re-run for %s', async (host, location) => {
  const target = home()
  const args = ['setup', '--host', host]
  granted = ['az-axi']
  expect(await cli(target, args)).toMatchObject({ code: 0, stdout: expect.stringContaining('az-axi,installed') })
  const path = join(target, location, 'az-axi/SKILL.md')
  const previous = read(path)
  const modified = statSync(path).mtimeMs
  expect(previous).toContain('artium-axi az-axi rg query --file query.kql')
  granted = ['az-axi', 'ldap-axi']
  const result = await cli(target, args)
  expect(result).toMatchObject({ code: 0, stderr: '' })
  expect(result.stdout).toContain('az-axi,unchanged')
  expect(result.stdout).toContain('ldap-axi,installed')
  expect(statSync(path).mtimeMs).toBe(modified)
  expect(readdirSync(join(target, location)).sort()).toEqual(['artium-axi', 'az-axi', 'ldap-axi'])
  granted = ['ldap-axi']
  expect(await cli(target, args)).toMatchObject({ code: 0, stdout: expect.stringContaining('az-axi,retained (no longer granted)') })
  expect(read(path)).toBe(previous)
  const edited = previous + 'Local edit\n'
  write(path, edited)
  expect(await cli(target, args)).toMatchObject({ code: 0, stdout: expect.stringContaining('az-axi,retained (no longer granted)') })
  expect(read(path)).toBe(edited)
})

test.each([
  ['claude', '.claude/skills'], ['codex', '.agents/skills'], ['opencode', '.config/opencode/skills'], ['pi', '.pi/agent/skills'],
])('setup leaves unmanaged standalone skills untouched and unreported for %s', async (host, location) => {
  const target = home()
  const path = join(target, location, 'az-axi/SKILL.md')
  const standalone = read('tools/node_modules/@knowttl/az-axi/skills/az-axi/SKILL.md')
  write(path, standalone)
  const modified = statSync(path).mtimeMs
  expect(await cli(target, ['setup', '--host', host])).toMatchObject({ code: 0, stderr: '',
    stdout: 'skills[1]{name,status}:\n  artium-axi,installed\n' })
  expect(read(path)).toBe(standalone)
  expect(statSync(path).mtimeMs).toBe(modified)
})

test.each(['edited', 'unmanaged'])('a later %s tool skill refuses the entire installation until --force', async kind => {
  const target = home()
  const path = join(target, '.claude/skills/ldap-axi/SKILL.md')
  granted = ['ldap-axi']
  await cli(target, ['setup', '--host', 'claude'])
  const content = kind === 'edited' ? read(path) + 'Local edit\n' : 'Local skill\n'
  write(path, content)
  const base = join(target, '.claude/skills/artium-axi/SKILL.md')
  const modified = statSync(base).mtimeMs
  granted = ['az-axi', 'ldap-axi']
  expect(await cli(target, ['setup', '--host', 'claude', '--hook'])).toMatchObject({ code: 2,
    stdout: expect.stringContaining('--force') })
  expect(read(path)).toBe(content)
  expect(statSync(base).mtimeMs).toBe(modified)
  expect(readdirSync(join(target, '.claude'))).toEqual(['skills'])
  expect(readdirSync(join(target, '.claude/skills')).sort()).toEqual(['artium-axi', 'ldap-axi'])
  expect(await cli(target, ['setup', '--host', 'claude', '--hook', '--force'])).toMatchObject({ code: 0 })
  expect(read(path)).toContain('artium-axi ldap-axi user list')
})

test('setup without a signed-in session writes no host files', async () => {
  const target = home()
  await expect(runSubprocess(process.execPath, [bundle, 'setup', '--host', 'codex'], {
    env: { PATH: process.env.PATH, HOME: target, USERPROFILE: target, ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' }, timeout: 10_000,
  })).rejects.toMatchObject({ code: 1, stdout: expect.stringContaining('TOKEN_INVALID') })
  expect(readdirSync(target)).toEqual([])
})

test('invalid skill snapshots refuse installation before writing the base skill', async () => {
  const target = home()
  skillResponse = { skills: [{ name: 'unknown-tool', content: 'unreviewed' }] }
  expect(await cli(target, ['setup', '--host', 'codex'])).toMatchObject({ code: 1, stdout: expect.stringContaining('INVALID_RESPONSE') })
  expect(readdirSync(target)).toEqual([])
})

test('setup installs every granted tool with one compact output row per skill', async () => {
  const target = home()
  granted = ['falcon-axi', 'vectra-axi', 'az-axi', 'mg-axi', 'ldap-axi']
  const result = await cliSubprocess(target, ['setup', '--host', 'codex'])
  expect(result).toMatchObject({ code: 0, stderr: '' })
  expect(result.stdout.trim().split('\n')).toEqual(['skills[6]{name,status}:',
    '  artium-axi,installed', '  falcon-axi,installed', '  vectra-axi,installed', '  az-axi,installed', '  mg-axi,installed', '  ldap-axi,installed'])
  expect(readdirSync(join(target, '.agents/skills')).sort()).toEqual(['artium-axi', ...granted].sort())
})

test.skipIf(process.platform === 'win32')('authenticated setup subprocess stops within its parent deadline when a skill path blocks on a FIFO', async () => {
  const target = home()
  const skillPath = join(target, '.agents/skills/artium-axi/SKILL.md')
  mkdirSync(dirname(skillPath), { recursive: true })
  execFileSync('mkfifo', [skillPath])
  let skillsObserved = false
  const skillsServed = new Promise<void>(resolve => {
    onSkillsServed = () => {
      skillsObserved = true
      resolve()
    }
  })
  await expect(cli(target, ['setup', '--host', 'codex'], bundle, undefined, undefined, {
    timeout: 500,
    startDeadlineAfter: skillsServed,
  })).rejects.toMatchObject({
    code: 'ETIMEDOUT',
    killed: true,
    deadline: 'post-response',
    timeoutMs: 500,
  })
  expect(skillsObserved).toBe(true)
  expect(activeSubprocesses.size).toBe(0)
})
