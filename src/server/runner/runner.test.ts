import type { ToolName } from '../store/credential-store.js'
import { AsyncLocalStorage } from 'node:async_hooks'
import { mkdtemp, readdir, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { fakeTool } from '../../../test/fake-tool/tool.js'
import { adoPathPrefix, runnerLimits, runtimePath } from '../config.js'
import { Runner } from './runner.js'
import { logRun } from './log.js'
import { proxmoxResult } from './proxmox-result.js'

let root: string
let runner: Runner
const run = (...args: Parameters<Runner['run']> extends [ToolName, string, ...infer Rest] ? Rest : never) => runner.run('hybrid-axi', 'synthetic-user', ...args)
const fake = (args: string[], environment = {}, secrets: string[] = []) => run(fakeTool.executable, [...fakeTool.args, ...args], environment, secrets)

beforeEach(async () => { root = await mkdtemp(join(tmpdir(), 'artium-runner-test-')); runner = await Runner.create(root) })
afterEach(async () => {
  await runner.shutdown()
  try { expect(await readdir(root)).toEqual([]) }
  finally { vi.unstubAllEnvs(); await rm(root, { recursive: true, force: true }) }
})

test('directoryScope stability, overlap refusal, PATH allowlist, and NODE_OPTIONS override', async () => {
  const script = `const fs=require('node:fs'),p=require('node:path'),m=p.join(process.env.XDG_STATE_HOME,'m');console.log(JSON.stringify({cwd:process.cwd(),existed:fs.existsSync(m)}));fs.writeFileSync(m,'x',{mode:0o600});`
  const limits = { directoryScope: 'a'.repeat(64) }
  const first = JSON.parse((await run(process.execPath, ['-e', script], {}, [], limits)).stdout)
  const second = JSON.parse((await run(process.execPath, ['-e', script], {}, [], limits)).stdout)
  const other = JSON.parse((await runner.run('hybrid-axi', 'other-user', process.execPath, ['-e', script], {}, [], limits)).stdout)
  expect(second).toEqual({ cwd: first.cwd, existed: false })
  expect(other.cwd).not.toBe(first.cwd)

  const controller = new AbortController()
  let started!: () => void
  const ready = new Promise<void>(r => { started = r })
  const held = run(process.execPath, ['-e', 'setInterval(()=>{},1000)'], {}, [], { directoryScope: 'b'.repeat(64), signal: controller.signal }, {}, [], started).catch(e => e)
  await ready
  try { await expect(run(process.execPath, ['-e', 'process.exit(0)'], {}, [], { directoryScope: 'b'.repeat(64) })).rejects.toMatchObject({ code: 'TOO_MANY_CALLS' }) }
  finally { controller.abort() }
  expect(await held).toMatchObject({ code: 'CANCELLED' })

  expect((await run(process.execPath, ['-e', 'console.log(process.env.PATH)'], { PATH: '/bad' }, [], {}, {}, [], undefined, adoPathPrefix)).stdout).toBe(`${adoPathPrefix}:${runtimePath}\n`)
  for (const bad of ['', '/tmp/ado-axi', `${adoPathPrefix}/..`]) {
    await expect(run(process.execPath, ['-e', 'process.exit(0)'], {}, [], {}, {}, [], undefined, bad)).rejects.toThrow('Unsupported runtime PATH prefix')
  }
  expect((await run(process.execPath, ['-e', 'console.log(process.env.NODE_OPTIONS)'], { NODE_OPTIONS: '--max-old-space-size=2048' }, [], { nodeHeapMiB: 512 })).stdout).toBe('--max-old-space-size=512\n')
})

test('output validation preserves native failures/signals/secrets and rejects malformed or flooded output', async () => {
  const validateJson = (s: string) => { JSON.parse(s) }
  expect(await run(process.execPath, ['-e', "process.stdout.write('{');process.exitCode=1"], {}, [], { validateOutput: validateJson })).toMatchObject({ stdout: '{', exitCode: 1 })
  await expect(run(process.execPath, ['-e', "require('node:fs').writeSync(1,'{');process.kill(process.pid,'SIGTERM')"], {}, [], { validateOutput: validateJson }))
    .rejects.toMatchObject({ code: 'PROCESS_SIGNAL', outputBytes: { stdout: 1, stderr: 0 } })
  await expect(run(process.execPath, ['-e', "process.stderr.write('CANARY-fail');process.exitCode=1"], {}, ['CANARY-fail'], { validateOutput: validateJson }))
    .rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  await expect(run(process.execPath, ['-e', "process.stdout.write('{')"], {}, [], { validateOutput: validateJson })).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  const big = await run(process.execPath, ['-e', `process.stdout.write(JSON.stringify('x'.repeat(${5 * 1024 * 1024})))`], {}, [], { validateOutput: validateJson })
  expect(big.truncated).toEqual({ stdout: true, stderr: false })
  await expect(run(process.execPath, ['-e', `process.stdout.write(Buffer.alloc(${runnerLimits.floodBytes},'x'))`], {}, [], { validateOutput: validateJson }))
    .rejects.toMatchObject({ code: 'OUTPUT_LIMIT' })
})

test('security: shell metacharacters, env/cwd isolation, process group, and private adapter file custody', async () => {
  const args = ['$(touch escaped)', '; touch escaped', '> escaped', '*', 'a b', '"quoted"']
  expect((await fake(['print', ...args])).stdout).toBe(args.join(' '))
  vi.stubEnv('ARTIUM_PARENT_ONLY', 'CANARY-parent')
  const env = JSON.parse((await fake(['env'], { ADAPTER_SETTING: 's', PATH: '/bad', HOME: '/bad' })).stdout)
  const dir = dirname(env.HOME)
  expect(env).toMatchObject({ ADAPTER_SETTING: 's', PATH: runtimePath, HOME: join(dir, 'home'), TMPDIR: join(dir, 'tmp'), NODE_OPTIONS: '--max-old-space-size=128' })
  expect(env).not.toHaveProperty('ARTIUM_PARENT_ONLY')
  await expect(stat(dir)).rejects.toMatchObject({ code: 'ENOENT' })

  const pg = JSON.parse((await run(process.execPath, ['-e', `const f=require('node:fs').readFileSync('/proc/self/stat','utf8').split(') ')[1].split(' ');console.log(JSON.stringify({pid:process.pid,group:Number(f[2])}))`], {}, [])).stdout)
  expect(pg.group).toBe(pg.pid)

  const fileRes = JSON.parse((await run(process.execPath, ['-e', `const fs=require('node:fs');console.log(JSON.stringify({p:fs.readFileSync('profile.json','utf8'),m:fs.statSync('profile.json').mode&0o777,cm:fs.statSync('.').mode&0o777}))`],
    {}, [], {}, {}, [{ name: 'profile.json', content: '{"s":true}' }])).stdout)
  expect(fileRes).toEqual({ p: '{"s":true}', m: 0o600, cm: 0o700 })
  for (const bad of ['', '../profile.json', '/data/profile.json', 'a\\b']) {
    await expect(run(process.execPath, ['-e', 'process.exit(0)'], {}, [], {}, {}, [{ name: bad, content: 'x' }])).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
  }
  await expect(run(process.execPath, ['-e', 'process.exit(0)'], {}, [], {}, {}, [{ name: 'p.json', content: '1' }, { name: 'p.json', content: '2' }])).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
})

test('protected result file, S4 private pipe, early bytePipe setup, and secret-output guards', async () => {
  let captured: Buffer | undefined
  const fileCall = await run(process.execPath, ['-e', "require('node:fs').writeFileSync(process.argv[2],Buffer.from([0,255,10]),{mode:0o600});console.log('ok')", '--'],
    {}, [], { protectedResult: { name: 'r.bin', flag: '--result-file', receive: b => { captured = b } } })
  expect(fileCall.stdout).toBe('ok\n')
  expect(captured).toEqual(Buffer.from([0, 255, 10]))
  for (const script of ["fs.writeFileSync(process.argv[2],'x',{mode:0o644})", "fs.symlinkSync('p.bin',process.argv[2])"]) {
    await expect(run(process.execPath, ['-e', `const fs=require('node:fs');${script}`, '--'], {}, [],
      { protectedResult: { name: 'r.bin', flag: '--result-file', receive: () => {} } }, {}, [{ name: 'p.bin', content: 'x' }])).rejects.toMatchObject({ code: 'TEMP_UNAVAILABLE' })
  }

  const binding = { origin: 'https://s.invalid', identity: 'a@pve', operation: 'op', request: 'r', actor: 'a', credentialRevision: 's:1' }
  const s4 = (mode: 'safe' | 'echo' | 'malformed') => {
    let payload: unknown
    const script = `const fs=require('node:fs'),v={version:1,binding:JSON.parse(process.env.B),payload:{value:process.env.C}},b=Buffer.from(JSON.stringify(v)),h=Buffer.alloc(4);h.writeUInt32BE(b.length);fs.writeSync(Number(process.env.PROXMOX_AXI_RESULT_FD),process.env.M==='malformed'?Buffer.from('bad'):Buffer.concat([h,b]));console.log(JSON.stringify({m:process.env.M==='echo'?process.env.C:'ok'}));`
    return run(process.execPath, ['-e', script], { B: JSON.stringify(binding), M: mode, C: 'CANARY-minted' }, [], {
      publicContent: s => Object.values(JSON.parse(s)) as string[],
      protectedPipe: { environment: 'PROXMOX_AXI_RESULT_FD', receive(bytes) { const r = proxmoxResult(bytes, binding); payload = r.payload; return r.secrets } },
    }).then(r => ({ r, payload }))
  }
  expect((await s4('safe')).payload).toEqual({ value: 'CANARY-minted' })
  await expect(s4('echo')).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })
  await expect(s4('malformed')).rejects.toMatchObject({ code: 'UNKNOWN_OUTCOME' })

  let resolveSetup!: () => void
  const setup = new Promise<void>(r => { resolveSetup = r })
  const received: Buffer[] = []
  const pipeScript = `const {Socket}=require('node:net'),ch=new Socket({fd:Number(process.env.TEST_BYTE_FD),readable:true,writable:true}),b=Buffer.from(JSON.stringify({secret:'CANARY-issued'})),h=Buffer.alloc(4);h.writeUInt32BE(b.length);require('node:fs').writeSync(Number(process.env.TEST_RESULT_FD),Buffer.concat([h,b]));ch.once('data',d=>{ch.end(d);process.stdout.write('safe')});`
  const pipeRes = await run(process.execPath, ['-e', pipeScript], {}, [], {
    publicContent: (a, b) => [a, b],
    protectedPipe: { environment: 'TEST_RESULT_FD', early: true, receive: () => { resolveSetup(); return ['CANARY-issued'] } },
    bytePipe: { environment: 'TEST_BYTE_FD', async connect(s) { await setup; s.end(Buffer.from([0, 255, 10])); for await (const c of s) received.push(Buffer.from(c)) } },
  })
  expect(pipeRes.stdout).toBe('safe')
  expect(Buffer.concat(received)).toEqual(Buffer.from([0, 255, 10]))
})

test('security: UTF-8 retention, canary leak/split/post-cap discard, interruption log, flood, heap, and Python RLIMIT_AS', async () => {
  expect((await fake(['print', '\uFEFFsynthetic'])).stdout).toBe('\uFEFFsynthetic')
  expect((await fake(['split', 'safe-☃', '6', 'stdout'])).stdout).toBe('safe-☃')
  expect((await run(fakeTool.executable, [...fakeTool.args, 'print', 'safe-☃'], {}, [], { outputBytesPerStream: 6 })).stdout).toBe('safe-')

  for (const form of ['raw', 'base64', 'base64url', 'url']) {
    await expect(fake(['leak', form], { ARTIUM_TEST_CANARY: 'CANARY+/=' }, ['CANARY+/='])).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT', source: 'artium-axi' })
  }
  await expect(fake(['split', 'CANARY-split', '5', 'stderr'], {}, ['CANARY-split'])).rejects.toMatchObject({ code: 'SECRET_IN_OUTPUT' })

  const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true)
  try {
    const postCap = await logRun({ requestId: 'r-trunc', tool: 't' }, () =>
      run(process.execPath, ['-e', `process.stdout.write('x'.repeat(4*1024*1024));process.stdout.write(process.env.C)`], { C: 'CANARY-hidden' }, ['CANARY-hidden'])).catch(e => e)
    expect(postCap).toMatchObject({ code: 'SECRET_IN_OUTPUT', truncated: { stdout: true, stderr: false } })
    expect(postCap).not.toHaveProperty('stdout')
    expect(JSON.stringify(stderrSpy.mock.calls)).not.toContain('CANARY')
  } finally { stderrSpy.mockRestore() }

  await expect(run(join(root, 'missing'), [], {}, [])).rejects.toMatchObject({ code: 'SPAWN_FAILED' })
  await expect(fake(['signal'])).rejects.toMatchObject({ code: 'PROCESS_SIGNAL' })
  await expect(run(fakeTool.executable, fakeTool.args, {}, [], { signal: AbortSignal.abort() })).rejects.toMatchObject({ code: 'CANCELLED' })
  await expect(run(process.execPath, ['-e', `process.stdout.write(Buffer.alloc(32*1024*1024));process.stderr.write(Buffer.alloc(32*1024*1024))`], {}, [])).rejects.toMatchObject({ code: 'OUTPUT_LIMIT' })
  await expect(run(process.execPath, ['-e', `const r=Array.from({length:24},()=>Array(1024*1024).fill(1));console.log(r.length)`], { NODE_OPTIONS: '--max-old-space-size=2048' }, [])).rejects.toMatchObject({ code: 'PROCESS_SIGNAL' })
  const py = await run('/usr/bin/python3', ['-c', `import resource\nprint(resource.getrlimit(resource.RLIMIT_AS))\ntry:\n bytearray(600*1024*1024)\nexcept MemoryError:\n print('memory refused')`], {}, [], { runtime: 'python' })
  expect(py.stdout).toBe('(536870912, 536870912)\nmemory refused\n')
}, 20_000)

test('a queued call runs in its own caller\'s context, not in the context of the call whose end admitted it', async () => {
  const caller = new AsyncLocalStorage<number>(), seen: (number | undefined)[] = []
  let release!: () => void; const busy = new Promise<void>(r => { release = r })
  const calls = Array.from({ length: runnerLimits.userCalls + 2 }, (_, i) => caller.run(i, () => runner.runManaged('synthetic-user', undefined, async () => { seen[i] = caller.getStore(); if (i < runnerLimits.userCalls) await busy })))
  release(); await Promise.all(calls)
  expect(seen).toEqual(calls.map((_, i) => i))
})
