import { randomUUID } from 'node:crypto'
import { watch } from 'node:fs'
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { killMarkedProcesses, testWorkerMarkerPrefix } from '../../../scripts/test-gate.js'
import { runnerLimits } from '../config.js'
import { fakeTool } from '../../../test/fake-tool/tool.js'
import { Runner } from './runner.js'

let fixture: string, root: string, runner: Runner, marker: string
beforeEach(async () => {
  fixture = await mkdtemp(join(tmpdir(), 'artium-lifecycle-test-'))
  root = join(fixture, 'calls')
  runner = await Runner.create(root)
  marker = `${testWorkerMarkerPrefix}${randomUUID()}`
})
afterEach(async () => {
  vi.useRealTimers()
  try {
    try { await runner.shutdown(); expect(await readdir(root)).toEqual([]) }
    finally { await killMarkedProcesses(marker) }
  } finally { await rm(fixture, { recursive: true, force: true }) }
})

function start(mode: string, options = {}, args: string[] = []) {
  const path = join(fixture, 'ready.json')
  let watcher: ReturnType<typeof watch>, rejectReady: (error: unknown) => void
  const ready = new Promise<{ parent: number, child?: number, bytes?: number }>((resolve, reject) => {
    rejectReady = reject
    watcher = watch(fixture, async (_e, name) => {
      if (name !== 'ready.json') return
      watcher.close()
      try { resolve(JSON.parse(await readFile(path, 'utf8'))) } catch (e) { reject(e) }
    })
  })
  const settled = runner.run('hybrid-axi', 'synthetic-user', fakeTool.executable, [...fakeTool.args, mode, ...args], {
    ARTIUM_TEST_READY_FILE: path, ARTIUM_TEST_CLEANUP_FILE: join(fixture, 'cleanup'), ARTIUM_TEST_WORKER_MARKER: marker,
  }, [], options).catch(e => { watcher.close(); rejectReady(e); return e })
  return { ready, result: settled }
}

async function state(pid: number): Promise<string | undefined> {
  try { return (await readFile(`/proc/${pid}/stat`, 'utf8')).split(') ')[1].split(' ')[0] }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; return undefined }
}

test('security: timeout reaps descendants, disconnect escalates to SIGKILL, and cleanup grace runs', async () => {
  const timed = start('child', { timeoutMs: 1000 })
  const tPids = await timed.ready
  expect((await timed.result).code).toBe('TIMEOUT')
  expect(await state(tPids.parent)).toBeUndefined()
  expect([undefined, 'Z']).toContain(await state(tPids.child!))

  const c1 = new AbortController()
  const ignored = start('sleep', { signal: c1.signal }, ['60000', 'ignore-term'])
  const iPids = await ignored.ready
  c1.abort()
  expect((await ignored.result).code).toBe('CANCELLED')
  expect(await state(iPids.parent)).toBeUndefined()

  const c2 = new AbortController()
  const clean = start('cleanup', { terminationGraceMs: 12_000, signal: c2.signal })
  await clean.ready
  c2.abort()
  expect((await clean.result).code).toBe('CANCELLED')
  expect(await readFile(join(fixture, 'cleanup'), 'utf8')).toBe('deleted')

  const normal = start('child-exit')
  const nPids = await normal.ready
  expect((await normal.result).exitCode).toBe(0)
  expect([undefined, 'Z']).toContain(await state(nPids.child!))
}, 15_000)

test('startup purges abandoned dirs/symlinks without following and shutdown cancels active & queued calls', async () => {
  await runner.shutdown()
  const outside = join(fixture, 'outside')
  await mkdir(outside); await writeFile(join(outside, 'keep'), 'synthetic')
  await mkdir(join(root, 'artium-call-abandoned')); await symlink(outside, join(root, 'artium-call-link'))
  runner = await Runner.create(root)
  expect(await readFile(join(outside, 'keep'), 'utf8')).toBe('synthetic')
  expect(await readdir(root)).toEqual([])

  const active = start('sleep', {}, ['60000'])
  const pids = await active.ready
  await runner.shutdown()
  expect((await active.result).code).toBe('CANCELLED')
  expect(await state(pids.parent)).toBeUndefined()
  await expect(runner.run('hybrid-axi', 'synthetic-user', fakeTool.executable, fakeTool.args, {}, [])).rejects.toMatchObject({ code: 'RUNNER_CLOSED' })
})

test('admission limits per-user/global slots, delegates without starving creator, and handles queue wait/cancellation', async () => {
  const latch = () => { let resolve!: () => void; return { promise: new Promise<void>(r => { resolve = r }), resolve } }
  const rel = [latch(), latch()], started = [latch(), latch()]
  const delCalls = rel.map((g, i) => runner.runManaged('a', undefined, async () => { started[i].resolve(); await g.promise }, true))
  await Promise.all(started.map(g => g.promise))
  let admitted = false
  const pendingDel = runner.runManaged('a', undefined, async () => { admitted = true; return 'delegated' }, true)
  await expect(runner.runManaged('a', undefined, async () => 'owner')).resolves.toBe('owner')
  expect(admitted).toBe(false)
  rel[0].resolve(); await delCalls[0]; await expect(pendingDel).resolves.toBe('delegated'); rel[1].resolve(); await delCalls[1]

  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const occupy = (users: string[]) => users.map(u => {
    const controller = new AbortController()
    const result = runner.run('hybrid-axi', u, fakeTool.executable, [...fakeTool.args, 'sleep', '60000'], {}, [], { signal: controller.signal }).catch(e => e)
    return { controller, result }
  })
  const print = (u = 'a', signal?: AbortSignal) => runner.run('hybrid-axi', u, fakeTool.executable, [...fakeTool.args, 'print', 'ok'], {}, [], { signal })
  const calls = occupy(['a', 'a', 'a', 'a'])
  const otherUser = print('c')
  await expect(otherUser).resolves.toMatchObject({ stdout: 'ok' })
  const qCtrl = new AbortController()
  const qCancelled = print('a', qCtrl.signal).catch(e => e)
  qCtrl.abort()
  await expect(qCancelled).resolves.toMatchObject({ code: 'CANCELLED' })
  const timedOut = print('a').catch(e => e)
  await vi.advanceTimersByTimeAsync(runnerLimits.admissionWaitMs)
  await expect(timedOut).resolves.toMatchObject({ code: 'TOO_MANY_CALLS' })
  const next = print('a')
  calls[0].controller.abort()
  await expect(next).resolves.toMatchObject({ stdout: 'ok' })
})
