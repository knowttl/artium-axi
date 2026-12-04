import { randomUUID } from 'node:crypto'
import { watch } from 'node:fs'
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, onTestFinished, test, vi } from 'vitest'
import { findMarkedProcesses, killMarkedProcesses, testWorkerMarkerPrefix } from '../../../scripts/test-gate.js'
import { runnerLimits } from '../config.js'
import { fakeTool } from '../../../test/fake-tool/tool.js'
import { Runner } from './runner.js'

let fixture: string
let root: string
let runner: Runner
let marker: string
beforeEach(async () => {
  fixture = await mkdtemp(join(tmpdir(), 'artium-lifecycle-test-'))
  root = join(fixture, 'calls')
  runner = await Runner.create(root)
  marker = `${testWorkerMarkerPrefix}${randomUUID()}`
})
afterEach(async () => {
  vi.useRealTimers()
  try {
    try {
      await runner.shutdown()
      expect(await readdir(root)).toEqual([])
    } finally {
      await killMarkedProcesses(marker)
    }
  } finally {
    await rm(fixture, { recursive: true, force: true })
  }
})

// Watch before spawning, so the test waits for actual readiness rather than elapsed time.
function start(mode: string, options = {}, args: string[] = []) {
  const path = join(fixture, 'ready.json')
  let watcher: ReturnType<typeof watch>
  let rejectReady: (error: unknown) => void
  const ready = new Promise<{ parent: number, child?: number, bytes?: number }>((resolve, reject) => {
    rejectReady = reject
    watcher = watch(fixture, async (_event, name) => {
      if (name !== 'ready.json') return
      watcher.close()
      try { resolve(JSON.parse(await readFile(path, 'utf8'))) } catch (error) { reject(error) }
    })
  })
  const result = runner.run('synthetic-user', fakeTool.executable, [...fakeTool.args, mode, ...args], {
    ARTIUM_TEST_READY_FILE: path, ARTIUM_TEST_CLEANUP_FILE: join(fixture, 'cleanup'),
    ARTIUM_TEST_WORKER_MARKER: marker,
  }, [], options)
  const settled = result.catch(error => {
    watcher.close()
    rejectReady(error)
    return error
  })
  return { ready, result: settled }
}

async function state(pid: number): Promise<string | undefined> {
  try { return (await readFile(`/proc/${pid}/stat`, 'utf8')).split(') ')[1].split(' ')[0] }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    return undefined
  }
}

test('security timeout terminates an ordinary descendant and reaps the leader', async () => {
  const call = start('child', { timeoutMs: 1000 })
  const pids = await call.ready
  expect((await call.result).code).toBe('TIMEOUT')
  expect(await state(pids.parent)).toBeUndefined()
  expect([undefined, 'Z']).toContain(await state(pids.child!))
}, 10_000)

test('security disconnect cancellation escalates to SIGKILL when SIGTERM is ignored', async () => {
  const controller = new AbortController()
  const call = start('sleep', { signal: controller.signal }, ['60000', 'ignore-term'])
  const pids = await call.ready
  controller.abort()
  expect((await call.result).code).toBe('CANCELLED')
  expect(await state(pids.parent)).toBeUndefined()
})

test('shutdown cancels an active child, reaps it and refuses further admission', async () => {
  const call = start('sleep', {}, ['60000'])
  const pids = await call.ready
  await runner.shutdown()
  expect((await call.result).code).toBe('CANCELLED')
  expect(await state(pids.parent)).toBeUndefined()
  await expect(runner.run('synthetic-user', fakeTool.executable, fakeTool.args, {}, []))
    .rejects.toMatchObject({ code: 'RUNNER_CLOSED' })
})

test.each(['disconnect', 'shutdown', 'timeout'])('%s allows cleanup beyond the default termination grace', async cause => {
  const controller = new AbortController()
  const call = start('cleanup', { terminationGraceMs: 12_000, signal: controller.signal,
    timeoutMs: cause === 'timeout' ? 1_000 : 60_000 })
  const pids = await call.ready
  if (cause === 'disconnect') controller.abort()
  if (cause === 'shutdown') await runner.shutdown()
  expect((await call.result).code).toBe(cause === 'timeout' ? 'TIMEOUT' : 'CANCELLED')
  expect(await readFile(join(fixture, 'cleanup'), 'utf8')).toBe('deleted')
  expect(await state(pids.parent)).toBeUndefined()
})

test('normal leader exit still terminates surviving group descendants', async () => {
  const call = start('child-exit')
  const pids = await call.ready
  expect((await call.result).exitCode).toBe(0)
  expect(await state(pids.parent)).toBeUndefined()
  expect([undefined, 'Z']).toContain(await state(pids.child!))
})

test.each(['ignore', 'pipes'])('escaped sessions remain outside containment without holding cancellation open: %s', async mode => {
  const controller = new AbortController()
  const call = start('descendant', { signal: controller.signal }, mode === 'pipes' ? ['pipes'] : [])
  const pids = await call.ready
  try {
    controller.abort()
    expect((await call.result).code).toBe('CANCELLED')
    expect(await state(pids.parent)).toBeUndefined()
    expect(await state(pids.child!)).not.toBeUndefined()
    expect(await state(pids.child!)).not.toBe('Z')
  } finally {
    try { process.kill(-pids.child!, 'SIGKILL') } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error }
  }
})

test('teardown kills a detached child spawned before readiness is written', async () => {
  const readyPath = join(fixture, 'ready.json')
  const controller = new AbortController()
  const pending = runner.run('synthetic-user', fakeTool.executable, [...fakeTool.args, 'descendant', 'no-ready'], {
    ARTIUM_TEST_READY_FILE: readyPath,
    ARTIUM_TEST_WORKER_MARKER: marker,
  }, [], { signal: controller.signal }).catch(error => error)
  const strays = await new Promise<ReturnType<typeof findMarkedProcesses>>((resolve, reject) => {
    const check = () => {
      const found = findMarkedProcesses(marker, { exact: true })
      if (found.length === 0) return
      clearInterval(poll); clearTimeout(timer); resolve(found)
    }
    const poll = setInterval(check, 20)
    const timer = setTimeout(() => { clearInterval(poll); reject(new Error('Detached child did not appear')) }, 10_000)
    check()
  })
  const expectedMarker = marker
  onTestFinished(async () => {
    expect(findMarkedProcesses(expectedMarker, { exact: true })).toEqual([])
    await expect.poll(async () => [undefined, 'Z'].includes(await state(strays[0].pid)), { timeout: 5_000, interval: 20 }).toBe(true)
  })
  controller.abort()
  expect((await pending).code).toBe('CANCELLED')
  await expect(readFile(readyPath, 'utf8')).rejects.toMatchObject({ code: 'ENOENT' })
  expect(strays).toHaveLength(1)
})

test('startup removes abandoned call directories and symlinks without following them', async () => {
  await runner.shutdown()
  const outside = join(fixture, 'outside')
  await mkdir(outside)
  await writeFile(join(outside, 'keep'), 'synthetic')
  await mkdir(join(root, 'artium-call-abandoned'))
  await writeFile(join(root, 'artium-call-abandoned', 'cache'), 'synthetic')
  await symlink(outside, join(root, 'artium-call-link'))
  runner = await Runner.create(root)
  expect(await readFile(join(outside, 'keep'), 'utf8')).toBe('synthetic')
  expect(await readdir(root)).toEqual([])
})

test('security resident buffers can exceed the Node heap bound and require a container bound', async () => {
  const controller = new AbortController()
  const call = start('memory', { signal: controller.signal }, ['192'])
  const allocated = await call.ready
  controller.abort()
  expect(allocated.bytes).toBe(192 * 1024 * 1024)
  expect((await call.result).code).toBe('CANCELLED')
})

// TD-058: exercise admission through real child calls; only the wait clock is fake.
function occupy(users: string[]) {
  return users.map(user => {
    const controller = new AbortController()
    const result = runner.run(user, fakeTool.executable, [...fakeTool.args, 'sleep', '60000'], {}, [],
      { signal: controller.signal }).catch(error => error)
    return { controller, result }
  })
}

function print(user = 'a', signal?: AbortSignal) {
  return runner.run(user, fakeTool.executable, [...fakeTool.args, 'print', 'admitted'], {}, [], { signal })
}

test('fourth concurrent user call succeeds', async () => {
  occupy(['a', 'a', 'a'])
  await expect(print())
    .resolves.toMatchObject({ exitCode: 0, stdout: 'admitted' })
})

test('delegated calls leave runner capacity for their creator', async () => {
  const latch = () => {
    let resolve!: () => void
    const promise = new Promise<void>(done => { resolve = done })
    return { promise, resolve }
  }
  const release = [latch(), latch()]
  const started = [latch(), latch()]
  const calls = release.map((gate, index) => runner.runManaged('a', undefined, async () => {
    started[index].resolve()
    await gate.promise
  }, true))
  await Promise.all(started.map(gate => gate.promise))
  let admitted = false
  const pending = runner.runManaged('a', undefined, async () => { admitted = true; return 'delegated' }, true)
  await expect(runner.runManaged('a', undefined, async () => 'owner')).resolves.toBe('owner')
  expect(admitted).toBe(false)
  release[0].resolve()
  await calls[0]
  await expect(pending).resolves.toBe('delegated')
  release[1].resolve()
  await calls[1]
})

test('fifth call waits and runs when a slot frees within the bound', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const calls = occupy(['a', 'a', 'a', 'a'])
  const pending = print()
  await vi.advanceTimersByTimeAsync(runnerLimits.admissionWaitMs - 1)
  calls[0].controller.abort()
  await expect(calls[0].result).resolves.toMatchObject({ code: 'CANCELLED' })
  await expect(pending).resolves.toMatchObject({ stdout: 'admitted' })
})

test.each([
  { name: 'fifth user call', users: ['a', 'a', 'a', 'a'], user: 'a' },
  { name: 'ninth global call across users', users: ['a', 'a', 'a', 'a', 'b', 'b', 'b', 'b'], user: 'c' },
])('$name is refused only when its queue wait expires', async ({ users, user }) => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  occupy(users)
  let outcome = 'waiting'
  const pending = print(user).then(() => { outcome = 'admitted' }, error => { outcome = error.code })
  await vi.advanceTimersByTimeAsync(runnerLimits.admissionWaitMs - 1)
  expect(outcome).toBe('waiting')
  await vi.advanceTimersByTimeAsync(1)
  await pending
  expect(outcome).toBe('TOO_MANY_CALLS')
})

test('cancelled queued call releases no active slot and the next waiter can run', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const calls = occupy(['a', 'a', 'a', 'a'])
  const controller = new AbortController()
  const cancelled = print('a', controller.signal).catch(error => error)
  controller.abort()
  await expect(cancelled).resolves.toMatchObject({ code: 'CANCELLED' })
  const next = print().catch(error => error)
  await vi.advanceTimersByTimeAsync(runnerLimits.admissionWaitMs)
  await expect(next).resolves.toMatchObject({ code: 'TOO_MANY_CALLS' })
  const admitted = print()
  calls[0].controller.abort()
  await expect(admitted).resolves.toMatchObject({ stdout: 'admitted' })
})

test.each([
  { name: 'with spare global capacity', users: ['a', 'a', 'a', 'a'] },
  { name: 'when a global slot frees', users: ['a', 'a', 'a', 'a', 'b', 'b', 'b', 'b'] },
])('a user-limited waiter does not block another user $name', async ({ users }) => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const calls = occupy(users)
  let firstOutcome = 'waiting'
  const first = print('a').then(result => { firstOutcome = 'admitted'; return result })
  const second = print('c')
  calls[4]?.controller.abort()
  await expect(second).resolves.toMatchObject({ stdout: 'admitted' })
  expect(firstOutcome).toBe('waiting')
  calls[0].controller.abort()
  await expect(first).resolves.toMatchObject({ stdout: 'admitted' })
})

test('shutdown rejects queued calls without spawning them', async () => {
  occupy(['a', 'a', 'a', 'a'])
  const queued = print().catch(error => error)
  await runner.shutdown()
  await expect(queued).resolves.toMatchObject({ code: 'RUNNER_CLOSED' })
  await expect(print()).rejects.toMatchObject({ code: 'RUNNER_CLOSED' })
})
