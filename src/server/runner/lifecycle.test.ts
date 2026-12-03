import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, readFileSync, rmSync, watch, writeFileSync } from 'node:fs'
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { cleanupOwnedProcesses, findOwnedProcesses, signalOwnedProcess } from '../../../test/fake-service/shodan-worker.cases.js'
import { runnerLimits } from '../config.js'
import { fakeTool } from '../../../test/fake-tool/tool.js'
import { Runner } from './runner.js'

let fixture: string
let root: string
let runner: Runner
let observedPreReadinessChildPid: number | undefined

async function createLifecycleFixture() {
  const dir = await mkdtemp(join(tmpdir(), 'artium-lifecycle-test-'))
  const callsRoot = join(dir, 'calls')
  const instance = await Runner.create(callsRoot)
  const ownerMarker = `artium-lifecycle-owner=${randomUUID()}`
  const ownerArg = `--owner-marker=${ownerMarker}`
  const cleanup = () => cleanupOwnedProcesses(ownerMarker)
  const run = (executable: string, args: string[], env: Record<string, string> = {}, options = {}, user = 'synthetic-user') => {
    const markedArgs = executable === fakeTool.executable && args[0] === fakeTool.args[0]
      ? [args[0], ownerArg, ...args.slice(1)]
      : args
    return instance.run(user, executable, markedArgs, env, [], options)
  }
  return { dir, callsRoot, runner: instance, ownerMarker, cleanup, run }
}

let activeFixture: Awaited<ReturnType<typeof createLifecycleFixture>>

afterEach(async () => {
  const pid = observedPreReadinessChildPid
  observedPreReadinessChildPid = undefined
  if (pid === undefined) return
  try {
    expect([undefined, 'Z']).toContain(await state(pid))
  } finally {
    signalOwnedProcess(pid, activeFixture.ownerMarker, 'SIGKILL')
  }
})

beforeEach(async () => {
  activeFixture = await createLifecycleFixture()
  fixture = activeFixture.dir
  root = activeFixture.callsRoot
  runner = activeFixture.runner
})
afterEach(async () => {
  vi.useRealTimers()
  await runner.shutdown()
  await activeFixture.cleanup()
  try {
    expect(await readdir(root)).toEqual([])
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
  const result = activeFixture.run(fakeTool.executable, [...fakeTool.args, mode, ...args], {
    ARTIUM_TEST_READY_FILE: path, ARTIUM_TEST_CLEANUP_FILE: join(fixture, 'cleanup'),
  }, options)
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
    const code = (error as NodeJS.ErrnoException).code
    if (code !== 'ENOENT' && code !== 'ESRCH') throw error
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
    await activeFixture.cleanup()
  }
})

test('escaped session teardown stops a detached child spawned before readiness is written', async () => {
  const readyPath = join(fixture, 'ready.json')
  let settledError: Error | undefined
  const call = activeFixture.run(fakeTool.executable, [...fakeTool.args, 'descendant'], {
    ARTIUM_TEST_READY_FILE: readyPath,
    ARTIUM_TEST_HOLD_BEFORE_READY: '1',
  }).then(
    value => {
      settledError = new Error(`Fake tool exited before detached child was observed (${value.exitCode})`)
      return value
    },
    error => {
      settledError = error instanceof Error ? error : new Error(String(error))
      return error
    },
  )
  const deadline = Date.now() + 5_000
  let parentPid: number | undefined
  let childPid: number | undefined
  while (Date.now() < deadline) {
    if (settledError) throw settledError
    const { owned } = findOwnedProcesses(activeFixture.ownerMarker)
    parentPid = owned.find(entry => entry.cmdline.includes('fake-axi.mjs'))?.pid
    childPid = owned.find(entry => !entry.cmdline.includes('fake-axi.mjs'))?.pid
    if (parentPid !== undefined && childPid !== undefined) break
    await new Promise<void>(resolve => setImmediate(resolve))
  }
  expect(parentPid).toBeTypeOf('number')
  expect(childPid).toBeTypeOf('number')
  expect(await readdir(fixture)).not.toContain('ready.json')
  expect(signalOwnedProcess(parentPid!, activeFixture.ownerMarker, 'SIGKILL')).toBe(true)
  await call
  expect(await state(parentPid!)).toBeUndefined()
  observedPreReadinessChildPid = childPid
  expect(await state(observedPreReadinessChildPid!)).not.toBeUndefined()
  expect(await state(observedPreReadinessChildPid!)).not.toBe('Z')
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

function occupy(users: string[]) {
  return users.map(user => {
    const controller = new AbortController()
    const result = activeFixture.run(fakeTool.executable, [...fakeTool.args, 'sleep', '60000'], {},
      { signal: controller.signal }, user).catch(error => error)
    return { controller, result }
  })
}

function print(user = 'a', signal?: AbortSignal) {
  return activeFixture.run(fakeTool.executable, [...fakeTool.args, 'print', 'admitted'], {}, { signal }, user)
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

test('ownership scan excludes PF_KTHREAD and zombies while keeping live empty-cmdline children of PID 2', async () => {
  const procRoot = join(fixture, 'proc')
  const writeProc = async (pid: number, comm: string, stateChar: string, ppid: number, flags: number, cmdline: string) => {
    const dir = join(procRoot, String(pid))
    await mkdir(dir, { recursive: true })
    await writeFile(join(dir, 'stat'), `${pid} (${comm}) ${stateChar} ${ppid} ${pid} ${pid} 0 -1 ${flags} 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0`)
    await writeFile(join(dir, 'cmdline'), cmdline)
  }
  const marker = activeFixture.ownerMarker
  await writeProc(1001, 'node', 'R', 2, 0x00400000, '')
  await writeProc(1002, 'kworker/0:1', 'I', 1, 0x04208060, '')
  await writeProc(1003, 'node', 'Z', 1000, 0x00400000, `node\0--owner-marker=${marker}\0`)
  await writeProc(1004, 'node', 'S', 2, 0x00400000, `node\0--owner-marker=${marker}\0`)

  const initial = findOwnedProcesses(marker, procRoot)
  expect(initial.owned.map(entry => entry.pid)).toEqual([1004])
  expect(initial.transientEmpty).toEqual([1001])

  const killed: number[] = []
  let turns = 0
  await cleanupOwnedProcesses(marker, {
    procRoot,
    deadlineMs: 500,
    kill: pid => {
      killed.push(pid)
      rmSync(join(procRoot, String(pid)), { recursive: true, force: true })
    },
    yieldTurn: async () => {
      turns += 1
      if (turns === 1) {
        await writeFile(join(procRoot, '1001', 'cmdline'), `node\0--owner-marker=${marker}\0`)
      }
      await new Promise<void>(resolve => setImmediate(resolve))
    },
  })
  expect(killed).toEqual([1004, 1001])
  expect(findOwnedProcesses(marker, procRoot)).toEqual({ owned: [], transientEmpty: [] })

  await writeProc(1005, 'node', 'R', 2, 0x00400000, `node\0--owner-marker=${marker}\0`)
  const retriedKills: number[] = []
  let cmdlineReads = 0
  await cleanupOwnedProcesses(marker, {
    procRoot,
    deadlineMs: 500,
    readFile: filePath => {
      if (filePath === join(procRoot, '1005', 'cmdline')) {
        cmdlineReads += 1
        if (cmdlineReads === 2) return ''
      }
      return readFileSync(filePath, 'utf8')
    },
    kill: pid => {
      retriedKills.push(pid)
      rmSync(join(procRoot, String(pid)), { recursive: true, force: true })
    },
  })
  expect(cmdlineReads).toBeGreaterThanOrEqual(3)
  expect(retriedKills).toEqual([1005])
  expect(findOwnedProcesses(marker, procRoot)).toEqual({ owned: [], transientEmpty: [] })

  await writeProc(1006, 'node', 'R', 2, 0x00400000, `node\0--owner-marker=${marker}\0`)
  const quiescenceKills: number[] = []
  let spawnedOnExit = false
  await cleanupOwnedProcesses(marker, {
    procRoot,
    deadlineMs: 500,
    readFile: filePath => {
      if (!spawnedOnExit && filePath === join(procRoot, '1006', 'stat')) {
        spawnedOnExit = true
        rmSync(join(procRoot, '1006'), { recursive: true, force: true })
        const childDir = join(procRoot, '1007')
        mkdirSync(childDir, { recursive: true })
        writeFileSync(join(childDir, 'stat'), '1007 (node) S 2 1007 1007 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0')
        writeFileSync(join(childDir, 'cmdline'), `node\0--owner-marker=${marker}\0`)
      }
      return readFileSync(filePath, 'utf8')
    },
    kill: pid => {
      quiescenceKills.push(pid)
      rmSync(join(procRoot, String(pid)), { recursive: true, force: true })
    },
  })
  expect(quiescenceKills).toEqual([1007])
  expect(findOwnedProcesses(marker, procRoot)).toEqual({ owned: [], transientEmpty: [] })
})

test('signaling refuses to signal a PID whose cmdline does not carry the fixture marker', async () => {
  const otherMarker = `artium-other-owner=${randomUUID()}`
  const unrelated = spawn(process.execPath, ['-e', 'setInterval(() => {}, 60000)', '--', `--owner-marker=${otherMarker}`], {
    detached: true,
    stdio: 'ignore',
  })
  unrelated.unref()
  try {
    expect(unrelated.pid).toBeTypeOf('number')
    expect(signalOwnedProcess(unrelated.pid!, activeFixture.ownerMarker, 'SIGKILL')).toBe(false)
    expect(await state(unrelated.pid!)).not.toBeUndefined()
    expect(await state(unrelated.pid!)).not.toBe('Z')
  } finally {
    await cleanupOwnedProcesses(otherMarker)
  }

  const procRoot = join(fixture, 'proc-reuse')
  const pidDir = join(procRoot, '2001')
  await mkdir(pidDir, { recursive: true })
  await writeFile(join(pidDir, 'stat'), '2001 (node) S 1 2001 2001 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0')
  await writeFile(join(pidDir, 'cmdline'), `node\0--owner-marker=${activeFixture.ownerMarker}\0`)
  expect(findOwnedProcesses(activeFixture.ownerMarker, procRoot).owned.map(entry => entry.pid)).toEqual([2001])

  await writeFile(join(pidDir, 'cmdline'), 'node\0unrelated-worker.mjs\0')
  const readOrder: string[] = []
  const signaled: number[] = []
  expect(signalOwnedProcess(2001, activeFixture.ownerMarker, 'SIGKILL', {
    procRoot,
    readFile: filePath => {
      readOrder.push(filePath.endsWith('/stat') ? 'stat' : 'cmdline')
      return readFileSync(filePath, 'utf8')
    },
    kill: pid => { signaled.push(pid) },
  })).toBe(false)
  expect(readOrder).toEqual(['stat', 'cmdline'])
  expect(signaled).toEqual([])
})
