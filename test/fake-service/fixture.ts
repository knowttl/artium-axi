import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { request } from 'node:https'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { createTestCertificates } from './certificates.js'
import { createFakeService, type FakeService } from './server.mjs'

const CLOSE_DEADLINE_MS = 5_000
const realSetTimeout = globalThis.setTimeout
const realClearTimeout = globalThis.clearTimeout

type Endpoint = {
  port: number
  hosts: string[]
}

let vitestOnTestFinished: ((fn: () => void | Promise<void>) => void) | null | undefined

async function registerTestCleanup(cleanup: () => void | Promise<void>) {
  if (!process.env.VITEST) return
  if (vitestOnTestFinished === undefined) {
    try {
      const vitest = await import('vitest')
      vitestOnTestFinished = vitest.onTestFinished
    } catch {
      vitestOnTestFinished = null
    }
  }
  if (!vitestOnTestFinished) return
  try {
    vitestOnTestFinished(cleanup)
  } catch {
    return
  }
}

function prepareCertificates(directory: string, hosts: string[]) {
  const preparedCertificates = process.env.ARTIUM_TEST_PREBUILT_CERTS
  if (preparedCertificates && hosts.length === 1 && hosts[0] === 'localhost') {
    cpSync(preparedCertificates, directory, { recursive: true })
  } else {
    createTestCertificates(directory, hosts)
  }
}

function makeSend(directory: string, port: number) {
  const ca = readFileSync(join(directory, 'ca.crt'))
  return (path: string, method = 'GET', trusted = true) => new Promise<string>((resolve, reject) => {
    const req = request({ hostname: 'localhost', port, path, method, agent: false,
      headers: { authorization: 'Bearer CANARY-synthetic' },
      ...(trusted ? { ca } : {}),
    }, response => {
      let body = ''
      response.on('data', chunk => { body += chunk })
      response.on('end', () => resolve(body))
    })
    req.on('error', reject)
    req.setTimeout(3000, () => req.destroy(new Error('Synthetic request timed out')))
    req.end()
  })
}

async function closeWithDeadline(service: FakeService, deadlineMs = CLOSE_DEADLINE_MS) {
  let timer: ReturnType<typeof realSetTimeout> | undefined
  try {
    await Promise.race([
      service.close(),
      new Promise<never>((_, reject) => {
        timer = realSetTimeout(() => {
          reject(new Error(`Fake service did not close within ${deadlineMs}ms`))
        }, deadlineMs)
      }),
    ])
  } finally {
    if (timer) realClearTimeout(timer)
  }
}

export async function withFakeService(check: (fixture: {
  directory: string
  port: number
  send: (path: string, method?: string, trusted?: boolean) => Promise<string>
}) => Promise<void>, onHeldRequest?: () => void, endpoint: Endpoint = { port: 0, hosts: ['localhost'] }) {
  const directory = mkdtempSync(join(tmpdir(), 'artium-tls-'))
  let service: FakeService | undefined
  let cleanedUp = false
  let settledInFinally = false
  let cleanupPromise: Promise<void> | undefined

  const cleanup = () => {
    if (cleanupPromise) return cleanupPromise
    cleanedUp = true
    cleanupPromise = (async () => {
      try {
        if (service) await closeWithDeadline(service)
      } finally {
        rmSync(directory, { recursive: true, force: true })
      }
    })()
    return cleanupPromise
  }

  await registerTestCleanup(() => (settledInFinally ? undefined : cleanup()))

  try {
    prepareCertificates(directory, endpoint.hosts)
    const created = await createFakeService({ certs: directory, port: endpoint.port, onHeldRequest })
    service = created
    if (cleanedUp) {
      await closeWithDeadline(created)
      return
    }
    await check({ directory, port: created.port, send: makeSend(directory, created.port) })
  } finally {
    try {
      await cleanup()
    } finally {
      settledInFinally = true
    }
  }
}
