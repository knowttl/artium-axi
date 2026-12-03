import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { request } from 'node:https'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { createTestCertificates } from './certificates.js'
import { createFakeService, type FakeService } from './server.mjs'

type Endpoint = {
  port: number
  hosts: string[]
}

type SharedState = {
  service: FakeService
  certDirectory: string
  busy: boolean
}

let sharedEnabled = false
const shared = new Map<string, SharedState>()
const sharedStarting = new Map<string, Promise<SharedState>>()

function endpointKey(endpoint: Endpoint) {
  return JSON.stringify({ port: endpoint.port, hosts: endpoint.hosts })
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

async function ensureShared(endpoint: Endpoint): Promise<SharedState> {
  const key = endpointKey(endpoint)
  const existing = shared.get(key)
  if (existing) return existing
  const pending = sharedStarting.get(key)
  if (pending) return pending
  const starting = (async () => {
    const certDirectory = mkdtempSync(join(tmpdir(), 'artium-tls-shared-'))
    try {
      prepareCertificates(certDirectory, endpoint.hosts)
      const service = await createFakeService({ certs: certDirectory, port: endpoint.port })
      const state: SharedState = { service, certDirectory, busy: false }
      shared.set(key, state)
      return state
    } catch (error) {
      rmSync(certDirectory, { recursive: true, force: true })
      throw error
    } finally {
      sharedStarting.delete(key)
    }
  })()
  sharedStarting.set(key, starting)
  return starting
}

export function enableSharedFakeService() {
  sharedEnabled = true
}

export async function closeSharedFakeService() {
  sharedEnabled = false
  const pending = [...sharedStarting.values()]
  sharedStarting.clear()
  if (pending.length) await Promise.all(pending.map(item => item.catch(() => {})))
  const entries = [...shared.values()]
  shared.clear()
  for (const current of entries) {
    try {
      await current.service.close()
    } finally {
      rmSync(current.certDirectory, { recursive: true, force: true })
    }
  }
}

export async function withFakeService(check: (fixture: {
  directory: string
  port: number
  send: (path: string, method?: string, trusted?: boolean) => Promise<string>
}) => Promise<void>, onHeldRequest?: () => void, endpoint: Endpoint = { port: 0, hosts: ['localhost'] }) {
  if (sharedEnabled) {
    const state = await ensureShared(endpoint)
    if (!state.busy) {
      state.busy = true
      const directory = mkdtempSync(join(tmpdir(), 'artium-tls-'))
      try {
        cpSync(state.certDirectory, directory, { recursive: true })
        state.service.reset({ onHeldRequest })
        await check({ directory, port: state.service.port, send: makeSend(directory, state.service.port) })
      } finally {
        state.service.reset()
        state.busy = false
        rmSync(directory, { recursive: true, force: true })
      }
      return
    }
  }
  const directory = mkdtempSync(join(tmpdir(), 'artium-tls-'))
  let service: FakeService | undefined
  try {
    prepareCertificates(directory, endpoint.hosts)
    service = await createFakeService({ certs: directory, port: endpoint.port, onHeldRequest })
    await check({ directory, port: service.port, send: makeSend(directory, service.port) })
  } finally {
    if (service) await service.close()
    rmSync(directory, { recursive: true, force: true })
  }
}
