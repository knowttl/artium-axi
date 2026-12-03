import { cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { request } from 'node:https'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { createTestCertificates } from './certificates.js'
import { createFakeService, type FakeService } from './server.mjs'

const CLOSE_DEADLINE_MS = 5_000

type Endpoint = {
  port: number
  hosts: string[]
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
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    await Promise.race([
      service.close(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Fake service did not close within ${deadlineMs}ms`))
        }, deadlineMs)
      }),
    ])
  } finally {
    if (timer) clearTimeout(timer)
  }
}

export async function withFakeService(check: (fixture: {
  directory: string
  port: number
  send: (path: string, method?: string, trusted?: boolean) => Promise<string>
}) => Promise<void>, onHeldRequest?: () => void, endpoint: Endpoint = { port: 0, hosts: ['localhost'] }) {
  const directory = mkdtempSync(join(tmpdir(), 'artium-tls-'))
  let service: FakeService | undefined
  try {
    prepareCertificates(directory, endpoint.hosts)
    service = await createFakeService({ certs: directory, port: endpoint.port, onHeldRequest })
    await check({ directory, port: service.port, send: makeSend(directory, service.port) })
  } finally {
    try {
      if (service) await closeWithDeadline(service)
    } finally {
      rmSync(directory, { recursive: true, force: true })
    }
  }
}
