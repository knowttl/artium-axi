import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { FakeTokenTransport, azureTestTenant as tenantId } from '../../../test/fixtures/azure-token-transport.js'
import { azureCommandResources, AzureTokenCache } from './azure-token-cache.js'
import type { AzureTokenIdentity } from './azure-token-cache.js'
import type { AzureResource } from './azure-tokens.js'

const identity = { id: 'synthetic-azure', revision: 1,
  credential: { tenantId, clientId: '22222222-2222-4222-8222-222222222222',
    auth: 'secret', clientSecret: 'CANARY-AZURE-CACHE-SECRET' } } satisfies AzureTokenIdentity

describe('Azure resource token cache', () => {
  beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(new Date('2026-01-01T00:00:00Z')) })
  afterEach(() => { vi.useRealTimers() })

  it('coalesces simultaneous reads, separates identities, and refreshes below the 5-minute margin', async () => {
    const net = new FakeTokenTransport()
    const cache = new AzureTokenCache(net)
    const plan = azureCommandResources('group list')
    const calls = await Promise.all(Array.from({ length: 6 }, () => cache.acquire(identity, plan)))
    expect(calls.every(t => t.arm?.accessToken === 'CANARY-AZURE-ACCESS-TOKEN')).toBe(true)
    await vi.advanceTimersByTimeAsync(3300_000)
    await cache.acquire(identity, plan)
    expect(net.requests).toHaveLength(1)
    await vi.advanceTimersByTimeAsync(1)
    net.response = { ...net.response, access_token: 'CANARY-REFRESHED' }
    const refreshed = await Promise.all([cache.acquire(identity, plan), cache.acquire(identity, plan)])
    expect(refreshed.map(t => t.arm?.accessToken)).toEqual(['CANARY-REFRESHED', 'CANARY-REFRESHED'])
    expect(net.requests).toHaveLength(2)
    await cache.acquire({ ...identity, id: 'other' }, plan)
    expect(net.requests).toHaveLength(3)
  })

  it('selects reviewed audiences, handles optional Graph failure, skips help, and rejects unknown commands/resources', async () => {
    expect(azureCommandResources('rbac list', { principal: 's@e.invalid' })).toEqual({ required: ['arm', 'graph'], optional: [] })
    expect(azureCommandResources('api', { resource: 'logs' })).toEqual({ required: ['logs'], optional: [] })
    expect(() => azureCommandResources('unknown command')).toThrow(expect.objectContaining({ code: 'FLAG_BLOCKED' }))
    const net = new FakeTokenTransport()
    const cache = new AzureTokenCache(net)
    expect(await cache.acquire(identity, azureCommandResources('group list', { help: 'true' }))).toEqual({})
    await expect(cache.acquire(identity, { required: ['arm', 'custom' as AzureResource], optional: [] })).rejects.toMatchObject({ code: 'CREDENTIAL_INVALID' })
    expect(net.requests).toHaveLength(0)

    const post = net.sendPostRequestAsync.bind(net)
    net.sendPostRequestAsync = async (url, opts) => {
      if (new URLSearchParams(opts?.body).get('scope') === 'https://graph.microsoft.com/.default') throw new Error('DENIED')
      return post(url, opts)
    }
    const rbac = cache.acquire(identity, azureCommandResources('rbac list'))
    await vi.advanceTimersByTimeAsync(750)
    expect(Object.keys(await rbac)).toEqual(['arm'])
  })

  it('evicts old revisions and discards in-flight acquisitions after credential replacement', async () => {
    const net = new FakeTokenTransport()
    const post = net.sendPostRequestAsync.bind(net)
    let release!: () => void
    const held = new Promise<void>(r => { release = r })
    net.sendPostRequestAsync = async (url, opts) => {
      if (new URLSearchParams(opts?.body).get('client_secret') === identity.credential.clientSecret) await held
      return post(url, opts)
    }
    const cache = new AzureTokenCache(net)
    const plan = azureCommandResources('group list')
    const old = cache.acquire(identity, plan)
    const rejected = expect(old).rejects.toMatchObject({ code: 'REVISION_CONFLICT' })
    cache.replace(identity.id, 2)
    const replacement: AzureTokenIdentity = { ...identity, revision: 2, credential: { ...identity.credential, auth: 'secret', clientSecret: 'CANARY-NEW' } }
    await cache.acquire(replacement, plan)
    release()
    await rejected
    await expect(cache.acquire(identity, plan)).rejects.toMatchObject({ code: 'REVISION_CONFLICT' })
    expect(net.requests).toHaveLength(2)
  })

  it('bounds stalled acquisitions, aborts fetch on deadline, and backs off two retries', async () => {
    const net = new FakeTokenTransport()
    net.failure = 'CANARY-FAIL'
    const cache = new AzureTokenCache(net)
    const plan = azureCommandResources('group list')
    const retried = Promise.allSettled([cache.acquire(identity, plan), cache.acquire(identity, plan)])
    await vi.advanceTimersByTimeAsync(0)
    expect(net.requests).toHaveLength(1)
    await vi.advanceTimersByTimeAsync(250)
    expect(net.requests).toHaveLength(2)
    await vi.advanceTimersByTimeAsync(500)
    expect((await retried).map(r => r.status)).toEqual(['rejected', 'rejected'])
    expect(net.requests).toHaveLength(3)

    let aborted = false
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, opts) => {
      if (opts?.method === 'GET') { const r = await net.sendGetRequestAsync(String(input)); return new Response(JSON.stringify(r.body), { status: r.status }) }
      return new Promise((_, reject) => { opts!.signal!.addEventListener('abort', () => { aborted = true; reject(new Error('ABORT')) }, { once: true }) })
    })
    try {
      const stalled = new AzureTokenCache().acquire(identity, plan)
      const rej = expect(stalled).rejects.toMatchObject({ code: 'UPSTREAM_NETWORK_FAILED' })
      await vi.advanceTimersByTimeAsync(10_000)
      await rej
      expect(aborted).toBe(true)
      expect(vi.getTimerCount()).toBe(0)
    } finally { fetchSpy.mockRestore() }
  })
})
