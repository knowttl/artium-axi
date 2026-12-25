import { afterEach, expect, test } from 'vitest'
import type { Client } from './http.js'
import { shodanWrite } from './shodan.js'

const exitCode = process.exitCode
afterEach(() => { process.exitCode = exitCode })

const step = (status: string, more: object = {}) => ({ operation: 'OP-015', target: 'alert-a', status, ...more })
const args = ['alert', 'remove', 'alert-a', '--allow-operation', 'OP-015', '--accept-unknown-cost', '--query-credit-budget', '1', '--max-requests', '3', '--execute', '--confirm', '00000000-0000-4000-8000-000000000001', '--json']
const refused = step('refused', { changed: false, upstreamStatus: 403, reason: 'HTTP 403' }), notSent = step('not-sent', { changed: false, reason: 'Request could not be completed' }), uncertain = step('failed', { recovery: 'Read the alert before retrying' })

test.each([
  ['completed', { steps: [step('verified')] }, 0],
  ['REFUSED', { completed: [], refused, unsent: [], steps: [refused] }, 1],
  ['NOT_SENT', { completed: [], notSent, unsent: [], steps: [notSent] }, 1],
  ['OUTCOME_UNKNOWN', { completed: [], uncertain, unsent: [], steps: [uncertain] }, 1],
  ['READBACK_UNVERIFIED', { completed: [], unsent: [], steps: [step('failed')] }, 1],
])('a write that ends as %s is printed as it is and sets the exit code', async (status, rest, code) => {
  process.exitCode = 0
  const answer = { status, ...rest }, printed: string[] = []
  const client = { ensureFreshSession: async () => {}, transferSession: (run: (token: string) => unknown) => run('token'), request: async () => answer } as unknown as Client
  expect(await shodanWrite(args, () => client, (_stream, text) => { printed.push(text) })).toBe(true)
  expect(JSON.parse(printed.join(''))).toEqual(answer)
  expect(process.exitCode).toBe(code)
})
