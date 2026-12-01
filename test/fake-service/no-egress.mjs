import { appendFileSync } from 'node:fs'

const log = process.env.ARTIUM_TEST_EGRESS_LOG
if (!log) throw new Error('Expected an egress log path')
globalThis.fetch = async input => {
  appendFileSync(log, `${new Request(input).url}\n`)
  throw new Error('Network egress is refused in this test')
}
