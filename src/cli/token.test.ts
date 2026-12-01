import { expect, test } from 'vitest'
import { tokenCommand } from './token.js'

test.each([
  { selections: ['--exact', 'awx-axi:*'] },
  { selections: ['--exact', 'awx-axi:job *'] },
  { selections: ['--command', 'awx-axi:job *', '--exact', 'awx-axi:user *'] },
  { selections: ['--command', 'az-axi:security alert list *'] },
])('wildcard selections are refused before authentication (R12, R25): $selections', async ({ selections }) => {
  await expect(tokenCommand(['create', '--label', 'Synthetic', '--expires', '2030-01-01T00:00:00Z', ...selections], () => undefined))
    .rejects.toMatchObject({ code: 'INVALID_INPUT', message: 'Wildcards are not supported yet.', next: 'Select exact commands or use --tool for tool-wide access.' })
})

test.each([
  { selections: ['--tool', 'gitea-axi', '--instance', 'lab'] },
  { selections: ['--tool', 'gitea-axi', '--instance', 'falcon-axi:lab'] },
])('instance picks need the tool:name form and a selected tool: $selections', async ({ selections }) => {
  await expect(tokenCommand(['create', '--label', 'Synthetic', '--expires', '2030-01-01T00:00:00Z', ...selections], () => undefined))
    .rejects.toMatchObject({ code: 'INVALID_INPUT' })
})

test('an API write selection needs a writable token before authentication', async () => {
  await expect(tokenCommand(['create', '--label', 'Synthetic', '--expires', '2030-01-01T00:00:00Z', '--api-write', 'falcon-axi:identity graphql'], () => undefined))
    .rejects.toMatchObject({ code: 'INVALID_INPUT', message: 'API write selections need a writable token.', next: 'Add --write.' })
})

test('token help describes read and write API selections', async () => {
  let text = ''
  await tokenCommand(['create', '--help'], value => { text += value })
  expect(text).toContain('[--api-write <tool:command>]')
  expect(text).toContain('API, raw, native and passthrough picks are read-only; --api-write selects one that may send writes and requires --write.')
})
