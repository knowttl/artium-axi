import { expect, test } from 'vitest'
import { runSuccessSchema } from '../../src/shared/api.js'
import { withAzureGateway } from '../fixtures/azure-gateway.js'

const args = ['api', 'PATCH', '/subscriptions/synthetic-subscription/resourceGroups/single-write', '--api-version', '2022-12-01',
  '--body', '{"tags":{"synthetic":"yes"}}']

test('an ARM api write sends once with the write switch off and a read-only instance refuses it', async () => {
  await withAzureGateway(async ({ run, send, db }) => {
    db.exec("UPDATE tools SET native_settings = '{}' WHERE name = 'az-axi'")
    db.exec("UPDATE credentials SET read_only = 1 WHERE tool = 'az-axi'")
    expect((await run(args)).json()).toMatchObject({ error: { code: 'FLAG_BLOCKED' } })
    expect(JSON.parse(await send('/__evidence')).mutations).toBe(0)
    db.exec("UPDATE credentials SET read_only = 0 WHERE tool = 'az-axi'")
    const response = await run(args)
    expect(response.statusCode).toBe(200)
    expect(runSuccessSchema.parse(response.json()).exitCode).toBe(0)
    const evidence = JSON.parse(await send('/__evidence'))
    expect(evidence.mutations).toBe(1)
    expect(evidence.requests.at(-1)).toMatchObject({ method: 'PATCH', body: { tags: { synthetic: 'yes' } } })
    expect(db.prepare("SELECT action FROM audit WHERE event = 'run-terminal' ORDER BY id DESC LIMIT 1").get()).toEqual({ action: 'unknown' })
  })
})
