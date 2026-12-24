import { expect, test } from 'vitest'
import { nativeSettingsSchemas } from './api.js'
import { shodanOperationCatalogues } from './shodan-operations.js'

const schema = nativeSettingsSchemas['shodan-axi']

test.each(Object.entries(shodanOperationCatalogues))('the %s catalogue offers only operations its allowedOperations list accepts', (category, operations) => {
  const ids = operations.map(operation => operation.id)
  expect(ids.length).toBeGreaterThan(0)
  expect(new Set(ids).size).toBe(ids.length)
  expect(schema.safeParse({ allowedOperations: { [category]: ids } }).success).toBe(true)
})
