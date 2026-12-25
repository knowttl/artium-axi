import { expect, test } from 'vitest'
import { nativeSettingsSchemas } from './api.js'
import { shodanOperationCatalogues } from './shodan-operations.js'

const schema = nativeSettingsSchemas['shodan-axi']

// Literal on purpose. An operation the pinned shodan-axi adds or drops changes what an administrator can allow, so it belongs here only after a review.
const reviewed = {
  streams: ['OP-046', 'OP-047', 'OP-048', 'OP-049', 'OP-050', 'OP-051', 'OP-052', 'OP-053', 'OP-065', 'OP-067', 'OP-068', 'OP-069'],
  scans: ['OP-009'],
  writes: ['OP-013', 'OP-015', 'OP-016', 'OP-019', 'OP-020', 'OP-021', 'OP-070', 'OP-022', 'OP-023', 'OP-024', 'OP-027', 'OP-028', 'OP-030', 'OP-037', 'OP-038'],
  exports: ['CLI-005', 'CLI-020'],
}

test.each(Object.entries(reviewed))('the %s catalogue offers exactly the reviewed operations, and its allowedOperations list accepts them', (category, ids) => {
  expect(shodanOperationCatalogues[category as keyof typeof reviewed].map(operation => operation.id).sort()).toEqual([...ids].sort())
  expect(schema.safeParse({ allowedOperations: { [category]: ids } }).success).toBe(true)
})

test('every category of allowed operations is reviewed', () => { expect(Object.keys(shodanOperationCatalogues).sort()).toEqual(Object.keys(reviewed).sort()) })
