import shodanInventory from '../../tools/inventories/shodan-axi.json' with { type: 'json' }

export interface ShodanOperation { id: string, label: string }
const unique = (items: ShodanOperation[]) => [...new Map(items.map(i => [i.id, i])).values()]
const confirmed = (kind: string) => shodanInventory.confirmedWrites.filter(e => e.kind === kind)

/** The stream a scan that waits for its results also opens. */
export const shodanCollectionStream = 'OP-046'
/** The operations each Shodan category of `allowedOperations` may list. Confirmed writes may also list any code a write command needs. */
export const shodanOperationCatalogues: Record<'streams' | 'scans' | 'writes' | 'exports', readonly ShodanOperation[]> = {
  streams: shodanInventory.streamCommands.filter(e => /^OP-\d{3}$/.test(e.operation)).flatMap(e => [e.operation, ...e.selectors].map(id => ({ id, label: e.command }))),
  scans: [{ id: 'OP-009', label: 'scan submit' }],
  writes: unique(confirmed('write').flatMap(e => e.grants.map(id => ({ id, label: e.command })))),
  exports: confirmed('export').map(e => ({ id: e.grants[0]!, label: e.command })),
}
