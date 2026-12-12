import inventory from '../../tools/inventories/gitea-axi.json' with { type: 'json' }
import { giteaTransferOperations, giteaTransferBytes } from './cli-api.js'

export { giteaTransferOperations, giteaTransferBytes }
export const giteaWriteOperations = [...inventory.apiRoutes.filter(route => route.effect === 'write').map(route => route.operation),
  ...giteaTransferOperations]
