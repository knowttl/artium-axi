import type { IncomingMessage, ServerResponse } from 'node:http'
export function shodanWrites(record: (request: object) => void, notifyHeldRequest?: () => void): (req: IncomingMessage, res: ServerResponse, url: URL) => boolean
