import type { Server } from 'node:https'

export interface FakeServiceOptions {
  certs?: string
  port?: number
  host?: string
  onHeldRequest?: () => void
}

export interface FakeService {
  readonly server: Server
  readonly port: number
  close: () => Promise<void>
}

export function createFakeService(options?: FakeServiceOptions): Promise<FakeService>
