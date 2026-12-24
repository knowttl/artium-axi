import type { Server } from 'node:tls'
import type { VendorRequest } from '../pin-parity/harness.js'
export type DirectoryEntry = { dn: string, attributes: Record<string, string[]> }
export type DirectorySearch = { base: string, scope: number, sizeLimit: number, filter: string, filterTag: number, attributes: string[], controls: string[], matches: (entry: DirectoryEntry) => boolean }
export function matches(entry: DirectoryEntry, tag: number, value: Buffer): boolean
export function createLdapDirectory(certificate: { key: Buffer, cert: Buffer }, answer: (search: DirectorySearch) => DirectoryEntry[], record: (request: VendorRequest) => void): Server
