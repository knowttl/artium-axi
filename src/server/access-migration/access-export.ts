import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { ArtiumError } from '../../shared/errors.js'
import { createServerAdapters } from '../adapters/all.js'
import { AzureTokenCache } from '../adapters/azure-token-cache.js'
import { createCredentialStore, openStore } from '../store/db.js'
import type { KeyProvider } from '../store/key-provider.js'
import { acquireMaintenanceLock } from '../store/maintenance-lock.js'
import { SshHosts } from '../store/ssh-hosts.js'
import { accessExportSchema, buildAccessExport, type AccessExport } from './restore-review.js'

// The offline export step of the restore procedure (proposal section 7.3). It runs with the server stopped, holds the writer lock, and never runs a tool or decrypts a secret.
const noSecrets = { getCredential: async () => { throw new ArtiumError('INTERNAL_ERROR', 'The access export never reads a secret.') } }

/** Writes the export of the store at `databaseFile` to a new owner-only file. Returns how many people it covers. */
export async function writeAccessExport(databaseFile: string, output: string, provider: KeyProvider): Promise<number> {
  const release = acquireMaintenanceLock(databaseFile), db = openStore(databaseFile, provider)
  try {
    const toolLog = (tool: string, file = 'writes.log') => join(dirname(databaseFile), 'tool-logs', tool, file)
    const sshHosts = new SshHosts(db, { getKey: () => { throw new ArtiumError('INTERNAL_ERROR') } })
    const adapters = await createServerAdapters({ db, store: createCredentialStore(db, provider), sshHosts, source: noSecrets, environment: process.env, azureTokens: new AzureTokenCache(), toolLog, vectraWriteLog: toolLog('vectra-axi'), kubernetesRequests: toolLog('kubernetes-axi', 'workflow') })
    const exported = buildAccessExport(db, { adapters, sshHosts, environment: process.env })
    writeFileSync(output, `${JSON.stringify(exported)}\n`, { mode: 0o600, flag: 'wx' })
    return exported.people.length
  } finally { db.close(); release() }
}
/** Reads an export for a restore, or null when the restore has none. */
export function readAccessExport(file: string | undefined): AccessExport | null {
  if (file === undefined) return null
  const parsed = accessExportSchema.safeParse((() => { try { return JSON.parse(readFileSync(file, 'utf8')) as unknown } catch { return undefined } })())
  if (!parsed.success) throw new ArtiumError('RESTORE_FAILED', 'The access export is missing or not an Artium access export.')
  return parsed.data
}
