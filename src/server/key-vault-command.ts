import { readFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { parseArgs } from 'node:util'
import Database from 'better-sqlite3'
import { ArtiumError } from '../shared/errors.js'
import { keyVaultCacheSeconds } from '../shared/key-vault.js'
import { Audit } from './audit/audit.js'
import { KeyVaultSecrets, type KeyVaultTransport } from './key-vault.js'
import { openStore } from './store/db.js'
import type { KeyProvider } from './store/key-provider.js'
import { KeyVaults } from './store/key-vaults.js'
import { acquireMaintenanceLock } from './store/maintenance-lock.js'

export const keyVaultUsage = `artium-axi-server key-vault set <name> --url <vault-url> --tenant <id> --client <id> [--client-secret-file <path> | --certificate-file <path> [--certificate-password-file <path>]] [--cache-seconds <0-300>] [--default]
  artium-axi-server key-vault <check|set-default|remove> <name>
  artium-axi-server key-vault list`

export const keyVaultHelp = `description: Manage Azure Key Vaults that hold tool secrets
usage: |
  ${keyVaultUsage}
commands:
  set: Add or update a vault; rerunning with the same settings changes nothing
  check: Authenticate as the app identity and confirm secret read access
  set-default: Use this vault for references that name no vault
  remove: Delete a vault and its stored client secret or certificate
  list: Show configured vaults without secrets
next: Stop the server before set, set-default or remove. check and list can run while it serves.
`

const usageError = () => new ArtiumError('INVALID_INPUT', 'Invalid key-vault command.', 'Run artium-axi-server key-vault --help.')

function file(path: string | undefined): string | undefined {
  if (path === undefined) return
  try { return readFileSync(path, 'utf8').replace(/\r?\n$/, '') }
  catch { throw new ArtiumError('INVALID_INPUT', 'A key-vault input file could not be read.', 'Check the file path and permissions.') }
}

function options(args: string[]) {
  try {
    return parseArgs({ args, allowPositionals: true, strict: true, options: {
      url: { type: 'string' }, tenant: { type: 'string' }, client: { type: 'string' }, 'client-secret-file': { type: 'string' },
      'certificate-file': { type: 'string' }, 'certificate-password-file': { type: 'string' }, 'cache-seconds': { type: 'string' }, default: { type: 'boolean' },
    } })
  } catch { throw usageError() }
}

export async function keyVaultCommand(args: string[], database: string, provider: KeyProvider, transport: KeyVaultTransport = {}): Promise<string> {
  const { values, positionals: [command, name, ...extra] } = options(args)
  const flags = Object.keys(values).length
  if (extra.length || (command === 'list' ? name !== undefined : !name) || (command !== 'set' && flags)) throw usageError()
  if (command === 'list' || command === 'check') {
    const db = new Database(database, { readonly: true, fileMustExist: true })
    try {
      const vaults = new KeyVaults(db, provider)
      if (command === 'list') return `vaults: ${JSON.stringify(vaults.list().map(({ revision: _, ...vault }) => vault))}\n`
      await new KeyVaultSecrets(vaults, transport).check(name!)
      return `check:\n  vault: ${name}\n  status: ok\n  access: secret read confirmed\n`
    } finally { db.close() }
  }
  if (command !== 'set' && command !== 'set-default' && command !== 'remove') throw usageError()
  const release = acquireMaintenanceLock(database)
  try {
    const db = openStore(database, provider)
    try {
      const vaults = new KeyVaults(db, provider)
      const status = new Audit(db, Date.now, () => {}).change({ event: 'admin-change', action: `key-vault-${command}`, targetId: name!,
        userId: null, tool: null, requestId: randomUUID(), clientAddress: null, outcome: 'success' }, () => {
        if (command === 'remove') return vaults.remove(name!)
        if (command === 'set-default') return vaults.setDefault(name!, null)
        const secretFile = values['client-secret-file']
        const certificateFile = values['certificate-file']
        const current = vaults.find(name)
        if (secretFile && certificateFile) throw usageError()
        const auth = secretFile ? 'secret' : certificateFile ? 'certificate' : current?.auth
        return vaults.save(name!, { url: values.url ?? current?.url, tenantId: values.tenant ?? current?.tenantId,
          clientId: values.client ?? current?.clientId, auth, clientSecret: file(secretFile), certificatePem: file(certificateFile),
          certificatePassword: file(values['certificate-password-file']),
          cacheSeconds: values['cache-seconds'] === undefined ? current?.cacheSeconds ?? keyVaultCacheSeconds : Number(values['cache-seconds']),
          default: values.default ?? false }, null)
      }).value
      return `key-vault:\n  vault: ${name}\n  status: ${status}\n`
    } finally { db.close() }
  } finally { release() }
}
