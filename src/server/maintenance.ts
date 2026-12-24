import { resolve } from 'node:path'
import { serverDefaults } from './config.js'
import { EnvironmentKeyProvider } from './store/key-provider.js'
import { rotateKey } from './store/rotate-key.js'
import { ArtiumError, errorResponse, errors } from '../shared/errors.js'
import { recoverAdministrator } from './auth/recover-admin.js'
import { backupStore, restoreStore } from './store/backup.js'
import { openRestoreReview } from './access-migration/restore-review.js'
import { readAccessExport, writeAccessExport } from './access-migration/access-export.js'
import { keyVaultCommand, keyVaultHelp } from './key-vault-command.js'
import { installTrustedCa, loadTrustedCa } from './trusted-ca.js'

const args = process.argv.slice(2), usage = 'artium-axi-server rotate-key --new-key-file <path>', recoveryUsage = 'artium-axi-server recover-admin --username <username> --password-file <path>'
const dbFile = () => resolve(process.env.ARTIUM_AXI_DATABASE_FILE ?? serverDefaults.database)
try {
  if (args.length === 1 && args[0] === '--help') {
    process.stdout.write('description: Store maintenance\ncommands:\n  backup: Take a consistent online backup\n  access-export: Export the access of the store being replaced, before a restore\n  restore: Restore offline into an empty new volume and invalidate saved sessions\n  rotate-key: Rotate the master key\n  key-vault: Manage Azure Key Vaults that hold tool secrets\n  recover-admin: Restore a local administrator and reset its password\nnext: Use artium-axi-server <command> --help.\n')
  } else if (args[0] === 'key-vault') {
    if (args.includes('--help')) process.stdout.write(keyVaultHelp)
    else { installTrustedCa(loadTrustedCa()); process.stdout.write(await keyVaultCommand(args.slice(1), dbFile(), new EnvironmentKeyProvider())) }
  } else if (args[0] === 'access-export') {
    const exportUsage = 'artium-axi-server access-export --out <path>'
    if (args.length === 2 && args[1] === '--help') process.stdout.write(`description: Export what every person can reach in the store being replaced, for the restore review\nusage: ${exportUsage}\nflags:\n  --out: Required new owner-only file in an existing protected directory\n  --help: Show help\nexample: ${exportUsage.replace('<path>', '/backups/access-export.json')}\nnext: Restore with artium-axi-server restore --from <backup> --access-export <path>.\n`)
    else {
      if (args.length !== 3 || args[1] !== '--out' || !args[2] || args[2].startsWith('-')) throw new ArtiumError('INVALID_INPUT', 'Invalid maintenance command.', exportUsage)
      const people = writeAccessExport(dbFile(), resolve(args[2]), new EnvironmentKeyProvider())
      process.stdout.write(`access-export:\n  status: completed\n  people: ${people}\nnext: Keep the export with the backup and restore with --access-export.\n`)
    }
  } else if (args[0] === 'backup' || args[0] === 'restore') {
    const command = args[0], flag = command === 'backup' ? '--out' : '--from', commandUsage = `artium-axi-server ${command} ${flag} <path>${command === 'restore' ? ' [--access-export <path>]' : ''}`
    if (args.length === 2 && args[1] === '--help') {
      process.stdout.write(`description: ${command === 'backup' ? 'Consistent online SQLite backup to a new owner-only sensitive file' : 'Stopped restore into an empty new volume with the matching master key; invalidate every saved login session'}\nusage: ${commandUsage}\nflags:\n  ${flag}: Required ${command === 'backup' ? 'new backup file in an existing protected directory' : 'backup file'}\n${command === 'restore' ? '  --access-export: Export of the store being replaced. Without it every open invitation is revoked and administrators confirm the people on each role.\n' : ''}  --help: Show help\nexample: artium-axi-server ${command} ${flag} /backups/pre-upgrade.db\nnext: Set ARTIUM_AXI_DATABASE_FILE and the matching master-key setting. Keep the master key separately.\n`)
    } else {
      const exportFile = command === 'restore' && args.length === 5 && args[3] === '--access-export' && args[4] && !args[4].startsWith('-') ? args[4] : undefined
      if ((args.length !== 3 && !exportFile) || args[1] !== flag || !args[2] || args[2].startsWith('-')) throw new ArtiumError('INVALID_INPUT', 'Invalid maintenance command.', commandUsage)
      const provider = new EnvironmentKeyProvider(), review = command === 'restore' ? readAccessExport(exportFile) : null
      const receipt = command === 'backup' ? await backupStore(dbFile(), args[2], provider) : restoreStore(args[2], dbFile(), provider, db => openRestoreReview(db, review))
      process.stdout.write(`${command}:\n  status: completed\n  key_id: ${JSON.stringify(receipt.key_id)}\nnext: ${command === 'backup' ? 'Record the image digest and key ID; retain the master key separately until this backup expires.' : 'Start the matching image with this new volume and key. Every user must sign in again. Only administrators can sign in until the restore review is finished on its Restore review page.'}\n`)
    }
  } else if (args.length === 2 && args[0] === 'recover-admin' && args[1] === '--help') {
    process.stdout.write(`description: Recover an existing local administrator offline\nusage: ${recoveryUsage}\nflags:\n  --username: Required existing local username\n  --password-file: Required UTF-8 file containing the exact new password\n  --help: Show help\nexample: artium-axi-server recover-admin --username synthetic-admin --password-file /run/secrets/recovery_password\nnext: Stop the server and take a backup. Set the local database and matching master-key environment settings.\n`)
  } else if (args.length === 2 && args[0] === 'rotate-key' && args[1] === '--help') {
    process.stdout.write(`description: Rotate the master key offline\nusage: ${usage}\nflags:\n  --new-key-file: Required raw 32-byte key file\n  --help: Show help\nexample: artium-axi-server rotate-key --new-key-file /run/secrets/new_master_key\nnext: Stop the server and take a backup before rotation.\n`)
  } else if (args[0] === 'recover-admin') {
    if (args.length !== 5 || args[1] !== '--username' || !args[2] || args[3] !== '--password-file' || !args[4]) throw new ArtiumError('INVALID_INPUT', 'Invalid recovery command.', recoveryUsage)
    const userId = await recoverAdministrator(dbFile(), new EnvironmentKeyProvider(), args[2], args[4])
    process.stdout.write(`recovery:\n  user_id: ${JSON.stringify(userId)}\n  status: password-change-required\nnext: Restart the server, sign in with the recovery password and change it.\n`)
  } else {
    if (args.length !== 3 || args[0] !== 'rotate-key' || args[1] !== '--new-key-file' || !args[2] || args[2].startsWith('-')) throw new ArtiumError('INVALID_INPUT', 'Invalid maintenance command.', `${usage} or ${recoveryUsage}`)
    const receipt = rotateKey(dbFile(), new EnvironmentKeyProvider(), new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY_FILE: args[2] }))
    process.stdout.write(`rotation:\n  old_key_id: ${JSON.stringify(receipt.old_key_id)}\n  new_key_id: ${JSON.stringify(receipt.new_key_id)}\nnext: Switch the mounted startup key to the new key and restart. Check every adapter before retiring the old key. Keep the old key until its backups expire.\n`)
  }
} catch (error) {
  const safe = error instanceof ArtiumError ? error : new ArtiumError(args[0] === 'backup' ? 'BACKUP_FAILED' : args[0] === 'access-export' ? 'INTERNAL_ERROR' : args[0] === 'restore' ? 'RESTORE_FAILED' : args[0] === 'recover-admin' ? 'RECOVERY_FAILED' : 'ROTATION_FAILED')
  process.stdout.write(`error:\n${Object.entries(errorResponse(safe, 'maintenance').error).map(([k, v]) => `  ${k}: ${JSON.stringify(v)}`).join('\n')}\n`)
  process.exitCode = errors[safe.code].exitCode
}
