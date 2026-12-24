import { expect, test } from 'vitest'
import { runCli } from '../src/cli/commands.js'

interface ParityOperation {
  id: number
  domain: string
  operation: string
  command: string[]
  removed?: true
}

const PARITY_MATRIX_82: readonly ParityOperation[] = [
  // Domain 1: Admin Overview (1 op)
  { id: 1, domain: 'Admin Overview', operation: 'Admin overview dashboard', command: ['admin', 'overview'] },

  // Domain 2: Users & User Sessions (11 ops)
  { id: 2, domain: 'Users', operation: 'List/filter users', command: ['admin', 'users', 'list'] },
  { id: 3, domain: 'Users', operation: 'Get user detail & effective tools', command: ['admin', 'users', 'show'] },
  { id: 4, domain: 'Users', operation: 'Create local user', command: ['admin', 'users', 'create'] },
  { id: 5, domain: 'Users', operation: 'Update user', command: ['admin', 'users', 'update'] },
  { id: 6, domain: 'Users', operation: 'Assign/replace direct user roles', command: ['admin', 'users', 'roles'], removed: true },
  { id: 7, domain: 'Users', operation: 'Unlock locked-out user', command: ['admin', 'users', 'unlock'] },
  { id: 8, domain: 'Users', operation: 'Reset local user password', command: ['admin', 'users', 'reset-password'] },
  { id: 9, domain: 'Users', operation: 'Archive user', command: ['admin', 'users', 'archive'] },
  { id: 10, domain: 'Users', operation: 'List user active sessions', command: ['admin', 'users', 'sessions'] },
  { id: 11, domain: 'Users', operation: 'Revoke one user session', command: ['admin', 'users', 'revoke-session'] },
  { id: 12, domain: 'Users', operation: 'Revoke all sessions for a user', command: ['admin', 'users', 'revoke-sessions'] },

  // Domain 3: Roles & Permissions (10 ops)
  { id: 13, domain: 'Roles', operation: 'List roles', command: ['admin', 'roles', 'list'] },
  { id: 14, domain: 'Roles', operation: 'Get role detail', command: ['admin', 'roles', 'show'] },
  { id: 15, domain: 'Roles', operation: 'List role members', command: ['admin', 'roles', 'members'] },
  { id: 16, domain: 'Roles', operation: 'Create role', command: ['admin', 'roles', 'create'] },
  { id: 17, domain: 'Roles', operation: 'Rename role', command: ['admin', 'roles', 'rename'] },
  { id: 18, domain: 'Roles', operation: 'Delete role', command: ['admin', 'roles', 'delete'] },
  { id: 19, domain: 'Roles', operation: 'Set role granted tools', command: ['admin', 'roles', 'tools'], removed: true },
  { id: 20, domain: 'Roles', operation: 'Scope role instances for a tool', command: ['admin', 'roles', 'instances'], removed: true },
  { id: 21, domain: 'Roles', operation: 'Toggle role Raw API grant for a tool', command: ['admin', 'roles', 'raw-api'], removed: true },
  { id: 22, domain: 'Roles', operation: 'Toggle role write grant for a tool', command: ['admin', 'roles', 'writes'], removed: true },

  // Domain 4: Tools, Write Access, Raw API & Native Settings (9 ops)
  { id: 23, domain: 'Tools', operation: 'List all tools with admin status', command: ['admin', 'tools', 'list'] },
  { id: 24, domain: 'Tools', operation: 'Show tool admin configuration', command: ['admin', 'tools', 'show'] },
  { id: 25, domain: 'Tools', operation: 'Discover tool credential schema', command: ['admin', 'tools', 'schema'] },
  { id: 26, domain: 'Tools', operation: 'Enable/disable tool or update native settings', command: ['admin', 'tools', 'enable'] },
  { id: 27, domain: 'Tools', operation: 'Configure write access', command: ['admin', 'tools', 'write-access'] },
  { id: 28, domain: 'Tools', operation: 'Configure per-user tool grants', command: ['admin', 'tools', 'user-grants'], removed: true },
  { id: 29, domain: 'Tools', operation: 'Set tool Raw API mode', command: ['admin', 'tools', 'raw-api'] },
  { id: 30, domain: 'Tools', operation: 'Set tool Raw API route allowlists', command: ['admin', 'tools', 'raw-api-routes'] },
  { id: 31, domain: 'Tools', operation: 'Test tool credentials', command: ['admin', 'tools', 'test'] },

  // Domain 5: Tool Instances & Credentials (9 ops)
  { id: 32, domain: 'Instances', operation: 'List tool instances', command: ['admin', 'instances', 'list'] },
  { id: 33, domain: 'Instances', operation: 'Show instance detail & public metadata', command: ['admin', 'instances', 'show'] },
  { id: 34, domain: 'Instances', operation: 'Create instance with credential', command: ['admin', 'instances', 'create'] },
  { id: 35, domain: 'Instances', operation: 'Update instance flags', command: ['admin', 'instances', 'update'] },
  { id: 36, domain: 'Instances', operation: 'Save/patch or replace instance credential', command: ['admin', 'instances', 'credential'] },
  { id: 37, domain: 'Instances', operation: 'Delete instance', command: ['admin', 'instances', 'delete'] },
  { id: 38, domain: 'Instances', operation: 'Test instance connection', command: ['admin', 'instances', 'test'] },
  { id: 39, domain: 'Instances', operation: 'Save AWX controller origin', command: ['admin', 'instances', 'awx-origin'] },
  { id: 40, domain: 'Instances', operation: 'Connect GitHub via Device Flow', command: ['admin', 'instances', 'gh-connect'] },

  // Domain 6: Certificates & TLS Trust (5 ops)
  { id: 41, domain: 'Certificates', operation: 'List trusted certificates', command: ['admin', 'certs', 'list'] },
  { id: 42, domain: 'Certificates', operation: 'Inspect upstream TLS certificate chain', command: ['admin', 'certs', 'inspect'] },
  { id: 43, domain: 'Certificates', operation: 'Trust inspected certificate', command: ['admin', 'certs', 'trust'] },
  { id: 44, domain: 'Certificates', operation: 'Adopt inspected certificate hostname', command: ['admin', 'certs', 'use-name'] },
  { id: 45, domain: 'Certificates', operation: 'Remove trusted certificate', command: ['admin', 'certs', 'remove'] },

  // Domain 7: SSO Providers & Role Rules (7 ops)
  { id: 46, domain: 'SSO', operation: 'List SSO providers', command: ['admin', 'sso', 'providers', 'list'] },
  { id: 47, domain: 'SSO', operation: 'Create SSO provider', command: ['admin', 'sso', 'providers', 'create'] },
  { id: 48, domain: 'SSO', operation: 'Update SSO provider settings', command: ['admin', 'sso', 'providers', 'update'] },
  { id: 49, domain: 'SSO', operation: 'Read/save SSO provider credential', command: ['admin', 'sso', 'providers', 'credential'] },
  { id: 50, domain: 'SSO', operation: 'Enable/disable SSO provider', command: ['admin', 'sso', 'providers', 'enable'] },
  { id: 51, domain: 'SSO', operation: 'List/create/update/delete SSO role rules', command: ['admin', 'sso', 'rules', 'list'] },
  { id: 52, domain: 'SSO', operation: 'Inspect users matching an SSO role rule', command: ['admin', 'sso', 'rules', 'matches'] },

  // Domain 8: SSO Invitations (4 ops)
  { id: 53, domain: 'SSO Invitations', operation: 'List invitations', command: ['admin', 'sso', 'invitations', 'list'] },
  { id: 54, domain: 'SSO Invitations', operation: 'Create invitation', command: ['admin', 'sso', 'invitations', 'create'] },
  { id: 55, domain: 'SSO Invitations', operation: 'Resend invitation', command: ['admin', 'sso', 'invitations', 'resend'] },
  { id: 56, domain: 'SSO Invitations', operation: 'Revoke invitation', command: ['admin', 'sso', 'invitations', 'revoke'] },

  // Domain 9: Delegated Token Administration (3 ops)
  { id: 57, domain: 'Delegated Tokens', operation: 'Read/update delegation policy', command: ['admin', 'tokens', 'settings'] },
  { id: 58, domain: 'Delegated Tokens', operation: 'List all users delegated tokens', command: ['admin', 'tokens', 'list'] },
  { id: 59, domain: 'Delegated Tokens', operation: 'Revoke one or all delegated tokens', command: ['admin', 'tokens', 'revoke'] },

  // Domain 10: SSH Administration & SSH Audit (5 ops)
  { id: 60, domain: 'SSH', operation: 'List/save/delete SSH hosts', command: ['admin', 'ssh', 'hosts', 'list'] },
  { id: 61, domain: 'SSH', operation: 'Save SSH host credential binding', command: ['admin', 'ssh', 'bindings', 'save'] },
  { id: 62, domain: 'SSH', operation: 'Save per-user SSH host grant', command: ['admin', 'ssh', 'grants', 'save'], removed: true },
  { id: 63, domain: 'SSH', operation: 'List/save/delete SSH credentials', command: ['admin', 'ssh', 'credentials', 'list'] },
  { id: 64, domain: 'SSH', operation: 'Read/export SSH execution & connection audit', command: ['admin', 'ssh', 'audit', 'list'] },

  // Domain 11: Global Audit Log & Export (2 ops)
  { id: 65, domain: 'Audit', operation: 'Query audit log with filters', command: ['admin', 'audit', 'list'] },
  { id: 66, domain: 'Audit', operation: 'Export audit log to private 0600 file', command: ['admin', 'audit', 'export'] },

  // Domain 12: Self-Service Account & Existing CLI Operations (16 ops)
  { id: 67, domain: 'Account', operation: 'List own active sessions', command: ['account', 'sessions', 'list'] },
  { id: 68, domain: 'Account', operation: 'Revoke one own session', command: ['account', 'sessions', 'revoke'] },
  { id: 69, domain: 'Account', operation: 'Revoke all own sessions', command: ['account', 'sessions', 'revoke-all'] },
  { id: 70, domain: 'Client', operation: 'login', command: ['login'] },
  { id: 71, domain: 'Client', operation: 'logout', command: ['logout'] },
  { id: 72, domain: 'Client', operation: 'passwd', command: ['passwd'] },
  { id: 73, domain: 'Client', operation: 'whoami', command: ['whoami'] },
  { id: 74, domain: 'Client', operation: 'tools', command: ['tools'] },
  { id: 75, domain: 'Client', operation: 'tools show', command: ['tools', 'show'] },
  { id: 76, domain: 'Client', operation: 'doctor', command: ['doctor'] },
  { id: 77, domain: 'Client', operation: 'setup', command: ['setup'] },
  { id: 78, domain: 'Client', operation: 'session-context', command: ['session-context'] },
  { id: 79, domain: 'Client', operation: 'update', command: ['update'] },
  { id: 80, domain: 'Client', operation: 'token create', command: ['token', 'create'] },
  { id: 81, domain: 'Client', operation: 'token list', command: ['token', 'list'] },
  { id: 82, domain: 'Client', operation: 'token revoke', command: ['token', 'revoke'] },
]

const SECONDARY_ADMIN_COMMANDS: readonly string[][] = [
  ['admin', 'reauth'],
  ['admin', 'tools', 'disable'],
  ['admin', 'tools', 'settings'],
  ['admin', 'sso', 'providers', 'schema'],
  ['admin', 'sso', 'providers', 'disable'],
  ['admin', 'sso', 'rules', 'create'],
  ['admin', 'sso', 'rules', 'update'],
  ['admin', 'sso', 'rules', 'delete'],
  ['admin', 'tokens', 'revoke-all'],
  ['admin', 'ssh', 'hosts', 'save'],
  ['admin', 'ssh', 'hosts', 'delete'],
  ['admin', 'ssh', 'credentials', 'save'],
  ['admin', 'ssh', 'credentials', 'delete'],
  ['admin', 'ssh', 'audit', 'export'],
]

async function runHelp(command: readonly string[]): Promise<{ exitCode: number, stdout: string, stderr: string }> {
  let stdout = ''
  let stderr = ''
  const origStdout = process.stdout.write.bind(process.stdout)
  const origStderr = process.stderr.write.bind(process.stderr)
  const prevExitCode = process.exitCode
  process.exitCode = 0
  process.stdout.write = ((chunk: string | Uint8Array) => {
    stdout += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    return true
  }) as typeof process.stdout.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    return true
  }) as typeof process.stderr.write
  try {
    await runCli([...command, '--help'])
    return { exitCode: Number(process.exitCode ?? 0), stdout, stderr }
  } finally {
    process.stdout.write = origStdout
    process.stderr.write = origStderr
    process.exitCode = prevExitCode
  }
}

test('design parity matrix accounts for 82 of 82 operations, every kept command handles --help offline and every removed one fails', async () => {
  expect(PARITY_MATRIX_82).toHaveLength(82)
  expect(new Set(PARITY_MATRIX_82.map(entry => entry.id)).size).toBe(82)

  for (const entry of PARITY_MATRIX_82) {
    const res = await runHelp(entry.command)
    if (entry.removed) {
      expect(res.exitCode, `#${entry.id} ${entry.command.join(' ')} was removed with the old access model`).toBe(2)
      continue
    }
    expect(res.exitCode, `#${entry.id} ${entry.command.join(' ')} (${entry.operation}): ${res.stderr}`).toBe(0)
    expect(res.stdout.length, `#${entry.id} ${entry.command.join(' ')}`).toBeGreaterThan(0)
  }

  for (const cmd of SECONDARY_ADMIN_COMMANDS) {
    const res = await runHelp(cmd)
    expect(res.exitCode, `${cmd.join(' ')}: ${res.stderr}`).toBe(0)
    expect(res.stdout.length, cmd.join(' ')).toBeGreaterThan(0)
  }
})
