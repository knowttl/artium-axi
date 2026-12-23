import { readFileSync, readdirSync } from 'node:fs'
import { join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

// Proposal section 6.4: only listed owners may query the access tables and columns, write them, or read the tool's write switch and allow-list.
// Paths are relative to src/. Each entry is a reviewed line with its reason.
// Limit: table names built by interpolation or string concatenation are not seen.

// "Old model" entries are today's gates and screens that still read the old tables, in shadow and in a paused trial. Phase 4 removes each one.
const accessReaders: Record<string, string> = {
  'server/policy/policy.ts': 'effectiveAccess, and the old-model gates decideAccess switches between',
  'server/admin/access-changes.ts': 'The mutation contract measures each effect from effectiveAccess and the rows it reads',
  'server/admin/instances.ts': 'Shows the SSH host lock on the host list',
  'server/runner/run.ts': 'The re-check before spawn reads the instance lock for checkInstanceChange',
  'server/proxmox-streams.ts': 'Reads the instance lock for checkInstanceChange',
  'server/transfer-routes.ts': 'Reads the instance lock for checkInstanceChange',
  'server/store/ssh-hosts.ts': 'Host bindings carry the host lock. Old model: SSH host listing from ssh_grants',
  'server/app.ts': 'Old model: the tool and skill listings',
  'server/auth/delegations.ts': 'Old model: delegated discovery and scope checks',
  'server/admin/account.ts': 'Old model: the Account page tool list',
  'server/admin/delegated-tokens.ts': 'Old model: the token page tool list',
  'server/admin/overview.ts': 'Old model: the Overview counts of roles and tools',
  'server/admin/pages.ts': 'Old model: the role and person pages',
  'server/admin/roles.ts': 'Old model: the role pages',
  'server/admin/invitations.ts': 'Old model: the tools each role gives, on the invitation page',
  'server/admin/providers.ts': 'Old model: the tools each role gives, on the SSO provider page',
}
const accessWriters: Record<string, string> = {
  'server/store/schema.ts': 'Migrations',
  'server/store/role-access.ts': 'The role model store, called from the mutation contract routes and its automatic events',
  'server/store/db.ts': 'The credential store saves an instance and its lock for the instance routes under the contract',
  'server/access-migration/rebuild.ts': 'The shadow rebuild of the role model from the old records',
  'server/access-migration/report.ts': 'Writes synthetic arrivals only inside a transaction it rolls back, to measure the report',
  'server/admin/role-access-routes.ts': 'The role model routes under the contract. Deleting a role removes its old rows',
  'server/admin/ssh.ts': 'SSH host routes under the contract, with the host lock. Old model: per-person SSH grants, refused after shadow',
  'server/admin/api.ts': 'Person routes under the contract. Old model: role and person role routes, refused after shadow',
  'server/admin/role-rules.ts': 'SSO rule routes under the contract. Old model: removing a deleted rule\'s grants in shadow',
  'server/auth/sso.ts': 'Old model: the sign-in role sync and invitation claim, which run only in shadow',
}
const toolLimitReaders: Record<string, string> = {
  'server/policy/tool-limits.ts': 'The tool-limit wrapper',
  'server/policy/policy.ts': 'effectiveAccess answers the tool limit with namedWriteAllowed',
  'shared/api.ts': 'Defines toolAllowsWrites and toolWriteAllowList',
  'server/access-migration/rebuild.ts': 'The rebuild decides what was writable per tool, as proposal section 7.1 says',
  'server/access-migration/report.ts': 'The report lists each named change the Safety limits allow',
  'server/app.ts': 'The read-only flag in the tool listing, in every state. To move behind the wrapper',
  'server/auth/delegations.ts': 'The change commands a delegated token is offered, in every state. To move behind the wrapper',
  'server/health/health.ts': 'The read-only flag in tool health, in every state. To move behind the wrapper',
  'server/admin/tools.ts': 'The write-access audit compares the saved allow-lists before and after a save, to record what changed',
  'server/routes/tool-run.ts': 'The Kubernetes protected result take reads the Kubernetes write switch, in every state. To move behind the wrapper',
}

const roleTables = ['role_tool_access', 'role_instance_levels', 'role_ssh_hosts']
const oldTables = ['role_tools', 'role_tool_instances', 'user_roles', 'ssh_grants']
const word = (w: string) => new RegExp(`\\b${w}\\b`, 'i')
// The verb, then any comments and a schema such as main., quoted or not, before the table.
const writeVerb = String.raw`\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|UPDATE(?:\s+OR\s+\w+)?|DELETE\s+FROM)\s*(?:\/\*[\s\S]*?\*\/\s*)*(?:["\x60\[]?\w+["\x60\]]?\s*\.\s*)?["\x60\[]?`
const writes = (table: string) => new RegExp(`${writeVerb}(?:${table})\\b`, 'i')
const lockColumn = word('read_only'), lockTables = /\b(?:credentials|ssh_hosts)\b/i

/** What one SQL text touches: the access tables and columns it queries, and those it writes. */
function sqlUse(text: string): { reads: string[]; writes: string[] } {
  const reads: string[] = [], written: string[] = []
  for (const table of [...roleTables, ...oldTables]) if (word(table).test(text)) { reads.push(table); if (writes(table).test(text)) written.push(table) }
  // Delegations have a read_only column of their own, so a text about delegations alone is not a lock read.
  if (lockColumn.test(text) && (lockTables.test(text) || !word('delegations').test(text))) {
    reads.push('read_only')
    if (writes('credentials|ssh_hosts').test(text)) written.push('read_only')
  }
  // A person's role and the rule that gave it live on users. Other tables have a role_id of their own, so only a text about users counts.
  if (word('users').test(text)) for (const column of ['role_id', 'role_rule_id']) if (word(column).test(text)) { reads.push(`users.${column}`); if (writes('users').test(text)) written.push(`users.${column}`) }
  return { reads, writes: written }
}

const toolLimitNames = new Set(['toolAllowsWrites', 'toolWriteAllowList'])
// The write switch and allow-list inside a tool's native_settings, read directly rather than through the wrapper.
// Parentheses and type assertions do not change what is read.
const unwrap = (node: ts.Node): ts.Node => ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node) || ts.isTypeAssertionExpression(node) ? unwrap(node.expression) : node
const keyText = (key: ts.Node | undefined): string | undefined => key && (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) ? key.text : undefined
// The member a property access, a string-keyed element access or a destructured binding reads.
function memberName(target: ts.Node): string | undefined {
  const node = unwrap(target)
  if (ts.isPropertyAccessExpression(node)) return node.name.text
  if (ts.isElementAccessExpression(node)) return keyText(node.argumentExpression)
  if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) return keyText(node.propertyName ?? node.name)
  return undefined
}
// What a member is read from: the accessed object, or for a binding the member its pattern is bound to or the value it destructures.
function ownerName(node: ts.Node): string | undefined {
  if (!ts.isBindingElement(node)) return memberName((unwrap(node) as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression)
  const holder = node.parent.parent
  return ts.isBindingElement(holder) ? memberName(holder) : ts.isVariableDeclaration(holder) && holder.initializer ? memberName(holder.initializer) : undefined
}
const memberRead = (node: ts.Node) => ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node) || ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)
const allowListRead = (node: ts.Node): boolean => {
  if (!memberRead(node)) return false
  const name = memberName(node)
  return name === 'allowWrites' || (name === 'operations' && ownerName(node) === 'writes')
}
// A call of the adapter's authorize step, however the call is written, or a destructured copy of it.
function authorizeRead(node: ts.Node): boolean {
  if (!memberRead(node) || memberName(node) !== 'authorizeOperation') return false
  if (ts.isBindingElement(node)) return true
  let call = node.parent; while (unwrap(call) !== call) call = call.parent
  return ts.isCallExpression(call) && unwrap(call.expression) === node
}
const isAdapter = (name: string) => name.startsWith(`server${sep}adapters${sep}`) || name.startsWith('server/adapters/')

export function accessPolicyFailures(root: string): string[] {
  const failures: string[] = []
  const inspect = (directory: string) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name)
      if (entry.isDirectory()) { inspect(path); continue }
      if (!/\.tsx?$/.test(entry.name) || /\.test\.tsx?$/.test(entry.name)) continue
      const name = relative(root, path).split(sep).join('/')
      const source = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
      const reads = new Set<string>(), written = new Set<string>(), limits = new Set<string>()
      const visit = (node: ts.Node) => {
        if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateExpression(node)) {
          const use = sqlUse(node.getText(source)); use.reads.forEach(r => reads.add(r)); use.writes.forEach(w => written.add(w))
        }
        if (ts.isIdentifier(node) && toolLimitNames.has(node.text)) limits.add(node.text)
        if (authorizeRead(node)) limits.add('authorizeOperation')
        if (allowListRead(node)) limits.add('native_settings allow-list')
        ts.forEachChild(node, visit)
      }
      visit(source)
      if (reads.size && !accessReaders[name] && !accessWriters[name]) failures.push(`${name}: queries ${[...reads].sort().join(', ')} outside the access owners`)
      if (written.size && !accessWriters[name]) failures.push(`${name}: writes ${[...written].sort().join(', ')} outside the access mutation contract`)
      if (limits.size && !toolLimitReaders[name] && !isAdapter(name)) failures.push(`${name}: reads ${[...limits].sort().join(', ')} outside the tool-limit wrapper, policy.ts and the adapters`)
    }
  }
  inspect(root)
  return failures
}

if (resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  const root = resolve(process.argv[2] ?? fileURLToPath(new URL('../src/', import.meta.url)))
  const failures = accessPolicyFailures(root)
  if (failures.length) { console.error(failures.join('\n')); process.exit(1) }
  console.log('Access policy: only the listed owners query or write access and read tool limits')
}
