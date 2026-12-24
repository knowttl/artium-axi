import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

// Proposal section 6.4: only listed owners may query the access tables and columns, write them, or read the tool's write switch and allow-list.
// Paths are relative to src/. Each entry is a reviewed line with its reason.
// Limit: table names built by interpolation or string concatenation are not seen, nor allow-list members reached through a computed key.

// "Old model" entries are today's gates and screens that still read the old tables, in shadow and in a paused trial. Phase 4 removes each one.
const accessReaders: Record<string, string> = {
  'server/policy/policy.ts': 'effectiveAccess, and the old-model gates decideAccess switches between',
  'server/admin/access-changes.ts': 'The mutation contract measures each effect from effectiveAccess and the rows it reads',
  'server/admin/instances.ts': 'Shows the SSH host lock on the host list',
  'server/admin/tool-page.ts': 'The tool page counts the roles that reach each instance and lists the people of each role on its Access grid. Old model: the same count in shadow',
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
  'server/admin/role-editor.ts': 'The role page lists the role\'s people and the people who could join it, with the SSO rule that set each role',
  'server/admin/invitations.ts': 'Old model: the tools each role gives, on the invitation page',
  'server/admin/providers.ts': 'Old model: the tools each role gives, on the SSO provider page',
  'server/access-migration/needs-review.ts': 'Needs review and the admin navigation list who is still on each generated role',
}
const accessWriters: Record<string, string> = {
  'server/store/schema.ts': 'Migrations',
  'server/store/role-access.ts': 'The role model store, called from the mutation contract routes and its automatic events',
  'server/store/db.ts': 'The credential store saves an instance and its lock for the instance routes under the contract',
  'server/access-migration/rebuild.ts': 'The shadow rebuild of the role model from the old records',
  'server/access-migration/report.ts': 'Writes synthetic arrivals only inside a transaction it rolls back, to measure the report',
  'server/access-migration/copy.ts': 'The old model copy (proposal section 7.3), written from the role model when the trial starts and after every access change in a running or paused trial',
  'server/access-migration/restore-review.ts': 'Restore review reductions (section 7.3), which only take access away: remove a person\'s role, lock or turn off a target, while only administrators are let in',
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
  'server/access-migration/copy.ts': 'The old model copy decides whether the old code could change an instance, as proposal section 7.3 says',
  'server/app.ts': 'The read-only flag in the tool listing, in every state. To move behind the wrapper',
  'server/auth/delegations.ts': 'The change commands a delegated token is offered, in every state. To move behind the wrapper',
  'server/health/health.ts': 'The read-only flag in tool health, in every state. To move behind the wrapper',
  'server/admin/tools.ts': 'The write-access audit compares the saved allow-lists before and after a save, to record what changed',
  'server/admin/restrict-commands.ts': 'Explains in words the settings a command also needs, such as Tenable raw-write and Check Point event actions, for the Restrict commands preview. It decides no access',
  'server/routes/tool-run.ts': 'The Kubernetes protected result take reads the Kubernetes write switch, in every state. To move behind the wrapper',
}
// Only these owners may query a tool's stored settings columns. Every other reader takes the settings that apply from toolSettings,
// which honours "Restrict commands" and keeps protected commands on today's settings.
const settingsOwners: Record<string, string> = {
  'server/policy/tool-settings.ts': 'toolSettings, the one reader of the settings that apply',
  'server/policy/call-settings.ts': 'storedToolSettings and the settings of the current call, which the credential store reads',
  'server/store/schema.ts': 'Migrations',
  'server/store/db.ts': 'Moves native settings out of old credential rows, and seeds new tools with "Restrict commands" off',
  'server/admin/tools.ts': 'The tool pages show and save the stored settings',
  'server/admin/access-changes.ts': 'The fingerprint of the rows effectiveAccess reads covers the stored settings',
  'server/policy/raw-api.ts': 'Moves the Azure DevOps write routes from the environment into the store once',
  'server/access-migration/decisions.ts': 'Writes the owner\'s decisions into the stored operation lists',
  'server/access-migration/copy.ts': 'Writes the old model\'s per-person Kubernetes and Shodan lists',
  'server/auth/tokens.ts': 'Bootstrap checks that the store is untouched',
}
// The stored settings bypass "Restrict commands", so only screens and migrations that describe or rewrite them may read them.
const storedSettingsReaders: Record<string, string> = {
  'server/policy/tool-settings.ts': 'Re-exports storedToolSettings and withStoredSettings',
  'server/policy/call-settings.ts': 'Defines storedToolSettings and withStoredSettings',
  'server/access-migration/rebuild.ts': 'The old records the shadow rebuild starts from',
  'server/access-migration/report.ts': 'The migration report compares the old model on its stored settings',
  'server/admin/access-changes.ts': 'A held step compares the stored settings too, which protected commands keep',
  'server/health/health.ts': 'Health checks and connection tests are started by Artium, not by a person, so they run on the stored settings',
}
const settingsColumn = /\b(?:native_settings|raw_api_mode|raw_api_routes|restrict_commands)\b/i
// The store reads the settings of a call through these modules, so none may load the access policy, directly or through another module.
// Limit: type-only imports and dynamic import() are not followed.
const settingsModules = ['server/policy/call-settings.ts', 'server/policy/answering-model.ts', 'server/store/access-settings.ts', 'server/store/statements.ts', 'server/store/db.ts']
const accessPolicy = 'server/policy/policy.ts'

// Proposal section 6.3: a form the shared submit sends is marked data-api, and only actionForm marks it, from the list of access change routes,
// so a form posting to an access change always previews it in the confirmation. Another builder of such forms could leave the mark out.
const formBuilders: Record<string, string> = {
  'views/ui.ts': 'actionForm, which marks every form posting to an access change route with its preview twin',
  'client/hydrate.tsx': 'The shared submit, which sends only marked forms',
}
const formMark = /\bdata-api(?![\w-])/

const roleTables = ['role_tool_access', 'role_instance_levels', 'role_ssh_hosts']
const oldTables = ['role_tools', 'role_tool_instances', 'user_roles', 'ssh_grants']
const word = (w: string) => new RegExp(`\\b${w}\\b`, 'i')
// The verb, then any block or line comments and a schema such as main., quoted or not, before the table.
const writeVerb = String.raw`\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|UPDATE(?:\s+OR\s+\w+)?|DELETE\s+FROM)\s*(?:(?:\/\*[\s\S]*?\*\/|--[^\n]*(?:\n|$))\s*)*(?:["\x60\[]?\w+["\x60\]]?\s*\.\s*)?["\x60\[]?`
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
const literalKey = (key: ts.Node): string | undefined => { const node = unwrap(key); return ts.isStringLiteralLike(node) ? node.text : undefined }
// A binding names its member by an identifier, a string or a computed string. An element access names it only by a string.
const bindingKey = (key: ts.PropertyName | ts.BindingName): string | undefined => ts.isIdentifier(key) ? key.text : ts.isComputedPropertyName(key) ? literalKey(key.expression) : ts.isStringLiteralLike(key) ? key.text : undefined
// The member a property access, a string-keyed element access or a destructured binding reads.
function memberName(target: ts.Node): string | undefined {
  const node = unwrap(target)
  if (ts.isPropertyAccessExpression(node)) return node.name.text
  if (ts.isElementAccessExpression(node)) return literalKey(node.argumentExpression)
  if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) return bindingKey(node.propertyName ?? node.name)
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
// Only a check that the adapter has an authorize step may name it: any other use calls, binds or copies it.
function truthinessOnly(node: ts.Node): boolean {
  let value = node; while (unwrap(value.parent) !== value.parent) value = value.parent
  const holder = value.parent
  if (ts.isPrefixUnaryExpression(holder)) return holder.operator === ts.SyntaxKind.ExclamationToken
  if (ts.isCallExpression(holder)) return ts.isIdentifier(holder.expression) && holder.expression.text === 'Boolean'
  if (ts.isIfStatement(holder) || ts.isWhileStatement(holder) || ts.isDoStatement(holder)) return holder.expression === value
  if (ts.isConditionalExpression(holder)) return holder.condition === value
  if (!ts.isBinaryExpression(holder)) return false
  const op = holder.operatorToken.kind
  // The left of && is the result only when it is falsy. Otherwise a logical operand is the result, so it is safe only where the result is.
  return op === ts.SyntaxKind.AmpersandAmpersandToken && holder.left === value || (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) && truthinessOnly(holder)
}
// Setting dataset.api marks a form as the data-api attribute does.
const datasetMark = (node: ts.Node): boolean => memberRead(node) && memberName(node) === 'api' && ownerName(node) === 'dataset'
const authorizeRead = (node: ts.Node): boolean => memberRead(node) && memberName(node) === 'authorizeOperation' && (ts.isBindingElement(node) || !truthinessOnly(node))
function runtimeImports(source: ts.SourceFile, name: string): string[] {
  const found: string[] = []
  for (const node of source.statements) {
    const from = ts.isImportDeclaration(node) && !node.importClause?.isTypeOnly ? node.moduleSpecifier : ts.isExportDeclaration(node) && !node.isTypeOnly ? node.moduleSpecifier : undefined
    if (!from || !ts.isStringLiteral(from) || !from.text.startsWith('.')) continue
    const bindings = ts.isImportDeclaration(node) ? node.importClause?.namedBindings : undefined
    if (ts.isImportDeclaration(node) && !node.importClause?.name && bindings && ts.isNamedImports(bindings) && bindings.elements.length && bindings.elements.every(e => e.isTypeOnly)) continue
    found.push(join(dirname(name), from.text).split(sep).join('/').replace(/\.js$/, '.ts'))
  }
  return found
}
function reachesPolicy(imports: Map<string, string[]>, start: string): string[] | undefined {
  const via = new Map<string, string>([[start, '']])
  const queue = [start]
  for (let file = queue.shift(); file !== undefined; file = queue.shift()) {
    for (const next of imports.get(file) ?? []) {
      if (via.has(next)) continue
      via.set(next, file)
      if (next === accessPolicy) { const path = [next]; for (let at = file; at; at = via.get(at)!) path.unshift(at); return path }
      queue.push(next)
    }
  }
  return undefined
}
const isAdapter = (name: string) => name.startsWith(`server${sep}adapters${sep}`) || name.startsWith('server/adapters/')

export function accessPolicyFailures(root: string): string[] {
  const failures: string[] = []
  const imports = new Map<string, string[]>()
  const inspect = (directory: string) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name)
      if (entry.isDirectory()) { inspect(path); continue }
      if (!/\.tsx?$/.test(entry.name) || /\.test\.tsx?$/.test(entry.name)) continue
      const name = relative(root, path).split(sep).join('/')
      const source = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
      imports.set(name, runtimeImports(source, name))
      const reads = new Set<string>(), written = new Set<string>(), limits = new Set<string>()
      let forms = false, settings = false, stored = false
      const visit = (node: ts.Node) => {
        if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateExpression(node)) {
          const use = sqlUse(node.getText(source)); use.reads.forEach(r => reads.add(r)); use.writes.forEach(w => written.add(w)); if (formMark.test(node.getText(source))) forms = true
          if (settingsColumn.test(node.getText(source))) settings = true
        }
        if (datasetMark(node)) forms = true
        if (ts.isIdentifier(node) && toolLimitNames.has(node.text)) limits.add(node.text)
        // Reading a settings column as a property or a destructured name, as from a row fetched with SELECT *.
        if (ts.isPropertyAccessExpression(node) && settingsColumn.test(node.name.text) || ts.isBindingElement(node) && settingsColumn.test((node.propertyName ?? node.name).getText(source))) settings = true
        if (ts.isIdentifier(node) && (node.text === 'storedToolSettings' || node.text === 'withStoredSettings')) stored = true
        if (authorizeRead(node)) limits.add('authorizeOperation')
        if (allowListRead(node)) limits.add('native_settings allow-list')
        ts.forEachChild(node, visit)
      }
      visit(source)
      if (reads.size && !accessReaders[name] && !accessWriters[name]) failures.push(`${name}: queries ${[...reads].sort().join(', ')} outside the access owners`)
      if (written.size && !accessWriters[name]) failures.push(`${name}: writes ${[...written].sort().join(', ')} outside the access mutation contract`)
      if (forms && !formBuilders[name]) failures.push(`${name}: builds a data-api form outside actionForm, so an access change it posts could skip its preview`)
      if (settings && !settingsOwners[name]) failures.push(`${name}: queries a tool's stored settings outside toolSettings, so "Restrict commands" and the protected commands could be skipped`)
      if (stored && !storedSettingsReaders[name]) failures.push(`${name}: reads storedToolSettings or withStoredSettings, which skip "Restrict commands", outside the screens, migrations and Artium's own checks that use the stored settings`)
      if (limits.size && !toolLimitReaders[name] && !isAdapter(name)) failures.push(`${name}: reads ${[...limits].sort().join(', ')} outside the tool-limit wrapper, policy.ts and the adapters`)
    }
  }
  inspect(root)
  for (const name of settingsModules) {
    const path = reachesPolicy(imports, name)
    if (path) failures.push(`${name}: loads the access policy through ${path.join(' -> ')}, so the store would import the gates it serves`)
  }
  return failures
}

if (resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) {
  const root = resolve(process.argv[2] ?? fileURLToPath(new URL('../src/', import.meta.url)))
  const failures = accessPolicyFailures(root)
  if (failures.length) { console.error(failures.join('\n')); process.exit(1) }
  console.log('Access policy: only the listed owners query or write access, read tool limits or stored tool settings, only actionForm builds submitted forms, and the call settings modules do not load the access policy')
}
