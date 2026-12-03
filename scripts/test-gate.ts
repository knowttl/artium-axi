import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import { accessSync, constants, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, renameSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { encode } from '@toon-format/toon'
import ts from 'typescript'

const help = 'node scripts/test-gate.ts [--base <commit>] [--plan] [--full] [--fresh] [--check-owners]\n' +
  'Select local checks against the unique merge base with origin/main.\n' +
  '--base <commit>  Use an explicit ancestor instead.\n' +
  '--plan           Print selection and input identity without running checks.\n' +
  '--full           Require the full suite (releases and weekly local validation).\n' +
  '--fresh          Run the checks even when an identical pass is recorded.\n' +
  '--check-owners   Verify every module wired behind src/server/app.ts has an explicit owner rule.\n' +
  'Examples: pnpm test:gate; pnpm test:gate --plan; pnpm test:gate --full; pnpm test:gate --full --fresh'
const recordedEnvironment = /^(?:CI|TZ|LANG|LC_ALL|NODE_ENV|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|ARTIUM_.*)$/
const unrecordedEnvironment = new Set(['ARTIUM_AXI_GATE_RECORDS'])
const recordRetentionMs = 30 * 24 * 60 * 60 * 1000

function git(root: string, args: string[]) {
  const result = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' })
  return result.status === 0 ? result.stdout.trimEnd() : null
}

const moduleSourceExtension = /\.(?:[cm]?ts|tsx|[cm]?js)$/
const compositionRoots = new Set(['src/server/app.ts'])
const fullFallbackSourceRules: RegExp[] = [
  /^src\/server\/(?:app|config|adapters\/types)\.ts$/,
  /^src\/shared\/errors\.ts$/,
]

function buildImportGraphs(root: string, files: string[]) {
  const dependencies = new Map<string, Set<string>>()
  const dependents = new Map<string, Set<string>>()
  const options = { moduleResolution: ts.ModuleResolutionKind.NodeNext, resolveJsonModule: true, allowJs: true }
  for (const file of files.filter(file => moduleSourceExtension.test(file) && existsSync(resolve(root, file)))) {
    const path = resolve(root, file)
    for (const imported of ts.preProcessFile(readFileSync(path, 'utf8'), true, true).importedFiles) {
      if (!imported.fileName.startsWith('.')) continue
      const resolved = ts.resolveModuleName(imported.fileName, path, options, ts.sys).resolvedModule
      const dependency = relative(root, resolved?.resolvedFileName ?? resolve(dirname(path), imported.fileName))
      if (!dependencies.has(file)) dependencies.set(file, new Set())
      dependencies.get(file)!.add(dependency)
      if (!dependents.has(dependency)) dependents.set(dependency, new Set())
      dependents.get(dependency)!.add(file)
    }
  }
  return { dependencies, dependents }
}

function propagateDependents(dependents: Map<string, Set<string>>, seeds: string[]) {
  const seedSet = new Set(seeds)
  const affected = new Set(seeds)
  for (const file of affected) {
    if (compositionRoots.has(file) && !seedSet.has(file)) continue
    for (const dependent of dependents.get(file) ?? []) affected.add(dependent)
  }
  return affected
}

function affectedFiles(root: string, files: string[], changed: string[]) {
  return propagateDependents(buildImportGraphs(root, files).dependents, changed)
}

function baseAffectedFiles(root: string, base: string, changed: string[], deleted: string[]) {
  if (deleted.length === 0) return new Set<string>()
  const baseList = git(root, ['ls-tree', '-r', '--name-only', '-z', base])
  if (baseList === null) return null
  const baseFiles = baseList.split('\0').filter(Boolean)
  const baseFileSet = new Set(baseFiles)
  const changedSet = new Set(changed)
  const dependents = new Map<string, Set<string>>()
  const options = { moduleResolution: ts.ModuleResolutionKind.NodeNext, resolveJsonModule: true, allowJs: true }
  const host: ts.ModuleResolutionHost = {
    fileExists: filePath => baseFileSet.has(relative(root, filePath)),
    readFile: () => undefined,
  }
  for (const file of baseFiles.filter(file => moduleSourceExtension.test(file))) {
    const path = resolve(root, file)
    const source = !changedSet.has(file) && existsSync(path)
      ? readFileSync(path, 'utf8')
      : git(root, ['show', `${base}:${file}`])
    if (source === null) return null
    for (const imported of ts.preProcessFile(source, true, true).importedFiles) {
      if (!imported.fileName.startsWith('.')) continue
      const resolved = ts.resolveModuleName(imported.fileName, path, options, host).resolvedModule
      const dependency = relative(root, resolved?.resolvedFileName ?? resolve(dirname(path), imported.fileName))
      if (!dependents.has(dependency)) dependents.set(dependency, new Set())
      dependents.get(dependency)!.add(file)
    }
  }
  return propagateDependents(dependents, deleted)
}

type GroupName = 'adminInterface' | 'packages' | 'cli' | 'serverJourneys' | 'inventoryTests' | 'upstreamPinTests' | 'allIntegration' | 'allAdapters'
type PathRule = {
  match: RegExp
  groups?: GroupName[]
  tests?: RegExp
  browser?: boolean
  axiCheck?: boolean
  catchAll?: boolean
}
type ContainerRule = { match: RegExp; reason: string }

const generatedReferences = new Map([
  ['docs/errors.md', 'scripts/errors-reference.ts'],
  ['docs/awx-parity-matrix.md', 'scripts/awx-parity.mjs'],
])

const nonRuntimeRules: RegExp[] = [
  /^docs\//,
  /^(?:CONTRIBUTING|AGENTS)\.md$/,
  /^\.gitignore$/,
]

const packageDocFiles = new Set(['README.md', 'LICENSE'])

const graphSeedRules: { match: RegExp; seeds: string[] }[] = [
  { match: /^src\/server\/store\/migrations\//, seeds: ['src/server/store/db.ts'] },
  { match: /^test\/fake-service\/server\.mjs$/, seeds: ['test/fake-service/fixture.ts'] },
  { match: /^test\/fake-service\/ado-artifact\.mjs$/, seeds: ['test/fake-service/ado-artifact.d.mts'] },
  { match: /^test\/fake-service\/ldap\.mjs$/, seeds: ['test/fake-service/ldap.d.mts'] },
]

const deletableSourceRules: RegExp[] = [
  /^src\/.*\.(?:[cm]?ts|tsx|css)$/,
  /^(?:src|test)\/.*\.test\.ts$/,
]

const executableOwners: [RegExp, RegExp][] = [
  [/^src\/server\/maintenance\.ts$/, /^(?:test\/integration\/bootstrap|src\/server\/store\/(?:backup|rotate-key))\.test\.ts$/],
  [/^src\/server\/main\.ts$/, /^(?:test\/integration\/(?:api|bootstrap)|src\/server\/store\/rotate-key)\.test\.ts$/],
]

const runtimeOwners: [RegExp, RegExp][] = [
  [/^src\/server\/adapters\/ado/, /^test\/integration\/ado/],
  [/^src\/server\/adapters\/awx/, /^test\/integration\/awx-/],
  [/^src\/server\/adapters\/az(?:ure-.+)?\.ts$/, /^test\/integration\/azure-/],
  [/^src\/server\/adapters\/beyondtrust\.ts$/, /^test\/integration\/beyondtrust\.test\.ts$/],
  [/^src\/server\/adapters\/checkpoint\.ts$/, /^test\/integration\/checkpoint\.test\.ts$/],
  [/^src\/server\/adapters\/falcon\.ts$/, /^test\/integration\/(?:audited-run|run-authorization|delegated-tokens)\.test\.ts$/],
  [/^src\/server\/adapters\/(?:gh(?:-output)?|github-.+)\.ts$/, /^test\/integration\/(?:audited-run|run-authorization|certificate-trust|admin-providers)\.test\.ts$/],
  [/^src\/server\/adapters\/gitea\.ts$/, /^test\/integration\/(?:audited-run|run-authorization|credential-instances|network-reads)\.test\.ts$/],
  [/^src\/server\/adapters\/hybrid\.ts$/, /^test\/integration\/hybrid\.test\.ts$/],
  [/^src\/server\/(?:adapters\/)?kubernetes/, /^test\/integration\/kubernetes-workspaces\.test\.ts$/],
  [/^src\/server\/adapters\/ldap\.ts$/, /^test\/integration\/ldap\.test\.ts$/],
  [/^src\/server\/adapters\/mg\.ts$/, /^test\/integration\/mg-mail/],
  [/^src\/server\/adapters\/(?:network-reads|unifi)\.ts$/, /^test\/integration\/network-reads\.test\.ts$/],
  [/^src\/server\/(?:adapters\/proxmox|proxmox-streams)/, /^test\/integration\/(?:proxmox-instances|delegated-proxmox-streams)\.test\.ts$/],
  [/^src\/server\/(?:adapters\/)?shodan/, /^test\/integration\/shodan-/],
  [/^src\/server\/(?:adapters\/ssh|ssh-)/, /^test\/integration\/ssh-/],
  [/^src\/server\/adapters\/technitium\.ts$/, /^test\/integration\/technitium/],
  [/^src\/server\/adapters\/ha\.ts$/, /^test\/integration\/ha\.test\.ts$/],
  [/^src\/server\/adapters\/tenable\.ts$/, /^test\/integration\/tenable\.test\.ts$/],
  [/^src\/server\/adapters\/vectra\.ts$/, /^test\/integration\/vectra\.test\.ts$/],
  [/^src\/server\/audit\//, /^test\/integration\/(?:audit|audited-run|admin-audit)\.test\.ts$/],
  [/^src\/server\/auth\/(?:sso|oidc-credential|entra-credential|role-claims)\.ts$/, /^test\/integration\/(?:browser-sso|generic-sso|admin-providers)\.test\.ts$/],
  [/^src\/server\/auth\/delegations\.ts$/, /^test\/integration\/(?:delegated-|admin-tokens\.test\.ts$)/],
  [/^src\/server\/auth\//, /^test\/integration\/(?:browser-auth|account-guide|bootstrap|cli-auth|admin-users)\.test\.ts$/],
  [/^src\/server\/health\//, /^test\/integration\/health\.test\.ts$/],
  [/^src\/server\/(?:certificate-|credential-tls|trusted-ca\.ts$|ldap-starttls\.ts$)/, /^test\/integration\/(?:certificate-|trusted-ca\.test\.ts$|ldap\.test\.ts$)/],
  [/^src\/server\/policy\/kubernetes\.ts$/, /^test\/integration\/kubernetes-workspaces\.test\.ts$/],
  [/^src\/server\/policy\/shodan-stream\.ts$/, /^test\/integration\/shodan-/],
  [/^src\/server\/policy\/ssh\.ts$/, /^test\/integration\/ssh-/],
  [/^src\/server\/policy\//, /^test\/integration\/(?:run-authorization|credential-instances|instance-discovery|delegated-instances|delegated-routes|delegated-tokens)\.test\.ts$/],
  [/^src\/server\/runner\/proxmox/, /^test\/integration\/(?:proxmox-instances|delegated-proxmox-streams)\.test\.ts$/],
  [/^src\/server\/runner\/kubernetes-requests\.ts$/, /^test\/integration\/kubernetes-workspaces\.test\.ts$/],
  [/^src\/server\/runner\/falcon-rtr-lock\.ts$/, /^test\/integration\/(?:run-authorization|audited-run)\.test\.ts$/],
  [/^src\/server\/runner\//, /^test\/integration\/(?:run-authorization|file-input|certificate-trust|health)\.test\.ts$/],
  [/^src\/server\/store\/provider-credentials\.ts$/, /^test\/integration\/(?:admin-providers|browser-sso|generic-sso)\.test\.ts$/],
  [/^src\/server\/store\/ssh-hosts\.ts$/, /^test\/integration\/ssh-/],
  [/^src\/server\/store\/trusted-certificates\.ts$/, /^test\/integration\/(?:certificate-|trusted-ca\.test\.ts$)/],
  [/^src\/server\/store\//, /^test\/integration\/(?:credential-instances|instance-discovery|delegated-instances|rotation|bootstrap)\.test\.ts$/],
  [/^src\/server\/artifacts\.ts$/, /^test\/integration\/(?:transfers|file-input)\.test\.ts$/],
  [/^src\/server\/protected-results\.ts$/, /^test\/integration\/(?:awx-tokens|ado-artifact|kubernetes-workspaces|proxmox-instances|technitium-reads)\.test\.ts$/],
  [/^src\/server\/tool-endpoints\.ts$/, /^test\/integration\/(?:admin-tools|certificate-trust|health)\.test\.ts$/],
  [/^src\/server\/(?:cli-download|error-diagnostic|log|tool-skills)\.ts$/, /^test\/integration\/(?:api|audited-run|cli-auth|tool-skills)\.test\.ts$/],
  [/^src\/server\/transfer/, /^test\/integration\/(?:mg-mail-)?transfers\.test\.ts$/],
]

const pathRules: PathRule[] = [
  { match: /^test\/browser\/.*\.(?:mjs|mts|ts)$/, browser: true },
  { match: /^test\/fake-service\/browser-auth\.mjs$/, browser: true },
  { match: /^skill\//, groups: ['cli'] },
  { match: /^src\/cli\/.*\.ts$/, groups: ['cli'] },
  { match: /^(?:src\/(?:views|client)\/.*\.tsx?|src\/server\/admin\/design\/.*\.css)$/, groups: ['adminInterface', 'serverJourneys'] },
  { match: /^src\/server\/admin\/ssh.*\.tsx?$/, groups: ['adminInterface', 'serverJourneys'], tests: /^test\/integration\/ssh-/ },
  { match: /^src\/server\/admin\/.*\.tsx?$/, groups: ['adminInterface', 'serverJourneys'] },
  { match: /^src\/shared\/(?!errors\.ts$).*\.(?:ts|json)$/, groups: ['cli', 'serverJourneys'] },
  { match: /^src\/server\/store\/migrations\/.*\.sql$/, groups: ['serverJourneys'] },
  { match: /^src\/server\/(?!(?:app|config|adapters\/types)\.ts$).*\.tsx?$/, groups: ['serverJourneys'], catchAll: true },
  { match: /^Dockerfile$/, tests: /^test\/release-workflow\.test\.ts$/ },
  { match: /^\.dockerignore$/, tests: /^test\/release-workflow\.test\.ts$/ },
  { match: /^(?:docker-)?compose(?:\.[^/]+)?\.ya?ml$/, tests: /^test\/release-workflow\.test\.ts$/ },
  { match: /^scripts\/build-admin-client\.mjs$/, groups: ['adminInterface', 'serverJourneys'] },
  { match: /^scripts\/build-cli\.mjs$/, groups: ['cli'] },
  { match: /^scripts\/build-npm\.mjs$/, groups: ['packages'] },
  { match: /^scripts\/build\.mjs$/, groups: ['adminInterface', 'cli', 'serverJourneys'], tests: /^test\/release-workflow\.test\.ts$/ },
  { match: /^scripts\/build-(?:inputs|fake-service-image)\.mjs$/, tests: /^test\/fake-service-cleanup\.test\.ts$/ },
  { match: /^scripts\/axi-check\.ts$/, axiCheck: true, tests: /^test\/lint\.test\.ts$/ },
  { match: /^scripts\/(?:[a-z0-9-]+-inventory\.(?:ts|mjs)|upstream-inventory\.mjs|awx-parity\.mjs)$/, groups: ['inventoryTests', 'serverJourneys'] },
  { match: /^test\/fake-service\/ado-/, tests: /^test\/integration\/(?:ado|published-credentials)/ },
  { match: /^test\/fake-service\/server\.mjs$/, tests: /^test\/fake-service(?:-cleanup)?\.test\.ts$/, groups: ['serverJourneys'] },
  { match: /^test\/fake-service\/(?:.*-probe\.(?:ts|mjs)|probe\.mjs|no-egress\.mjs|Dockerfile)$/, tests: /^test\/fake-service(?:-cleanup)?\.test\.ts$/ },
  { match: /^test\/walking-skeleton\//, tests: /^test\/fake-service-cleanup\.test\.ts$/ },
  { match: /^test\/fake-tool\/mg-headless\.mjs$/, tests: /^(?:test\/integration\/mg-mail|test\/mg-headless-schema|test\/fake-tool)/ },
  { match: /^test\/fake-tool\/ado-/, tests: /^(?:test\/integration\/ado|test\/fake-tool)/ },
  { match: /^tools\/inventories\//, groups: ['inventoryTests', 'serverJourneys'] },
  { match: /^tools\/skills\//, tests: /^(?:test\/tool-skills|test\/integration\/tool-skills)\.test\.ts$/, groups: ['cli'] },
  { match: /^tools\/integrity\.json$/, groups: ['upstreamPinTests', 'allAdapters', 'allIntegration', 'cli'] },
]

const containerInputRules: ContainerRule[] = [
  { match: /^Dockerfile$/, reason: 'production container image definition' },
  { match: /^\.dockerignore$/, reason: 'production container build context filter' },
  { match: /^(?:docker-)?compose(?:\.[^/]+)?\.ya?ml$/, reason: 'Docker Compose deployment definition' },
  { match: /^scripts\/build.*\.mjs$/, reason: 'container image and bundle build scripts' },
  { match: /^scripts\/(?:install-gh|native-smoke|falcon-smoke)\.mjs$/, reason: 'scripts packaged and run inside Dockerfile' },
  { match: /^scripts\/(?:container-checks|fake-services|mg-headless-check|runner-container-check|walking-skeleton|host-limits)\.mjs$/, reason: 'container acceptance harness scripts' },
  { match: /^bin\//, reason: 'packaged container server executable' },
  { match: /^libexec\//, reason: 'packaged container helper executables' },
  { match: /^tools\//, reason: 'pinned upstream tools and inventories packaged in the image' },
  { match: /^(?:package\.json|pnpm-lock\.yaml|tsconfig\.json)$/, reason: 'root manifests and TypeScript config packaged in the image' },
  { match: /^test\/fake-service\/(?!browser-auth\.mjs$)/, reason: 'fake-service image, TLS helper and container probes' },
  { match: /^test\/runner\//, reason: 'runner container image and probes' },
  { match: /^test\/walking-skeleton\//, reason: 'walking-skeleton container image and probes' },
  { match: /^test\/fake-tool\//, reason: 'fake tool fixtures packaged in runner container image' },
]

const groupPredicates: Record<GroupName, (file: string) => boolean> = {
  adminInterface: file => /^test\/(?:admin-client-assets|admin-status|design-system|inline-styles)\.test\.ts$/.test(file) ||
    /^test\/integration\/admin-/.test(file),
  packages: file => /^test\/(?:npm-package|client-package)\.test\.ts$/.test(file),
  cli: file => file.startsWith('src/cli/') || /^test\/cli(?:[.-])/.test(file) ||
    /^test\/integration\/(?:api|beyondtrust|checkpoint|cli-auth|file-input|hybrid|mg-mail-transfers|tool-skills|transfers)\.test\.ts$/.test(file) ||
    /^test\/(?:npm-package|client-package)\.test\.ts$/.test(file),
  serverJourneys: file => /^test\/integration\/(?:api|cli-auth|tool-skills|transfers)\.test\.ts$/.test(file) ||
    /^test\/integration\/(?:ado-auth|audit|audited-run|published-credentials|rotation|trusted-ca)\.test\.ts$/.test(file) ||
    file === 'test/tool-skills.test.ts',
  inventoryTests: file => /^test\/(?:upstreams|offered-commands|upstream-parser-inventory|upstream-write-settings|write-operations|write-authorization|awx-parity|mg-headless-schema)\.test\.ts$/.test(file),
  upstreamPinTests: file => /^test\/(?:upstreams|offered-commands|upstream-parser-inventory|upstream-write-settings|write-operations|write-authorization|awx-parity|mg-headless-schema)\.test\.ts$/.test(file) ||
    /^test\/(?:scoped-pins|pin-freshness|awx-package|tool-skills|fake-service)\.test\.ts$/.test(file),
  allIntegration: file => file.startsWith('test/integration/'),
  allAdapters: file => file.startsWith('src/server/adapters/'),
}

function selectGate(root: string, { base, full = false }: { base?: string; full?: boolean } = {}) {
  const tracked = git(root, ['ls-files', '-z'])
  const untracked = git(root, ['ls-files', '--others', '--exclude-standard', '-z'])
  if (tracked === null || untracked === null) throw new Error('Cannot enumerate repository inputs')
  const files = [...new Set((tracked + '\0' + untracked).split('\0').filter(Boolean))].sort()
  const head = git(root, ['rev-parse', '--verify', 'HEAD'])
  const bases = base === undefined
    ? git(root, ['merge-base', '--all', 'HEAD', 'refs/remotes/origin/main'])?.split('\n')
    : git(root, ['rev-parse', '--verify', '--end-of-options', `${base}^{commit}`])?.split('\n')
  const selectedBase = bases?.length === 1 && git(root, ['merge-base', '--is-ancestor', bases[0], 'HEAD']) !== null
    ? bases[0] : null
  const diff = selectedBase === null ? null : git(root, ['diff', '--name-only', '--no-renames', '-z', selectedBase, '--'])
  const changed = [...new Set(((diff ?? '') + '\0' + untracked).split('\0').filter(Boolean))].sort()
  const hash = createHash('sha256').update(process.version)
  for (const file of files) {
    const bytes = existsSync(resolve(root, file)) ? readFileSync(resolve(root, file)) : null
    hash.update(JSON.stringify([file, bytes?.length ?? null]) + '\n')
    if (bytes) hash.update(bytes)
  }
  const tests = files.filter(file => /^(src|test\/(?!browser\/)).*\.test\.ts$/.test(file) && existsSync(resolve(root, file)))
  const deletedSources = changed.filter(file => !existsSync(resolve(root, file)) && deletableSourceRules.some(rule => rule.test(file)))
  const baseAffected = selectedBase !== null ? baseAffectedFiles(root, selectedBase, changed, deletedSources) : new Set<string>()
  const graphSeeds = [...new Set([...changed, ...(baseAffected ?? [])])].flatMap(file => {
    const extra = graphSeedRules.filter(rule => rule.match.test(file)).flatMap(rule => rule.seeds)
    return [file, ...extra]
  })
  const affected = affectedFiles(root, files, graphSeeds)
  if (baseAffected) for (const file of baseAffected) affected.add(file)
  const selected = new Set(tests.filter(file => affected.has(file)))
  const referenceChecks = new Set(['scripts/errors-reference.ts'])
  const reasons: string[] = []
  if (baseAffected === null) reasons.push('deleted source consumers could not be resolved from base')
  else {
    for (const file of baseAffected) {
      if (fullFallbackSourceRules.some(rule => rule.test(file))) {
        reasons.push(`deleted source reached full-suite owner: ${file}`)
      }
    }
  }
  let runtime = false
  let browser = false
  let axiCheck = false
  const add = (predicate: (file: string) => boolean) => tests.filter(predicate).forEach(file => selected.add(file))
  for (const [source, owned] of executableOwners) if ([...affected].some(file => source.test(file))) add(test => owned.test(test))
  for (const [source, owned] of runtimeOwners) if ([...affected].some(file => source.test(file))) add(test => owned.test(test))
  const groups: Record<GroupName, () => void> = {
    adminInterface: () => add(groupPredicates.adminInterface),
    packages: () => add(groupPredicates.packages),
    cli: () => add(groupPredicates.cli),
    serverJourneys: () => add(groupPredicates.serverJourneys),
    inventoryTests: () => add(groupPredicates.inventoryTests),
    upstreamPinTests: () => add(groupPredicates.upstreamPinTests),
    allIntegration: () => add(groupPredicates.allIntegration),
    allAdapters: () => add(groupPredicates.allAdapters),
  }
  const containerMatches = selectedBase === null || diff === null
    ? []
    : changed.filter(file => containerInputRules.some(rule => rule.match.test(file)))
  const containers = selectedBase === null || diff === null
    ? { run: false, matched: [] as string[], reason: 'missing or ambiguous ancestor base; skipping pnpm test:containers' }
    : containerMatches.length > 0
      ? { run: true, matched: containerMatches, reason: `container inputs changed: ${containerMatches.join(', ')}` }
      : { run: false, matched: [] as string[], reason: 'no container inputs changed; skipping pnpm test:containers' }
  if (full) reasons.push('explicit full suite')
  if (selectedBase === null || diff === null) reasons.push('missing or ambiguous ancestor base')
  for (const file of changed) {
    if (generatedReferences.has(file)) { referenceChecks.add(generatedReferences.get(file)!); continue }
    if (nonRuntimeRules.some(rule => rule.test(file))) continue
    if (packageDocFiles.has(file)) { groups.packages(); continue }
    runtime = true
    if (!existsSync(resolve(root, file)) && !deletableSourceRules.some(rule => rule.test(file))) {
      reasons.push(`deleted runtime input: ${file}`)
      continue
    }
    if (/^(?:src|test\/(?!browser\/)).*\.test\.ts$/.test(file)) continue
    const matchedRules = pathRules.filter(candidate => candidate.match.test(file))
    if (matchedRules.length) {
      for (const rule of matchedRules) {
        if (rule.browser) browser = true
        if (rule.axiCheck) axiCheck = true
        if (rule.tests) add(test => rule.tests!.test(test))
        for (const group of rule.groups ?? []) groups[group]()
      }
      continue
    }
    reasons.push(`full-suite owner or unknown path: ${file}`)
  }
  if (!reasons.length && (changed.length === 0 || runtime && selected.size === 0 && !browser && !axiCheck && !containers.run)) {
    reasons.push('empty affected selection')
  }
  const mode = reasons.length ? 'full' : selected.size || browser || axiCheck || containers.run ? 'affected' : 'docs'
  const checks = [...referenceChecks].map((script): [string, ...string[]] => ['node', script])
  if (mode === 'full' || runtime) checks.push(['node', 'scripts/upstream-inventory.mjs'],
    ['node', 'scripts/mg-headless-schema.ts'], ['node', 'scripts/test-gate.ts', '--check-owners'], ['pnpm', 'lint'])
  const selectedTests = mode === 'full' ? tests : [...selected].sort()
  if (selectedTests.length) checks.push(['pnpm', 'exec', 'vitest', 'run', ...(mode === 'full' ? [] : selectedTests)])
  if (browser) checks.push(['pnpm', 'test:browser'])
  if (axiCheck) checks.push(['pnpm', 'test:axi'])
  if (containers.run) checks.push(['pnpm', 'test:containers'])
  return { mode, reasons: reasons.length ? reasons : [mode === 'docs' ? 'documentation and generated references' : 'import dependents and explicit runtime owners'],
    base: selectedBase, head, inputSha256: hash.digest('hex'), node: process.version, changed, tests: selectedTests, checks, containers }
}

export function unownedAppModules(root: string) {
  const tracked = git(root, ['ls-files', '-z'])
  const untracked = git(root, ['ls-files', '--others', '--exclude-standard', '-z'])
  if (tracked === null || untracked === null) throw new Error('Cannot enumerate repository inputs')
  const files = [...new Set((tracked + '\0' + untracked).split('\0').filter(Boolean))].sort()
  const tests = files.filter(file => /^(src|test\/(?!browser\/)).*\.test\.ts$/.test(file) && existsSync(resolve(root, file)))
  const { dependencies, dependents } = buildImportGraphs(root, files)
  const underApp = new Set(['src/server/app.ts'])
  for (const file of underApp) {
    for (const dependency of dependencies.get(file) ?? []) underApp.add(dependency)
  }
  const explicitOwnerRules = pathRules.filter(rule => !rule.catchAll)
  const ruleSelectsSurvivingCheck = (rule: PathRule) => {
    const specificGroups = (rule.groups ?? []).filter(group => group !== 'serverJourneys')
    const hasSpecificTarget = Boolean(rule.browser || rule.axiCheck || rule.tests || specificGroups.length)
    if (!hasSpecificTarget) return false
    if (rule.tests !== undefined && !tests.some(test => rule.tests!.test(test))) return false
    if (specificGroups.some(group => !tests.some(groupPredicates[group]))) return false
    return true
  }
  const unowned: string[] = []
  for (const file of [...underApp].sort()) {
    if (!file.startsWith('src/') || file.endsWith('.test.ts') || compositionRoots.has(file)) continue
    if (fullFallbackSourceRules.some(rule => rule.test(file))) continue
    const matchedPathRules = explicitOwnerRules.filter(rule => rule.match.test(file))
    const reachable = propagateDependents(dependents, [file])
    const matchedRuntimeOwners = runtimeOwners.filter(([source]) => [...reachable].some(dependent => source.test(dependent)))
    if (matchedPathRules.length === 0 && matchedRuntimeOwners.length === 0) {
      unowned.push(file)
      continue
    }
    if (!matchedPathRules.every(ruleSelectsSurvivingCheck) ||
      !matchedRuntimeOwners.every(([, owned]) => tests.some(test => owned.test(test)))) {
      unowned.push(file)
    }
  }
  return unowned
}

function recordDirectory() {
  return process.env.ARTIUM_AXI_GATE_RECORDS ?? join(process.env.XDG_STATE_HOME ?? join(homedir(), '.local/state'), 'artium-axi/test-gate')
}

function installedIdentity(root: string) {
  const digest = (path: string) => existsSync(path) ? createHash('sha256').update(readFileSync(path)).digest('hex') : null
  return { pnpm: process.env.npm_config_user_agent?.match(/^pnpm\/(\S+)/)?.[1] ?? null, platform: `${process.platform}-${process.arch}`,
    root: digest(resolve(root, 'node_modules/.pnpm/lock.yaml')), tools: digest(resolve(root, 'tools/node_modules/.pnpm/lock.yaml')) }
}

function recordKey(root: string, plan: ReturnType<typeof selectGate>) {
  const environment = Object.entries(process.env).filter(([name]) => recordedEnvironment.test(name) && !unrecordedEnvironment.has(name))
    .sort(([left], [right]) => left < right ? -1 : 1)
  return createHash('sha256').update(JSON.stringify([plan.inputSha256, plan.base, plan.checks, installedIdentity(root), environment])).digest('hex')
}

function recordPass(key: string, plan: ReturnType<typeof selectGate>) {
  const directory = recordDirectory()
  mkdirSync(directory, { recursive: true })
  for (const name of readdirSync(directory)) {
    const path = join(directory, name)
    if (Date.now() - statSync(path).mtimeMs > recordRetentionMs) unlinkSync(path)
  }
  const path = join(directory, `${key}.json`)
  writeFileSync(`${path}.tmp`, JSON.stringify({ key, head: plan.head, base: plan.base, mode: plan.mode, checks: plan.checks, recordedAt: new Date().toISOString() }))
  renameSync(`${path}.tmp`, path)
}

type Check = string[]
type Outcome = { check: Check; exit: number | null; seconds: number }
type HostLock = { path: string; release: (kill?: boolean) => Promise<void> }

function ensureOwnedDirectory(dir: string, uid: number) {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const info = statSync(dir)
  if (!info.isDirectory() || info.uid !== uid) throw new Error(`Lock directory is not owned by uid ${uid}: ${dir}`)
}

function linkRuntimeLock(runtimeLock: string, stableLock: string, uid: number) {
  ensureOwnedDirectory(dirname(runtimeLock), uid)
  try {
    if (lstatSync(runtimeLock).isSymbolicLink() && readlinkSync(runtimeLock) === stableLock) return runtimeLock
  } catch {}
  const tempLink = `${runtimeLock}.${process.pid}.tmp`
  try { unlinkSync(tempLink) } catch {}
  symlinkSync(stableLock, tempLink)
  renameSync(tempLink, runtimeLock)
  return runtimeLock
}

export function hostLockPath(
  options: { uid?: number | null; runtimeBase?: string; tempBase?: string } = {},
) {
  const lockName = 'test-gate.lock'
  const uid = options.uid !== undefined ? options.uid : (typeof process.getuid === 'function' ? process.getuid() : null)
  const runtimeBase = options.runtimeBase ?? '/run/user'
  if (uid !== null) {
    const tempDir = join(options.tempBase ?? '/tmp', `artium-axi-${uid}`)
    const stableLock = join(tempDir, lockName)
    let hasStable = false
    try {
      ensureOwnedDirectory(tempDir, uid)
      hasStable = true
    } catch {}
    const runtimeDir = join(runtimeBase, String(uid))
    try {
      const info = statSync(runtimeDir)
      if (info.isDirectory() && info.uid === uid) {
        accessSync(runtimeDir, constants.W_OK)
        const runtimeLock = join(runtimeDir, 'artium-axi', lockName)
        if (hasStable) return linkRuntimeLock(runtimeLock, stableLock, uid)
        ensureOwnedDirectory(dirname(runtimeLock), uid)
        return runtimeLock
      }
    } catch {}
    return stableLock
  }
  return join(options.tempBase ?? tmpdir(), 'artium-axi', lockName)
}

function signalProcessTree(child: ChildProcess, signal: NodeJS.Signals) {
  if (process.platform !== 'win32' && child.pid !== undefined) {
    try {
      process.kill(-child.pid, signal)
      return
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ESRCH') return
    }
  }
  if (child.exitCode === null && child.signalCode === null) {
    try { child.kill(signal) } catch {}
  }
}

function isProcessGroupAlive(pgid: number) {
  try {
    process.kill(-pgid, 0)
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== 'ESRCH'
  }
  if (process.platform !== 'linux') return true
  try {
    for (const entry of readdirSync('/proc')) {
      if (!/^\d+$/.test(entry)) continue
      try {
        const stat = readFileSync(`/proc/${entry}/stat`, 'utf8')
        const closeParen = stat.lastIndexOf(')')
        if (closeParen === -1) continue
        const fields = stat.slice(closeParen + 2).split(' ')
        if (Number(fields[2]) === pgid && fields[0] !== 'Z' && fields[0] !== 'X') return true
      } catch {}
    }
    return false
  } catch {
    return true
  }
}

async function waitForProcessTrees(children: Set<ChildProcess>, groups: Set<number>, graceMs = 5_000) {
  const deadline = Date.now() + graceMs
  let escalated = false
  const allDead = () =>
    [...children].every(child => child.exitCode !== null || child.signalCode !== null) &&
    [...groups].every(pgid => !isProcessGroupAlive(pgid))
  while (!allDead()) {
    if (!escalated && Date.now() >= deadline) {
      escalated = true
      for (const child of children) signalProcessTree(child, 'SIGKILL')
      for (const pgid of groups) {
        try { process.kill(-pgid, 'SIGKILL') } catch {}
      }
    }
    await new Promise(resolveTick => setTimeout(resolveTick, 25))
  }
  groups.clear()
}

function spawnLockHolder(lockPath: string, nonBlocking: boolean, onSpawn: (child: ChildProcess) => void) {
  return new Promise<{ child: ChildProcess | null; busy: boolean }>((resolvePromise, rejectPromise) => {
    const args = [
      nonBlocking ? '-n' : '-x',
      lockPath,
      'sh',
      '-c',
      'printf "%s\\n" "$1" > "$2"; printf "acquired\\n"; IFS= read -r _',
      '_',
      String(process.pid),
      lockPath,
    ]
    const child = spawn('flock', args, { detached: process.platform !== 'win32', stdio: ['pipe', 'pipe', 'pipe'] })
    onSpawn(child)
    let stdout = ''
    let stderr = ''
    let settled = false
    const settle = (fn: () => void) => {
      if (settled) return
      settled = true
      fn()
    }
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', chunk => {
      stdout += chunk
      if (stdout.includes('acquired\n')) settle(() => resolvePromise({ child, busy: false }))
    })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('error', error => settle(() => rejectPromise(error)))
    child.on('close', code => {
      if (nonBlocking && code === 1) settle(() => resolvePromise({ child: null, busy: true }))
      else settle(() => rejectPromise(new Error(`flock exited (${code ?? 'signal'}): ${stderr.trim()}`)))
    })
  })
}

async function acquireHostLock(lockPath: string, registerHolder: (release: (kill?: boolean) => Promise<void>) => void): Promise<HostLock> {
  mkdirSync(dirname(lockPath), { recursive: true })
  let holder: ChildProcess | null = null
  let released = false
  const releaseHolder = async (kill = false) => {
    if (released) return
    released = true
    const current = holder
    if (!current || current.exitCode !== null || current.signalCode !== null) return
    await new Promise<void>(resolvePromise => {
      current.once('close', () => resolvePromise())
      current.stdin?.end()
      if (kill && current.exitCode === null && current.signalCode === null) signalProcessTree(current, 'SIGTERM')
    })
  }
  registerHolder(releaseHolder)
  try {
    const first = await spawnLockHolder(lockPath, true, child => { holder = child })
    if (first.busy) {
      process.stderr.write(`test-gate: waiting for another test:gate run to finish (${lockPath})\n`)
      await spawnLockHolder(lockPath, false, child => { holder = child })
    }
  } catch (error) {
    await releaseHolder(true)
    throw error
  }
  return { path: lockPath, release: releaseHolder }
}

function isHeavyStage(stage: Check[]) {
  return stage.some(check => (check[0] === 'pnpm' && check[1] === 'lint') || check.includes('vitest'))
}

function runCheck(
  root: string,
  plan: ReturnType<typeof selectGate>,
  [command, ...args]: Check,
  children: Set<ChildProcess>,
  groups: Set<number>,
) {
  return new Promise<Outcome>(resolvePromise => {
    const started = performance.now()
    const env = command === 'pnpm' && args[0] === 'lint' ? { ...process.env, ARTIUM_AXI_LINT_BASE: plan.base ?? '' } : process.env
    const streamed = args.includes('vitest') || args[0] === 'test:containers'
    const detached = process.platform !== 'win32'
    const child = spawn(command, args, { cwd: root, env, detached, stdio: ['ignore', streamed ? 2 : 'pipe', streamed ? 2 : 'pipe'] })
    children.add(child)
    if (detached && child.pid !== undefined) groups.add(child.pid)
    const chunks: Buffer[] = []
    child.stdout?.on('data', chunk => chunks.push(chunk))
    child.stderr?.on('data', chunk => chunks.push(chunk))
    const finish = (exit: number | null) => {
      children.delete(child)
      if (chunks.length) process.stderr.write(Buffer.concat(chunks))
      resolvePromise({ check: [command, ...args], exit, seconds: (performance.now() - started) / 1000 })
    }
    child.on('error', () => finish(127))
    child.on('close', code => finish(code))
  })
}

async function shutdownProcessTrees(children: Set<ChildProcess>, groups: Set<number>, graceMs = 5_000) {
  for (const child of children) signalProcessTree(child, 'SIGTERM')
  for (const pgid of groups) {
    try { process.kill(-pgid, 'SIGTERM') } catch {}
  }
  await waitForProcessTrees(children, groups, graceMs)
}

async function runStage(
  root: string,
  plan: ReturnType<typeof selectGate>,
  checks: Check[],
  children: Set<ChildProcess>,
  groups: Set<number>,
) {
  let failure: Outcome | undefined
  let failShutdown: Promise<void> | undefined
  await Promise.all(checks.map(async check => {
    const outcome = await runCheck(root, plan, check, children, groups)
    console.log(encode({ check: outcome.check, exit: outcome.exit, seconds: outcome.seconds }))
    if (outcome.exit !== 0 && !failure) {
      failure = outcome
      failShutdown = shutdownProcessTrees(children, groups)
    }
  }))
  if (failShutdown) await failShutdown
  else await waitForProcessTrees(children, groups)
  return failure
}

async function main() {
  let values
  try {
    ;({ values } = parseArgs({ options: { base: { type: 'string' }, plan: { type: 'boolean' },
      full: { type: 'boolean' }, fresh: { type: 'boolean' }, 'check-owners': { type: 'boolean' }, help: { type: 'boolean' } }, strict: true, allowPositionals: false }))
  } catch (error) {
    console.log(encode({ error: (error as Error).message, help: [help] }))
    return 2
  }
  if (values.help) { console.log(help); return 0 }
  const root = process.cwd()
  if (values['check-owners']) {
    const unowned = unownedAppModules(root)
    console.log(encode(unowned.length
      ? { unowned, help: ['Add a runtimeOwners entry or explicit owner rule in scripts/test-gate.ts for each unowned module wired behind src/server/app.ts.'] }
      : { unowned }))
    return unowned.length ? 1 : 0
  }
  const plan = selectGate(root, values)
  const key = recordKey(root, plan)
  console.log(encode({ ...plan, record: key }))
  if (values.plan) return 0
  const recorded = join(recordDirectory(), `${key}.json`)
  if (!values.fresh && existsSync(recorded)) {
    console.log(encode({ reused: recorded }))
    return 0
  }
  const stageChecks = new Set(['test:browser', 'test:axi', 'test:containers'])
  const stages = [
    plan.checks.filter(check => !stageChecks.has(check[1])),
    plan.checks.filter(check => check[1] === 'test:browser'),
    plan.checks.filter(check => check[1] === 'test:axi'),
    plan.checks.filter(check => check[1] === 'test:containers'),
  ]
  const activeChildren = new Set<ChildProcess>()
  const activeGroups = new Set<number>()
  let releaseActiveLock: ((kill?: boolean) => Promise<void>) | null = null
  let shutdownPromise: Promise<void> | null = null
  const signalHandlers = new Map<NodeJS.Signals, () => void>()
  const signals: NodeJS.Signals[] = ['SIGINT', 'SIGTERM', 'SIGHUP']
  const cleanupSignals = () => {
    for (const [sig, fn] of signalHandlers) process.off(sig, fn)
  }
  for (const signal of signals) {
    const handler = () => {
      if (shutdownPromise) {
        for (const child of activeChildren) signalProcessTree(child, 'SIGKILL')
        for (const pgid of activeGroups) {
          try { process.kill(-pgid, 'SIGKILL') } catch {}
        }
        return
      }
      shutdownPromise = (async () => {
        for (const child of activeChildren) signalProcessTree(child, 'SIGTERM')
        for (const pgid of activeGroups) {
          try { process.kill(-pgid, 'SIGTERM') } catch {}
        }
        await waitForProcessTrees(activeChildren, activeGroups)
        if (releaseActiveLock) await releaseActiveLock(true)
        cleanupSignals()
        process.kill(process.pid, signal)
      })()
    }
    signalHandlers.set(signal, handler)
    process.on(signal, handler)
  }
  try {
    for (const stage of stages) {
      if (!stage.length) continue
      let failure: Outcome | undefined
      if (isHeavyStage(stage)) {
        const lock = await acquireHostLock(hostLockPath(), release => { releaseActiveLock = release })
        try {
          failure = await runStage(root, plan, stage, activeChildren, activeGroups)
        } finally {
          if (shutdownPromise) await shutdownPromise
          else {
            await waitForProcessTrees(activeChildren, activeGroups)
            await lock.release(false)
          }
          releaseActiveLock = null
        }
      } else {
        failure = await runStage(root, plan, stage, activeChildren, activeGroups)
      }
      if (shutdownPromise) await shutdownPromise
      if (failure) return failure.exit ?? 1
    }
  } finally {
    cleanupSignals()
  }
  recordPass(key, plan)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = await main() }
  catch (error) {
    console.log(encode({ error: (error as Error).message, help: ['Run pnpm test for the full suite; repair the selector before delivery.'] }))
    process.exitCode = 1
  }
}
