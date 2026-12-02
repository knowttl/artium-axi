import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { encode } from '@toon-format/toon'
import ts from 'typescript'

const help = 'node scripts/test-gate.ts [--base <commit>] [--plan] [--full] [--fresh]\n' +
  'Select local checks against the unique merge base with origin/main.\n' +
  '--base <commit>  Use an explicit ancestor instead.\n' +
  '--plan           Print selection and input identity without running checks.\n' +
  '--full           Require the full suite (releases and weekly local validation).\n' +
  '--fresh          Run the checks even when an identical pass is recorded.\n' +
  'Examples: pnpm test:gate; pnpm test:gate --plan; pnpm test:gate --full; pnpm test:gate --full --fresh'
const recordedEnvironment = /^(?:CI|TZ|LANG|LC_ALL|NODE_ENV|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|ARTIUM_.*)$/
const unrecordedEnvironment = new Set(['ARTIUM_AXI_GATE_RECORDS'])
const recordRetentionMs = 30 * 24 * 60 * 60 * 1000

function git(root: string, args: string[]) {
  const result = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' })
  return result.status === 0 ? result.stdout.trimEnd() : null
}

const moduleSourceExtension = /\.(?:[cm]?ts|tsx|[cm]?js)$/

function affectedFiles(root: string, files: string[], changed: string[]) {
  const dependents = new Map<string, Set<string>>()
  const options = { moduleResolution: ts.ModuleResolutionKind.NodeNext, resolveJsonModule: true, allowJs: true }
  for (const file of files.filter(file => moduleSourceExtension.test(file) && existsSync(resolve(root, file)))) {
    const path = resolve(root, file)
    for (const imported of ts.preProcessFile(readFileSync(path, 'utf8'), true, true).importedFiles) {
      if (!imported.fileName.startsWith('.')) continue
      const resolved = ts.resolveModuleName(imported.fileName, path, options, ts.sys).resolvedModule
      const dependency = relative(root, resolved?.resolvedFileName ?? resolve(dirname(path), imported.fileName))
      if (!dependents.has(dependency)) dependents.set(dependency, new Set())
      dependents.get(dependency)!.add(file)
    }
  }
  const affected = new Set(changed)
  for (const file of affected) for (const dependent of dependents.get(file) ?? []) affected.add(dependent)
  return affected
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
  const affected = new Set(deleted)
  for (const file of affected) for (const dependent of dependents.get(file) ?? []) affected.add(dependent)
  return affected
}

type GroupName = 'adminInterface' | 'packages' | 'cli' | 'serverJourneys' | 'inventoryTests' | 'upstreamPinTests' | 'allIntegration' | 'allAdapters'
type PathRule = {
  match: RegExp
  groups?: GroupName[]
  tests?: RegExp
  browser?: boolean
  axiCheck?: boolean
}
type ContainerRule = { match: RegExp; reason: string }

const generatedReferences = new Map([
  ['docs/errors.md', 'scripts/errors-reference.ts'],
  ['docs/awx-parity-matrix.md', 'scripts/awx-parity.mjs'],
])

const nonRuntimeRules: RegExp[] = [
  /^docs\//,
  /^(?:CONTRIBUTING|AGENTS)\.md$/,
  /^\.(?:no-mistakes\.yaml|gitignore)$/,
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
  [/^src\/server\/transfer/, /^test\/integration\/(?:mg-mail-)?transfers\.test\.ts$/],
]

const pathRules: PathRule[] = [
  { match: /^test\/browser\/.*\.(?:mjs|mts|ts)$/, browser: true },
  { match: /^test\/fake-service\/browser-auth\.mjs$/, browser: true },
  { match: /^skill\//, groups: ['cli'] },
  { match: /^src\/cli\/.*\.ts$/, groups: ['cli'] },
  { match: /^(?:src\/(?:views|client)\/.*\.tsx?|src\/server\/admin\/design\/.*\.css)$/, groups: ['adminInterface', 'serverJourneys'] },
  { match: /^src\/shared\/.*\.(?:ts|json)$/, groups: ['cli', 'serverJourneys'] },
  { match: /^src\/server\/store\/migrations\/.*\.sql$/, groups: ['serverJourneys'] },
  { match: /^src\/server\/(?!(?:app|config|adapters\/types)\.ts$).*\.tsx?$/, groups: ['serverJourneys'] },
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
      if (/^src\/server\/(?:app|config|adapters\/types)\.ts$/.test(file)) {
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
    adminInterface: () => add(file => /^test\/(?:admin-client-assets|admin-status|design-system|inline-styles)\.test\.ts$/.test(file) ||
      /^test\/integration\/admin-/.test(file)),
    packages: () => add(file => /^test\/(?:npm-package|client-package)\.test\.ts$/.test(file)),
    cli: () => {
      add(file => file.startsWith('src/cli/') || /^test\/cli(?:[.-])/.test(file))
      add(file => /^test\/integration\/(?:api|beyondtrust|checkpoint|cli-auth|file-input|hybrid|mg-mail-transfers|tool-skills|transfers)\.test\.ts$/.test(file))
      groups.packages()
    },
    serverJourneys: () => {
      add(file => /^test\/integration\/(?:api|cli-auth|tool-skills|transfers)\.test\.ts$/.test(file))
      add(file => /^test\/integration\/(?:ado-auth|audit|audited-run|published-credentials|rotation|trusted-ca)\.test\.ts$/.test(file))
      add(file => file === 'test/cli.test.ts' || file === 'test/tool-skills.test.ts')
    },
    inventoryTests: () => add(file => /^test\/(?:upstreams|offered-commands|upstream-parser-inventory|upstream-write-settings|write-operations|write-authorization|awx-parity|mg-headless-schema)\.test\.ts$/.test(file)),
    upstreamPinTests: () => {
      groups.inventoryTests()
      add(file => /^test\/(?:scoped-pins|pin-freshness|awx-package|tool-skills|fake-service)\.test\.ts$/.test(file))
    },
    allIntegration: () => add(file => file.startsWith('test/integration/')),
    allAdapters: () => add(file => file.startsWith('src/server/adapters/')),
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
    ['node', 'scripts/mg-headless-schema.ts'], ['pnpm', 'lint'])
  const selectedTests = mode === 'full' ? tests : [...selected].sort()
  if (selectedTests.length) checks.push(['pnpm', 'exec', 'vitest', 'run', ...(mode === 'full' ? [] : selectedTests)])
  if (browser) checks.push(['pnpm', 'test:browser'])
  if (axiCheck) checks.push(['pnpm', 'test:axi'])
  if (containers.run) checks.push(['pnpm', 'test:containers'])
  return { mode, reasons: reasons.length ? reasons : [mode === 'docs' ? 'documentation and generated references' : 'import dependents and explicit runtime owners'],
    base: selectedBase, head, inputSha256: hash.digest('hex'), node: process.version, changed, tests: selectedTests, checks, containers }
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

function runCheck(root: string, plan: ReturnType<typeof selectGate>, [command, ...args]: Check, children: Set<ChildProcess>) {
  return new Promise<Outcome>(resolvePromise => {
    const started = performance.now()
    const env = command === 'pnpm' && args[0] === 'lint' ? { ...process.env, ARTIUM_AXI_LINT_BASE: plan.base ?? '' } : process.env
    const streamed = args.includes('vitest') || args[0] === 'test:containers'
    const child = spawn(command, args, { cwd: root, env, stdio: ['inherit', streamed ? 2 : 'pipe', streamed ? 2 : 'pipe'] })
    children.add(child)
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

async function runStage(root: string, plan: ReturnType<typeof selectGate>, checks: Check[]) {
  const children = new Set<ChildProcess>()
  let failure: Outcome | undefined
  await Promise.all(checks.map(async check => {
    const outcome = await runCheck(root, plan, check, children)
    console.log(encode({ check: outcome.check, exit: outcome.exit, seconds: outcome.seconds }))
    if (outcome.exit !== 0 && !failure) {
      failure = outcome
      for (const child of children) child.kill('SIGTERM')
    }
  }))
  return failure
}

async function main() {
  let values
  try {
    ;({ values } = parseArgs({ options: { base: { type: 'string' }, plan: { type: 'boolean' },
      full: { type: 'boolean' }, fresh: { type: 'boolean' }, help: { type: 'boolean' } }, strict: true, allowPositionals: false }))
  } catch (error) {
    console.log(encode({ error: (error as Error).message, help: [help] }))
    return 2
  }
  if (values.help) { console.log(help); return 0 }
  const root = process.cwd()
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
  for (const stage of stages) {
    const failure = stage.length ? await runStage(root, plan, stage) : undefined
    if (failure) return failure.exit ?? 1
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
