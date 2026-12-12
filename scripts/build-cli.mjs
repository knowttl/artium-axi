import { build } from 'esbuild'
import { randomUUID } from 'node:crypto'
import { readFileSync, renameSync, rmSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const pickFlags = (flags, keep) => Object.fromEntries(keep.filter(k => flags && Object.hasOwn(flags, k)).map(k => [k, flags[k]]))

function dedupCommands(commands) {
  const table = []
  const indexByKey = new Map()
  const intern = flags => {
    if (!flags || !Object.keys(flags).length) return -1
    const key = JSON.stringify(flags)
    let index = indexByKey.get(key)
    if (index === undefined) indexByKey.set(key, index = table.length), table.push(flags)
    return index
  }
  return {
    f: table,
    c: commands.map(({ flags, ...rest }) => {
      const f = intern(flags)
      if (Object.keys(rest).length === 1 && Object.hasOwn(rest, 'command')) return f >= 0 ? [rest.command, f] : rest.command
      return f >= 0 ? { ...rest, f } : rest
    }),
  }
}

function projectAwxParity(parityPath) {
  const awx = JSON.parse(readFileSync(join(dirname(parityPath), 'awx-axi.json'), 'utf8'))
  const parity = JSON.parse(readFileSync(parityPath, 'utf8'))
  const configWrite = new Map(awx.commands.filter(r => r.effect === 'configuration-write').map(r => [r.command, r.flags]))
  const d = []
  const descIndex = new Map()
  const intern = text => descIndex.has(text) ? descIndex.get(text) : (descIndex.set(text, d.length), d.push(text) - 1)
  return {
    d,
    c: parity.commands
      .filter(entry => configWrite.has(entry.command))
      .map(entry => {
        const allowed = configWrite.get(entry.command)
        return [entry.command, entry.flags.filter(flag => Object.hasOwn(allowed, flag.name)).flatMap(flag => [flag.name, intern(flag.description)])]
      }),
  }
}

function projectToolInventory(tool, data) {
  const fileFlags = data.adapterBoundary?.inputFileFlags ?? (tool === 'mg-axi' ? ['file'] : [])
  const hasFileFlag = route => fileFlags.some(name => Object.hasOwn(route.flags ?? {}, name))
  const projected = {
    version: data.version,
    discovery: data.discovery,
    ...(data.unsafeOverrides ? { unsafeOverrides: data.unsafeOverrides } : {}),
    ...(data.blockedCommands ? { blockedCommands: data.blockedCommands } : {}),
  }
  if (data.adapterBoundary) {
    const ab = data.adapterBoundary
    projected.adapterBoundary = {
      ...(ab.unsafeOverrides ? { unsafeOverrides: ab.unsafeOverrides } : {}),
      ...(ab.inputFileFlags ? { inputFileFlags: ab.inputFileFlags } : {}),
      ...(tool === 'az-axi' && ab.globalFlags ? { globalFlags: ab.globalFlags.map(({ name }) => ({ name })) } : {}),
      ...(tool === 'awx-axi' && ab.structuredInputFlags ? { structuredInputFlags: ab.structuredInputFlags } : {}),
      ...(tool === 'gitea-axi' && ab.checksWatchTimeoutSeconds !== undefined ? { checksWatchTimeoutSeconds: ab.checksWatchTimeoutSeconds } : {}),
    }
  }
  if (tool === 'proxmox-axi') {
    projected.writeOperations = data.writeOperations
    projected.streamCommands = data.streamCommands.map(({ command, operationId, path, effect, flags }) => ({ command, operationId, path, effect, flags }))
  }
  if (tool === 'technitium-axi') {
    projected.writeContracts = [{ secrets: [...new Set(data.writeContracts.flatMap(contract => contract.secrets))] }]
  }

  const sourceCommands = data.commands ?? []
  const kept = new Set()
  const commands = []
  const keep = (route, entry) => { kept.add(route.command); commands.push(entry) }

  for (const route of sourceCommands) {
    if (tool === 'az-axi') {
      if (['rg query', 'logs query', 'api'].includes(route.handlerCommand)) {
        keep(route, { command: route.command, handlerCommand: route.handlerCommand, flags: route.flags,
          shortFlags: route.shortFlags, flagAliases: route.flagAliases, positionalInput: route.positionalInput })
      } else if (hasFileFlag(route)) keep(route, { command: route.command, flags: pickFlags(route.flags, fileFlags) })
    } else if (tool === 'gitea-axi') {
      keep(route, { command: route.command, flags: route.flags,
        ...(hasFileFlag(route) ? { shortFlags: route.shortFlags, repeatableFlags: route.repeatableFlags } : {}) })
    } else if (tool === 'unifi-axi' || tool === 'proxmox-axi') {
      keep(route, { command: route.command, flags: route.flags })
    } else if (tool === 'technitium-axi') {
      keep(route, { command: route.command, flags: route.flags,
        ...(route.operation !== undefined ? { operation: route.operation } : {}),
        ...(route.nativeInput !== undefined ? { nativeInput: route.nativeInput } : {}) })
    } else if (tool === 'gh-axi') {
      keep(route, { command: route.command, effect: route.effect, flags: route.flags, ...(route.repository ? { repository: route.repository } : {}) })
    } else if (tool === 'awx-axi') {
      if (route.effect === 'configuration-write') {
        keep(route, { command: route.command, effect: route.effect, flags: route.flags,
          positionals: { names: route.positionals?.names ?? [] },
          ...(route.securityAdministration ? { securityAdministration: route.securityAdministration } : {}) })
      } else if (!['blocked', 'secure-input'].includes(route.effect) || hasFileFlag(route)) {
        keep(route, { command: route.command, effect: route.effect, flags: pickFlags(route.flags, fileFlags),
          positionals: { names: route.positionals?.names ?? [] } })
      }
    } else if (['beyondtrust-axi', 'checkpoint-axi', 'hybrid-axi', 'tenable-axi'].includes(tool)) {
      if (route.effect !== 'blocked' || hasFileFlag(route)) {
        keep(route, { command: route.command, effect: route.effect, flags: pickFlags(route.flags, fileFlags) })
      }
    } else if (tool === 'ldap-axi') {
      keep(route, { command: route.command, flags: pickFlags(route.flags, [...fileFlags, ...(data.adapterBoundary?.unsafeOverrides ?? [])]) })
    } else if (hasFileFlag(route)) {
      keep(route, { command: route.command, flags: pickFlags(route.flags, fileFlags) })
    }
  }

  if (tool === 'falcon-axi') {
    const booleanUnsafe = (data.unsafeOverrides ?? []).filter(name => sourceCommands.some(route => route.flags?.[name] === 'boolean'))
    if (booleanUnsafe.length) {
      let target = commands.find(entry => entry.command === 'home')
      if (!target) { target = { command: 'home', flags: {} }; kept.add('home'); commands.unshift(target) }
      for (const name of booleanUnsafe) target.flags[name] = 'boolean'
    }
  }

  // Preserve longest-prefix matching for inputFileFlags when a kept command is a prefix of an omitted command.
  const keptFilePrefixes = commands.filter(entry => entry.command && hasFileFlag(entry)).map(entry => `${entry.command} `)
  if (keptFilePrefixes.length) {
    for (const route of sourceCommands) {
      if (!kept.has(route.command) && keptFilePrefixes.some(prefix => route.command.startsWith(prefix))) {
        keep(route, { command: route.command, flags: {} })
      }
    }
  }

  if (tool === 'unifi-axi' || tool === 'proxmox-axi' || tool === 'gitea-axi') {
    commands.sort((a, b) => b.command.length - a.command.length)
  }
  const keys = [...Object.keys(projected), 'commands']
  projected.cmd = dedupCommands(commands)
  return { payload: projected, keys }
}

const runtimeNamespace = 'cli-inventory-runtime'
const runtimeSource = `
export function hydrateInventory(raw) {
  const data = JSON.parse(raw);
  const { f, c } = data.cmd;
  delete data.cmd;
  data.commands = c.map((entry) => {
    if (typeof entry === "string") return { command: entry, flags: {} };
    if (Array.isArray(entry)) return { command: entry[0], flags: f[entry[1]] };
    const { f: index, ...rest } = entry;
    rest.flags = index === undefined ? {} : f[index];
    return rest;
  });
  return data;
}
export function hydrateAwxParity(raw) {
  const { d, c } = JSON.parse(raw);
  return {
    commands: c.map(([command, pairs]) => {
      const flags = [];
      for (let i = 0; i < pairs.length; i += 2) flags.push({ name: pairs[i], description: d[pairs[i + 1]] });
      return { command, flags };
    }),
  };
}
`

const zodSource = `
const NEVER = Symbol('NEVER');
export class ZodError extends Error { constructor(issues) { super(issues.map(i => i.message).join('; ')); this.issues = issues; } }
const ok = data => ({ ok: true, data });
const err = (message = 'Invalid', path = [], code = 'custom') => ({ ok: false, issues: [{ code, message, path }] });
class S {
  constructor(run, extra) { this._r = run; if (extra) Object.assign(this, extra); }
  safeParse(v) { const r = this._r(v); return r.ok ? { success: true, data: r.data } : { success: false, error: new ZodError(r.issues) }; }
  parse(v) { const r = this._r(v); if (!r.ok) throw new ZodError(r.issues); return r.data; }
  optional() { return new S(v => v === undefined ? ok(undefined) : this._r(v)); }
  nullable() { return new S(v => v === null ? ok(null) : this._r(v)); }
  default(d) { return new S(v => v === undefined ? ok(typeof d === 'function' ? d() : d) : this._r(v)); }
  readonly() { return this; }
  refine(fn, msg = 'Invalid') {
    const out = new S(v => { const r = this._r(v); return !r.ok ? r : fn(r.data) ? r : err(typeof msg === 'string' ? msg : 'Invalid'); }, { shape: this.shape, element: this.element, options: this.options });
    for (const k of ['min', 'max', 'regex', 'trim', 'toUpperCase', 'url', 'int', 'positive', 'nonnegative', 'extend', 'safeExtend', 'omit', 'passthrough']) {
      if (this[k]) out[k] = (...a) => this[k](...a).refine(fn, msg);
    }
    return out;
  }
  superRefine(fn) { return new S(v => { const r = this._r(v); if (!r.ok) return r; const issues = []; fn(r.data, { addIssue: i => issues.push({ code: i.code ?? 'custom', message: i.message ?? 'Invalid', path: i.path ?? [] }) }); return issues.length ? { ok: false, issues } : r; }, { shape: this.shape }); }
  transform(fn) { return new S(v => { const r = this._r(v); if (!r.ok) return r; const issues = []; const out = fn(r.data, { addIssue: i => issues.push({ code: i.code ?? 'custom', message: i.message ?? 'Invalid', path: i.path ?? [] }) }); return issues.length || out === NEVER ? { ok: false, issues: issues.length ? issues : [{ code: 'custom', message: 'Invalid', path: [] }] } : ok(out); }); }
  safeExtend(s) { return this.extend ? this.extend(s) : this; }
}
const mkStr = (checks = []) => {
  const s = new S(v => {
    if (typeof v !== 'string') return err('Expected string');
    let cur = v;
    for (const c of checks) { const next = c(cur); if (next === false) return err('Invalid string'); if (typeof next === 'string') cur = next; }
    return ok(cur);
  });
  s.min = n => mkStr([...checks, v => v.length >= n]);
  s.max = n => mkStr([...checks, v => v.length <= n]);
  s.regex = re => mkStr([...checks, v => re.test(v)]);
  s.trim = () => mkStr([...checks, v => v.trim()]);
  s.toUpperCase = () => mkStr([...checks, v => v.toUpperCase()]);
  s.url = () => mkStr([...checks, v => { try { new URL(v); return true; } catch { return false; } }]);
  return s;
};
const mkNum = (coerce = false, checks = []) => {
  const s = new S(v => {
    const n = coerce ? Number(v) : v;
    if (typeof n !== 'number' || Number.isNaN(n) || !Number.isFinite(n)) return err('Expected number');
    for (const c of checks) if (!c(n)) return err('Invalid number');
    return ok(n);
  });
  s.int = () => mkNum(coerce, [...checks, Number.isInteger]);
  s.min = m => mkNum(coerce, [...checks, n => n >= m]);
  s.max = m => mkNum(coerce, [...checks, n => n <= m]);
  s.positive = () => mkNum(coerce, [...checks, n => n > 0]);
  s.nonnegative = () => mkNum(coerce, [...checks, n => n >= 0]);
  return s;
};
const mkArr = (el, checks = []) => {
  const s = new S(v => {
    if (!Array.isArray(v)) return err('Expected array');
    for (const c of checks) if (!c(v)) return err('Invalid array length');
    const out = [];
    for (let i = 0; i < v.length; i++) { const r = el._r(v[i]); if (!r.ok) return { ok: false, issues: r.issues.map(x => ({ ...x, path: [i, ...x.path] })) }; out.push(r.data); }
    return ok(out);
  }, { element: el });
  s.min = n => mkArr(el, [...checks, a => a.length >= n]);
  s.max = n => mkArr(el, [...checks, a => a.length <= n]);
  return s;
};
const mkObj = (shape, strict) => {
  const s = new S(v => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return err('Expected object');
    const out = strict ? {} : { ...v };
    if (strict) for (const k of Object.keys(v)) if (!Object.hasOwn(shape, k)) return err('Unrecognized key', [k]);
    for (const [k, sub] of Object.entries(shape)) {
      const r = sub._r(v[k]);
      if (!r.ok) return { ok: false, issues: r.issues.map(x => ({ ...x, path: [k, ...x.path] })) };
      if (r.data !== undefined || Object.hasOwn(v, k)) out[k] = r.data;
    }
    return ok(out);
  }, { shape });
  s.passthrough = () => mkObj(shape, false);
  s.strict = () => mkObj(shape, true);
  s.extend = extra => mkObj({ ...shape, ...extra }, strict);
  s.safeExtend = s.extend;
  s.omit = mask => mkObj(Object.fromEntries(Object.entries(shape).filter(([k]) => !mask[k])), strict);
  return s;
};
const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const b64Re = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
export const z = {
  NEVER,
  string: () => mkStr(),
  uuid: () => mkStr([v => uuidRe.test(v)]),
  url: () => mkStr().url(),
  base64: () => mkStr([v => b64Re.test(v)]),
  iso: { datetime: () => mkStr([v => !Number.isNaN(Date.parse(v))]) },
  number: () => mkNum(false),
  coerce: { number: () => mkNum(true) },
  boolean: () => new S(v => typeof v === 'boolean' ? ok(v) : err('Expected boolean')),
  unknown: () => new S(v => ok(v)),
  literal: val => new S(v => v === val ? ok(v) : err('Invalid literal'), { value: val }),
  enum: vals => new S(v => typeof v === 'string' && vals.includes(v) ? ok(v) : err('Invalid enum'), { options: vals }),
  array: el => mkArr(el),
  record: (ks, vs) => new S(v => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return err('Expected record');
    const out = {};
    for (const [k, val] of Object.entries(v)) {
      const kr = ks._r(k); if (!kr.ok) return kr;
      const vr = vs._r(val); if (!vr.ok) return vr;
      out[kr.data] = vr.data;
    }
    return ok(out);
  }),
  object: shape => mkObj(shape, false),
  strictObject: shape => mkObj(shape, true),
  union: opts => new S(v => { for (const o of opts) { const r = o._r(v); if (r.ok) return r; } return err('Invalid union'); }, { options: opts }),
  discriminatedUnion: (key, opts) => new S(v => {
    if (!v || typeof v !== 'object') return err('Expected object');
    const m = opts.find(o => o.shape?.[key]?.value === v[key]);
    return m ? m._r(v) : err('Invalid discriminator', [key]);
  }, { options: opts }),
  custom: fn => new S(v => fn(v) ? ok(v) : err('Invalid')),
  preprocess: (fn, s) => new S(v => s._r(fn(v))),
};
`

export function cliInventoryPlugin() {
  const inventoryRoot = resolve('tools/inventories')
  return {
    name: 'cli-inventory-projection',
    setup(buildApi) {
      buildApi.onResolve({ filter: /^virtual:cli-inventory-runtime$/ }, () => ({ path: 'virtual:cli-inventory-runtime', namespace: runtimeNamespace }))
      buildApi.onLoad({ filter: /.*/, namespace: runtimeNamespace }, () => ({ contents: runtimeSource, loader: 'js' }))
      buildApi.onResolve({ filter: /^zod$/ }, () => ({ path: 'virtual:cli-zod', namespace: 'cli-zod' }))
      buildApi.onLoad({ filter: /.*/, namespace: 'cli-zod' }, () => ({ contents: zodSource, loader: 'js' }))
      buildApi.onLoad({ filter: /tools[\\/]inventories[\\/][^\\/]+\.json$/ }, args => {
        if (dirname(resolve(args.path)) !== inventoryRoot) return null
        const file = basename(args.path)
        if (file === 'awx-axi-parity.json') {
          const raw = JSON.stringify(projectAwxParity(args.path))
          return {
            contents: `import { hydrateAwxParity } from 'virtual:cli-inventory-runtime'\nconst raw = ${JSON.stringify(raw)}\nlet parsed\nconst load = () => parsed ??= hydrateAwxParity(raw)\nexport default { get commands() { return load().commands } }\n`,
            loader: 'js',
          }
        }
        if (!file.endsWith('-axi.json')) return null
        const { payload, keys } = projectToolInventory(file.slice(0, -'.json'.length), JSON.parse(readFileSync(args.path, 'utf8')))
        const raw = JSON.stringify(payload)
        const getters = keys.map(key => `  get ${JSON.stringify(key)}() { return load()[${JSON.stringify(key)}] },`).join('\n')
        return {
          contents: `import { hydrateInventory } from 'virtual:cli-inventory-runtime'\nconst raw = ${JSON.stringify(raw)}\nlet parsed\nconst load = () => parsed ??= hydrateInventory(raw)\nexport default {\n${getters}\n}\n`,
          loader: 'js',
        }
      })
    },
  }
}

const externalLazyChunks = {
  name: 'external-lazy-cli-chunks',
  setup(pluginBuild) {
    pluginBuild.onResolve({ filter: /^\.\/admin\/index\.js$/ }, () => ({ path: './admin.mjs', external: true }))
    pluginBuild.onResolve({ filter: /^\.\/account\.js$/ }, () => ({ path: './account.mjs', external: true }))
  },
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const cliArgs = process.argv.slice(2)
  let entry = 'src/cli/main.ts'
  let output = 'dist/cli/artium-axi.mjs'
  for (let index = 0; index < cliArgs.length; index++) {
    if (cliArgs[index] === '--entry') entry = cliArgs[++index]
    else output = cliArgs[index]
  }
  const outDir = dirname(output)
  const banner = entry === 'src/cli/main.ts'
    ? { js: `#!/usr/bin/env node\n/* Bundled @knowttl/ssh-axi argument parser\n${readFileSync('tools/node_modules/@knowttl/ssh-axi/LICENSE', 'utf8')}*/` }
    : undefined
  const includeLazyChunks = entry === 'src/cli/main.ts' || entry === 'src/cli/commands.ts'
  const bundles = [
    {
      entry,
      dest: output,
      plugins: includeLazyChunks ? [cliInventoryPlugin(), externalLazyChunks] : [cliInventoryPlugin()],
      banner,
    },
    ...(includeLazyChunks
      ? [
        { entry: 'src/cli/admin/index.ts', dest: join(outDir, 'admin.mjs'), plugins: [] },
        { entry: 'src/cli/account.ts', dest: join(outDir, 'account.mjs'), plugins: [] },
      ]
      : []),
  ]
  for (const item of bundles) {
    const temporary = join(outDir, `.artium-axi-${randomUUID()}.mjs`)
    try {
      await build({
        entryPoints: [item.entry], outfile: temporary, bundle: true, minify: true, platform: 'node', format: 'esm', target: 'node24.11',
        loader: { '.md': 'text' }, plugins: item.plugins, ...(item.banner ? { banner: item.banner } : {}),
      })
      renameSync(temporary, item.dest)
    } finally { rmSync(temporary, { force: true }) }
  }
}
