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

export function cliInventoryPlugin() {
  const inventoryRoot = resolve('tools/inventories')
  return {
    name: 'cli-inventory-projection',
    setup(buildApi) {
      buildApi.onResolve({ filter: /^virtual:cli-inventory-runtime$/ }, () => ({ path: 'virtual:cli-inventory-runtime', namespace: runtimeNamespace }))
      buildApi.onLoad({ filter: /.*/, namespace: runtimeNamespace }, () => ({ contents: runtimeSource, loader: 'js' }))
      buildApi.onLoad({ filter: /zod[\\/]v4[\\/]locales[\\/]index\.js$/ }, () => ({
        contents: 'export { default as en } from "./en.js";\n',
        loader: 'js',
      }))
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
        { entry: 'src/cli/admin/index.ts', dest: join(outDir, 'admin.mjs'), plugins: [cliInventoryPlugin()] },
        { entry: 'src/cli/account.ts', dest: join(outDir, 'account.mjs'), plugins: [cliInventoryPlugin()] },
      ]
      : []),
  ]
  for (const item of bundles) {
    const temporary = join(outDir, `.artium-axi-${randomUUID()}.mjs`)
    try {
      await build({
        entryPoints: [item.entry], outfile: temporary, bundle: true, platform: 'node', format: 'esm', target: 'node24.11',
        loader: { '.md': 'text' }, plugins: item.plugins, ...(item.banner ? { banner: item.banner } : {}),
      })
      renameSync(temporary, item.dest)
    } finally { rmSync(temporary, { force: true }) }
  }
}
