import { decode, encode } from '@toon-format/toon'
import az from '../../tools/inventories/az-axi.json' with { type: 'json' }
import falcon from '../../tools/inventories/falcon-axi.json' with { type: 'json' }
import vectra from '../../tools/inventories/vectra-axi.json' with { type: 'json' }
import mg from '../../tools/inventories/mg-axi.json' with { type: 'json' }
import ldap from '../../tools/inventories/ldap-axi.json' with { type: 'json' }
import ado from '../../tools/inventories/ado-axi.json' with { type: 'json' }
import gh from '../../tools/inventories/gh-axi.json' with { type: 'json' }
import awx from '../../tools/inventories/awx-axi.json' with { type: 'json' }
import awxParity from '../../tools/inventories/awx-axi-parity.json' with { type: 'json' }
import tenable from '../../tools/inventories/tenable-axi.json' with { type: 'json' }
import hybrid from '../../tools/inventories/hybrid-axi.json' with { type: 'json' }
import { rewriteGhSuggestions } from '../shared/gh-suggestions.js'
import beyondtrust from '../../tools/inventories/beyondtrust-axi.json' with { type: 'json' }
import checkpoint from '../../tools/inventories/checkpoint-axi.json' with { type: 'json' }
import technitium from '../../tools/inventories/technitium-axi.json' with { type: 'json' }
import shodan from '../../tools/inventories/shodan-axi.json' with { type: 'json' }
import unifi from '../../tools/inventories/unifi-axi.json' with { type: 'json' }
import proxmox from '../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import gitea from '../../tools/inventories/gitea-axi.json' with { type: 'json' }
import kubernetes from '../../tools/inventories/kubernetes-axi.json' with { type: 'json' }
import ha from '../../tools/inventories/ha-axi.json' with { type: 'json' }

const managedFlagLoaders: Record<string, () => string[]> = {
  'kubernetes-axi': () => kubernetes.adapterBoundary.unsafeOverrides,
  'technitium-axi': () => technitium.adapterBoundary.unsafeOverrides,
  'ha-axi': () => ha.adapterBoundary.unsafeOverrides,
  'shodan-axi': () => shodan.adapterBoundary.unsafeOverrides,
  'gitea-axi': () => gitea.adapterBoundary.unsafeOverrides,
  'unifi-axi': () => unifi.adapterBoundary.unsafeOverrides,
  'proxmox-axi': () => proxmox.adapterBoundary.unsafeOverrides,
  'beyondtrust-axi': () => beyondtrust.adapterBoundary.unsafeOverrides,
  'gh-axi': () => gh.adapterBoundary.unsafeOverrides,
  'checkpoint-axi': () => checkpoint.adapterBoundary.unsafeOverrides,
  'hybrid-axi': () => hybrid.adapterBoundary.unsafeOverrides,
  'tenable-axi': () => tenable.adapterBoundary.unsafeOverrides,
  'awx-axi': () => awx.adapterBoundary.unsafeOverrides,
  'falcon-axi': () => falcon.unsafeOverrides,
  'vectra-axi': () => vectra.adapterBoundary.unsafeOverrides,
  'az-axi': () => az.adapterBoundary.unsafeOverrides,
  'mg-axi': () => mg.adapterBoundary.unsafeOverrides,
  'ldap-axi': () => ldap.adapterBoundary.unsafeOverrides,
  'ado-axi': () => ado.adapterBoundary.unsafeOverrides,
}
const managedFlagsFor = (tool: string): string[] | undefined => managedFlagLoaders[tool]?.()

// An inline item shares its list so the whole `help[N]: a,b,c` line can be rebuilt when items change or disappear.
type Span = { start: number, raw: string, value: string, quoted: boolean, list?: { countStart: number, end: number } }
type Help = { spans: Span[], field?: { start: number, end: number, array: boolean }, document: { code?: unknown, error?: { code?: unknown }, description?: unknown, commands?: unknown } }
const ldapHelp = /^(?:Read Active Directory and LDAPv3 directories\.|(?:entry (?:search|show)|auth status) |Usage: (?:artium-axi )?ldap-axi )/m
let cachedLdapCommands: string[] | undefined
const ldapCommands = () => cachedLdapCommands ??= ldap.commands.filter(route => route.command !== 'home').map(route => route.command)
const ldapCredentialGuidance = 'Artium uses stored simple-bind credentials over verified LDAPS or StartTLS; an administrator manages the connection. Ambient Kerberos tickets and keytabs are not used.'

export function rewriteDiscoveryHelp(help: string | typeof vectra.discovery.help, tool: string): string {
  const flags = managedFlagsFor(tool)!
  if (typeof help === 'string') return hostedHelp(help, tool, flags, true)
  return JSON.stringify({
    ...help,
    command: hostedHelp(help.command, tool, flags, true),
    flags: Object.fromEntries(Object.entries(help.flags).filter(([flag]) => !flags.includes(/^--([\w-]+)/.exec(flag)?.[1] ?? ''))),
    examples: help.examples.map(example => hostedHelp(example, tool, flags, true)),
  })
}

// A rewritten suggestion must decode to itself where it sits, whatever hosting substituted for it.
// Inline lists also split on commas, which a scalar or row item does not.
function encodeSuggestion(value: string, inline: boolean): string {
  try {
    if (value && !(inline && value.includes(',')) && (decode(`value: ${value}`) as { value?: unknown }).value === value) return value
  } catch { /* A value the decoder rejects is quoted below. */ }
  return JSON.stringify(value)
}

export function rewriteSuggestions(output: string, tool: string, truncated = false, invocation?: { command: string, help: boolean, instance?: string }): string {
  if (truncated) return output
  if (tool === 'gh-axi') return rewriteGhSuggestions(output, invocation, truncated)
  if (tool === 'kubernetes-axi') return output
  if (tool === 'technitium-axi') {
    try {
      const json = output.trimStart().startsWith('{')
      const document = (json ? JSON.parse(output) : decode(output)) as Record<string, unknown>
      const code = document.error && typeof document.error === 'object' ? (document.error as { code?: unknown }).code : undefined
      if (typeof code === 'string' && ['AUTH_REQUIRED', 'PROFILE_REQUIRED', 'PROFILE_NOT_FOUND', 'PROFILE_AMBIGUOUS', 'CONFIG_INVALID', 'TRANSPORT_FAILED', 'TWO_FACTOR_REQUIRED'].includes(code)) {
        return (json ? JSON.stringify : encode)({ ...document, help: ['Ask an administrator to update the managed credential and connection settings.'] }) + '\n'
      }
      if (typeof document.command === 'string' && Array.isArray(document.flags)) {
        const route = technitium.commands.find(entry => entry.command === document.command)
        if (route) return (json ? JSON.stringify : encode)({ ...document,
          command: `artium-axi technitium-axi ${route.command}`,
          flags: Object.keys(route.flags).map(name => `--${name}`),
          examples: [`artium-axi technitium-axi ${route.command} --help`], help: [technitium.discovery.help] }) + '\n'
      }
      if (Array.isArray(document.commands)) return (json ? JSON.stringify : encode)({
        description: 'Read Technitium DNS data with managed credentials.', commands: technitium.discovery.commands,
        help: [technitium.discovery.help] }) + '\n'
    } catch { /* Ordinary output retains its original suggestion contract below. */ }
  }
  if (tool === 'ha-axi') {
    try {
      const document = decode(output) as Record<string, unknown>
      const code = document.error && typeof document.error === 'object' ? (document.error as { code?: unknown }).code : undefined
      if (typeof code === 'string' && ['AUTH_FAILED', 'CONFIG_INVALID', 'PROFILE_NOT_FOUND'].includes(code)) {
        return encode({ ...document, help: ['Ask an administrator to update the managed Home Assistant credential.'] }) + '\n'
      }
    } catch {}
  }
  if (tool === 'unifi-axi' || tool === 'proxmox-axi' || tool === 'gitea-axi') {
    try {
      const json = output.trimStart().startsWith('{')
      const document = (json ? JSON.parse(output) : decode(output)) as Record<string, unknown>
      const inventory = tool === 'unifi-axi' ? unifi : tool === 'gitea-axi' ? gitea : proxmox
      if (document.flags || document.commands) {
        const usage = String(invocation?.help ? invocation.command : document.usage ?? document.command ?? '')
          .replace(new RegExp(`^(?:artium-axi )?${tool} ?`), '')
          .replace(/\s+\[flags\]$/, '')
        const route = [...inventory.commands].sort((a, b) => b.command.length - a.command.length)
          .find(route => usage === route.command || usage.startsWith(route.command + ' '))
        const group = inventory.discovery.commands.some(command => command.startsWith(usage + ' ')) ? usage : ''
        const selected = route?.command || group
        const command = `artium-axi ${tool}${selected && selected !== 'home' ? ` ${selected}` : ''}`
        document.command = command
        document.usage = `${command} [flags]`
        if (!group) document.flags = route?.flags ?? inventory.commands.find(route => !route.command || route.command === 'home')!.flags
        else if (tool === 'unifi-axi') document.flags = { help: 'boolean' }
        else if (tool === 'proxmox-axi') document.flags = { help: 'boolean', format: 'value' }
        if (tool === 'gitea-axi' && route?.command === 'pr checks') {
          document.flags = { ...route.flags, timeout: `value (1-${gitea.adapterBoundary.checksWatchTimeoutSeconds} seconds; requires --watch)` }
        }
        document.examples = [`${command} --help`]
        if (document.commands) {
          const commands = inventory.discovery.commands.filter(command => !group || command.startsWith(group + ' '))
          document.commands = commands
          if (Object.hasOwn(document, 'count')) document.count = commands.length
        }
        if (document.bin) document.bin = `artium-axi ${tool}`
        document.help = [rewriteDiscoveryHelp(inventory.discovery.help, tool)]
        return (json ? JSON.stringify(document) : encode(document)) + (output.endsWith('\n') ? '\n' : '')
      }
    } catch {}
  }
  if (tool === 'vectra-axi') {
    try {
      const json = output.trimStart().startsWith('{')
      const document = (json ? JSON.parse(output) : decode(output)) as { live?: { help?: unknown } }
      const help = document.live?.help
      if (typeof help === 'string' || Array.isArray(help) && help.every(item => typeof item === 'string')) {
        const original = encode({ help })
        const rewritten = rewriteSuggestions(original, tool)
        if (rewritten !== original) {
          document.live!.help = (decode(rewritten) as { help: unknown }).help
          output = (json ? JSON.stringify(document) : encode(document)) + (output.endsWith('\n') ? '\n' : '')
        }
      }
    } catch {}
  }
  if (tool === 'beyondtrust-axi') {
    try {
      const document = decode(output) as { command?: string, flags?: Record<string, unknown>, examples?: string[], commands?: unknown }
      if (document.command && document.flags) return encode({ ...document,
        command: document.command.startsWith('artium-axi ') ? document.command : 'artium-axi beyondtrust-axi ' + document.command,
        flags: Object.fromEntries(Object.entries(document.flags).filter(([name]) => !beyondtrust.adapterBoundary.unsafeOverrides.includes(name.replace(/^--/, '')))),
        examples: (document.examples ?? []).filter(example => !/--(?:config|profile|out)\b/.test(example))
          .map(example => example.replace(/^beyondtrust-axi\b/, 'artium-axi beyondtrust-axi')),
        help: [beyondtrust.discovery.help.replaceAll('beyondtrust-axi ', 'artium-axi beyondtrust-axi ')] }) + '\n'
      if (document.commands) return encode({ bin: 'artium-axi beyondtrust-axi', commands: beyondtrust.commands.filter(route => route.effect !== 'blocked').map(route => route.command),
        help: [beyondtrust.discovery.help.replaceAll('beyondtrust-axi ', 'artium-axi beyondtrust-axi ')] }) + '\n'
    } catch { /* Other output uses the normal suggestion contract. */ }
  }
  if (tool === 'checkpoint-axi') {
    try {
      const document = decode(output) as { command?: string, flags?: Record<string, unknown>, examples?: string[], bin?: string, commands?: unknown }
      if (document.command && document.flags) return encode({ ...document,
        command: document.command.startsWith('artium-axi ') ? document.command : `artium-axi checkpoint-axi ${document.command}`,
        flags: Object.fromEntries(Object.entries(document.flags).filter(([name]) => !checkpoint.adapterBoundary.unsafeOverrides.includes(name.replace(/^--/, '')))),
        examples: (document.examples ?? []).filter(example => !/--(?:config|profile|out)\b/.test(example))
          .map(example => example.replace(/^checkpoint-axi\b/, 'artium-axi checkpoint-axi')),
        help: [checkpoint.discovery.help.replaceAll('checkpoint-axi ', 'artium-axi checkpoint-axi ')] }) + '\n'
      if (document.bin || document.commands) return encode({ bin: 'artium-axi checkpoint-axi',
        description: 'Investigate Check Point Email Security with managed credentials.',
        commands: checkpoint.commands.filter(route => route.effect !== 'blocked').map(route => route.command),
        help: [checkpoint.discovery.help.replaceAll('checkpoint-axi ', 'artium-axi checkpoint-axi ')] }) + '\n'
    } catch { /* Other output uses the normal suggestion contract below. */ }
  }
  if (tool === 'hybrid-axi') {
    try {
      const document = decode(output) as { command?: string, flags?: Record<string, unknown>, examples?: string[] }
      if (document.command && document.flags && hybrid.commands.some(route => route.command === document.command)) {
        return encode({ ...document, command: document.command.startsWith('artium-axi ') ? document.command : `artium-axi hybrid-axi ${document.command}`,
          flags: Object.fromEntries(Object.entries(document.flags).filter(([name]) => !hybrid.adapterBoundary.unsafeOverrides.includes(name.slice(2)))),
          examples: (document.examples ?? []).filter(example => !/--(?:config|profile|origin|output)\b/.test(example))
            .map(example => example.replace(/^hybrid-axi\b/, 'artium-axi hybrid-axi')),
          help: [hybrid.discovery.help.replaceAll('hybrid-axi ', 'artium-axi hybrid-axi ')] }) + '\n'
      }
    } catch { /* Other output uses the normal suggestion contract below. */ }
  }
  if (tool === 'awx-axi') {
    const diagnostic = /^(awx: [^;\n]+); Run `awx-axi auth (login|status)` (?:to configure credentials|to check configuration and access)\n$/.exec(output)
    if (diagnostic) return `${diagnostic[1]}; ${diagnostic[2] === 'login'
      ? 'Ask an administrator to update the managed credential'
      : 'Run `artium-axi awx-axi auth status` to check configuration and access'}\n`
    if (/^(?:job_stdout|ad_hoc_stdout):\n/.test(output)) {
      const footer = /\nhelp\[2\]: [^\n]*(?:\n)?$/.exec(output)
      return footer ? output.slice(0, footer.index + 1) + rewriteSuggestions(output.slice(footer.index + 1), tool) : output
    }
  }
  if (tool === 'awx-axi' && output.startsWith('bin: awx-axi\n')) {
    return encode({ bin: 'artium-axi awx-axi', description: 'Inspect AWX automation with managed credentials.',
      usage: 'artium-axi awx-axi <command> [args] [flags]', commands: awx.discovery.commands,
      help: [awx.discovery.help] }) + '\n'
  }
  if (tool === 'awx-axi' && /^(?:auth: authenticate against the controller\nusage: awx-axi auth |usage: awx-axi doctor(?: |\n))/.test(output)) {
    return hostedHelp(`awx-axi ${output.startsWith('auth:') ? 'auth status' : 'doctor'}\n`, tool, managedFlagsFor(tool)!, true)
  }
  const awxGroup = tool === 'awx-axi' && /^([a-z-]+): [^\n]+\n\nSubcommands:\n/.exec(output)?.[1]
  if (awxGroup && awx.discovery.commands.includes(awxGroup)) {
    return encode({ command: `artium-axi awx-axi ${awxGroup}`,
      commands: awx.commands.filter(route => !['blocked', 'secure-input'].includes(route.effect) && route.command.startsWith(awxGroup + ' ')).map(route =>
        `artium-axi awx-axi ${route.command}${route.positionals.names.map(name => ` ${name}`).join('')}`),
      help: ['Run a command with --help for its flags.', awx.discovery.help] }) + '\n'
  }
  const flags = managedFlagsFor(tool)
  if (!flags) return output
  const executable = new RegExp(`^(?:artium-axi |npx -y @knowttl/)?${tool}(?=\\s|$)`)
  if (executable.test(output.replace(/^[ \t]*(?:(?:Command|Native operation|Examples|Usage): )?/, ''))
    || tool === 'ado-axi' && output.startsWith('Dedicated write commands require ADO_AXI_WRITES=1 ')
    || tool === 'ldap-axi' && ldapHelp.test(output)) return hostedHelp(output, tool, flags, true, invocation?.instance)
  let spans: Span[]
  let field: Help['field']
  let unknownOutcome = false
  try {
    const json = output.trimStart().startsWith('{')
    let parsed = json ? jsonHelp(output) : toonHelp(output)
    if (tool === 'hybrid-axi' && parsed.document.commands) {
      return encode({ description: 'Investigate Hybrid Analysis with a managed API key.',
        commands: hybrid.commands.filter(route => route.effect !== 'blocked').map(route => route.command),
        help: [hybrid.discovery.help.replaceAll('hybrid-axi ', 'artium-axi hybrid-axi ')] }) + '\n'
    }
    if (tool === 'tenable-axi' && parsed.document.commands) {
      return encode({ description: 'Investigate Tenable One with managed API keys.',
        commands: tenable.commands.filter(route => route.effect !== 'blocked').map(route => route.command),
        help: [tenable.discovery.help.replaceAll('tenable-axi ', 'artium-axi tenable-axi ')] }) + '\n'
    }
    if (tool === 'ldap-axi' && parsed.document.description === 'Read Active Directory and LDAPv3 directories safely with ldap-axi (read-only)'
      && Array.isArray(parsed.document.commands) && parsed.spans.length) {
      const home = { ...parsed.document, commands: parsed.document.commands.filter(command => ldapCommands().includes(command)),
        help: [...parsed.spans.map(span => span.value).filter(value => !/^(?:Authentication auto selects|Set LDAP_AXI_URL)/.test(value)
          && value !== ldapCredentialGuidance), ldapCredentialGuidance] }
      output = (json ? JSON.stringify(home) : encode(home)) + '\n'
      parsed = json ? jsonHelp(output) : toonHelp(output)
    }
    const { spans: suggestions, document } = parsed
    spans = suggestions
    field = parsed.field
    if (tool === 'az-axi') {
      unknownOutcome = document?.code === 'UNKNOWN_OUTCOME' || document?.error?.code === 'UNKNOWN_OUTCOME'
    }
  }
  catch { return output }
  const replacements = spans.map(span => hostedHelp(span.value, tool, flags, /^[ \t]*(?:Command|Native operation|Examples|Usage):/m.test(span.value), invocation?.instance))
  if (field && replacements.some(value => !value.trim())) {
    const values = replacements.filter(value => value.trim())
    const help = field.array ? values : values[0] ?? ''
    const replacement = output.trimStart().startsWith('{') ? JSON.stringify(help)
      : field.array && !values.length ? 'help[0]:' : encode({ help })
    output = output.slice(0, field.start) + replacement + output.slice(field.end)
  } else {
    const edits: { start: number, end: number, text: string }[] = []
    const lists = new Map<NonNullable<Span['list']>, { items: string[], changed: boolean }>()
    for (let index = 0; index < spans.length; index++) {
      const span = spans[index]
      const value = replacements[index]
      const changed = value !== span.value
      const text = span.quoted ? JSON.stringify(value) : encodeSuggestion(value, Boolean(span.list))
      if (!span.list) {
        if (changed) edits.push({ start: span.start, end: span.start + span.raw.length, text })
        continue
      }
      const list = lists.get(span.list) ?? { items: [], changed: false }
      // A suggestion that hosting removes outright leaves the list, so the count stays correct.
      if (!changed) list.items.push(span.raw)
      else if (value) list.items.push(text)
      list.changed ||= changed
      lists.set(span.list, list)
    }
    for (const [{ countStart, end }, { items, changed }] of lists) {
      if (changed) edits.push({ start: countStart, end, text: `${items.length}]:${items.length ? ` ${items.join(',')}` : ''}` })
    }
    for (const edit of edits.sort((a, b) => b.start - a.start)) output = output.slice(0, edit.start) + edit.text + output.slice(edit.end)
  }
  spans = (output.trimStart().startsWith('{') ? jsonHelp(output) : toonHelp(output)).spans
  if (spans.some(span => /\\[`'"]/.test(span.value))) return output
  const insertions = new Map<number, string>()
  const removals = new Map<number, number>()
  for (const span of spans) {
    const offsets: number[] = []
    let rawIndex = span.quoted ? 1 : 0
    for (let index = 0; index < span.value.length; index++) {
      offsets.push(rawIndex)
      rawIndex += span.quoted && span.raw[rawIndex] === '\\' ? (span.raw[rawIndex + 1] === 'u' ? 6 : 2) : 1
    }
    offsets.push(rawIndex)
    function commandEdit(start: number, end: number, wrapped: boolean, instance?: string): void {
      const command = span.value.slice(start, end)
      if (!wrapped) {
        insertions.set(span.start + offsets[start], instance === undefined ? 'artium-axi ' : `artium-axi --instance ${instance} `)
        if (command.startsWith('npx -y @knowttl/')) removals.set(span.start + offsets[start], span.start + offsets[start + 'npx -y @knowttl/'.length])
      }
      const tokens = [...command.matchAll(/(?:[^\s'"]+|'[^']*'|"(?:\\.|[^"\\])*")+/g)]
      if (unknownOutcome && /(?:Check current state before trying again:|Verify with)\s+[`'"]?$/.test(span.value.slice(0, start)) &&
        /^(?:artium-axi )?az-axi api GET\s/.test(command) && !tokens.some(token => /^--full(?:=|$)/.test(token[0]))) {
        insertions.set(span.start + offsets[end], ' --full')
      }
      for (const [from, to] of managedFlagRanges(command, tool)) {
        removals.set(span.start + offsets[start + from], span.start + offsets[start + to])
      }
    }
    // A command starts a suggestion line or a complete quoted command.
    const commands = /(?:^|\n)[ \t]*(?:Run |Use )?([`'"]?)([^\n]*)/g
    const commandRanges: [number, number][] = []
    for (const match of span.value.matchAll(commands)) {
      const quote = match[1]
      const command = match[2]
      if (!quote && /^(?:artium-axi |npx -y @knowttl\/)?\S+-axi(?:\s|$)/.test(command)) commandRanges.push([match.index!, match.index! + match[0].length])
      const wrapped = command.startsWith(`artium-axi ${tool}`)
      if (!executable.test(quote ? command.split(quote)[0] : command)) continue
      if (quote && !command.includes(quote)) return output
      const start = match.index! + match[0].length - command.length
      commandRanges.push([match.index!, quote ? start + command.indexOf(quote) + 1 : match.index! + match[0].length])
      commandEdit(start, quote ? start + command.indexOf(quote) : start + command.length, wrapped)
    }
    for (const match of span.value.matchAll(/(?<![^\s(])([`'"])([^\n]*?)(\1|(?=\n|$))/g)) {
      if (commandRanges.some(([start, end]) => match.index! >= start && match.index! < end)) continue
      const preceding = span.value.slice(0, match.index!)
      if (/(?:^|\n)[ \t]*[Vv]alid flags for $/.test(preceding) && match[1] === '`' && match[3] === '`') continue
      const recovery = tool === 'falcon-axi' && match[1] === '`' && match[2].startsWith('falcon-axi identity graphql --query ')
        && /(?:^|\n|\S[`'"])[ \t]*Re-read the list with[ \t]+$/.test(preceding)
      if (!recovery) {
        if (!/^(?:artium-axi |npx -y @knowttl\/)?[^\s`'"]+-axi(?:\s|$)/.test(match[2])) return output
        if (!/(?:^|\n|\S[`'"])[ \t]*(?:(?:Run|Use|run|use|Verify with|If you're unsure, run|Check current state before trying again:|or(?:, if you're unsure, run)?)[ \t]+)?$/.test(preceding)) return output
      }
      if (executable.test(match[2])) {
        if (!match[3]) return output
        commandEdit(match.index! + 1, match.index! + 1 + match[2].length, match[2].startsWith(`artium-axi ${tool}`), recovery ? invocation?.instance : undefined)
      }
    }
  }
  for (const offset of [...new Set([...insertions.keys(), ...removals.keys()])].sort((a, b) => b - a)) {
    output = output.slice(0, offset) + (insertions.get(offset) ?? '') + output.slice(removals.get(offset) ?? offset)
  }
  return output
}

function managedFlagRanges(command: string, tool: string): [number, number][] {
  const tokens = [...command.matchAll(/(?:[^\s;'"`]+|'[^']*'|"(?:\\.|[^"\\])*")+|;/g)]
  const ranges: [number, number][] = []
  const flags = managedFlagsFor(tool) ?? []
  for (let index = 1; index < tokens.length; index++) {
    const token = tokens[index]
    if (token[0] === '--') break
    const name = token[0].split('=')[0].slice(2)
    if (!token[0].startsWith('--') || !flags.includes(name)) continue
    const boolean = tool === 'falcon-axi' && falcon.commands.some(command => (command.flags as Record<string, string | undefined>)[name] === 'boolean')
      || tool === 'ldap-axi' && ldap.commands.some(command => (command.flags as Record<string, string | undefined>)[name] === 'boolean')
    const last = token[0].includes('=') || boolean ? token : tokens[++index]
    if (last) ranges.push([token.index! - 1, last.index! + last[0].length])
  }
  return ranges
}

function hostedHelp(help: string, tool: string, flags: string[], commands: boolean, instance?: string): string {
  if ((tool === 'unifi-axi' || tool === 'proxmox-axi' || tool === 'gitea-axi')
    && (new RegExp(`\\b${tool} (?:auth|config|profile|setup|update)\\b`).test(help)
      || /\b(?:(?:UNIFI|GITEA)_AXI_[A-Z_]+|PROXMOX_AXI_(?!(?:STREAM|RESULT)_FD\b)[A-Z_]+)\b/.test(help))) {
    return 'Ask an administrator to update the managed credential.'
  }
  if (tool === 'beyondtrust-axi') {
    help = help.split('\n').filter(line => !/BEYONDTRUST_AXI_|SecretRef|beyondtrust-axi (?:config|profile)|Valid commands:/.test(line)).join('\n')
    if (!help.trim()) help = beyondtrust.discovery.help
  }
  if (tool === 'checkpoint-axi') {
    help = help.split('\n').filter(line => !/CHECKPOINT_AXI_|SecretRef|checkpoint-axi (?:config|profile)|Valid commands:/.test(line)).join('\n')
    if (!help.trim()) help = checkpoint.discovery.help
  }
  if (tool === 'hybrid-axi') {
    help = help.split('\n').filter(line => !/HYBRID_AXI_|SecretRefs|hybrid-axi (?:setup|config|profile)|--(?:config|profile|origin|output)\b/.test(line)).join('\n')
    const guidance = 'Artium manages the API key and fixed origin. Submissions, YARA mutations, consuming matches and four reviewed archive downloads require independently selected administrator-enabled operations, native preview, execute, exact confirmation and journal. Quick scans transmit the supplied sample or URL. Use artium-axi download --help for authenticated one-shot CLI verified saving and live-malware warnings.'
    if (commands && !help.includes(guidance)) help = help.trimEnd() + '\n' + guidance + '\n'
  }
  if (tool === 'tenable-axi') {
    help = help.split('\n').filter(line => !/TENABLE_AXI_|SecretRefs|tenable-axi (?:setup|config|profile|hook)|export (?:attack|inventory) download/.test(line)).join('\n')
    const guidance = 'Artium manages both API keys and the fixed origin. Named writes require administrator enablement, native preview, execute, exact confirmation and a journal. Raw write sends once under Raw API read-writes mode and a role raw grant. Downloads are unavailable.'
    if (commands && !help.includes(guidance)) help = help.trimEnd() + '\n' + guidance + '\n'
  }
  if (tool === 'awx-axi') {
    const command = /^(?:artium-axi )?awx-axi ([a-z-]+ [a-z-]+)(?: |\n|$)/.exec(help)?.[1]
    const route = awx.commands.find(route => route.command === command && route.effect === 'configuration-write')
    if (route) {
      const allowed = (name: string) => Object.hasOwn(route.flags, name)
      help = help.replace(/ \[--([a-z-]+)(?: <[^>]+>)?\]/g, (option, name: string) => allowed(name) ? option : '')
        .split('\n').filter(line => ![...line.matchAll(/--([a-z-]+)/g)].some(([, name]) => !allowed(name))).join('\n')
      const descriptions = awxParity.commands.find(entry => entry.command === route.command)!.flags
        .filter(flag => allowed(flag.name))
        .map(flag => `--${flag.name}: ${flag.description}`).join('\n')
      if (!help.includes(descriptions)) help = help.trimEnd() + '\n' + descriptions + '\n'
      const permission = `AWX must authorize ${route.command} and access to each referenced resource.`
      if (!help.includes(permission)) help = help.trimEnd() + '\n' + permission + '\n'
      if (route.securityAdministration) help = help.trimEnd()
        + '\nThis command additionally requires administrator Allow security administration (allowSecurityAdministration). A successful matching --dry-run is required before each --confirm.\n'
    }
    if (['api post', 'api put', 'api patch', 'api delete'].includes(command ?? '')) help = help.trimEnd()
      + '\nArtium sends this request immediately, without the administrator write switch, a preview or --confirm. It needs raw API read-writes mode and a role raw API grant, and a read-only token, instance or API read grant refuses it. Launch credential passwords also need the administrator write switch.\n'
    if (['project create', 'project edit', 'job stdout', 'ad-hoc stdout'].includes(command ?? '')) {
      help = help.trimEnd() + '\nSCM URLs must have no userinfo, credential query parameters or fragments. Use --credential with SCM secrets supplied through credential create/edit --inputs-file. Already-retained AWX logs from URLs set outside Artium are AWX-held data, outside Artium SCM input protection.\n'
    }
    if (command === 'job stdout') help = help.trimEnd()
      + '\n--download <name> delivers the whole redacted log, up to the protected result size limit, through the protected result path instead of a file: the name only labels the result, which the same caller retrieves once within five minutes.\n'
    if (command === 'user token-create') help = help.trimEnd()
      + '\nToken bytes are delivered only through the protected result path using an authenticated GET by the same caller with current access and the same managed credential revision. Save within five minutes; the result is consumed once and never appears in routine output or audit.\n'
    const guidance = awx.discovery.help.split('\n')[1] + ' Ask an administrator to update the managed credential.'
    help = help.split('\n').filter(line => !/(?:\bAWX_AXI_[A-Z_]+\b|\bawx-axi (?:auth (?:login|logout)|setup|config|profile|update)\b|--(?:origin|profile|config|verify-ssl|allow-http)\b)/.test(line))
      .map(line => line.replace(/\[--download <path>\]/, '[--download <name>]').replace(/(--download )\.\//, '$1')
        .replace(/--timeout (?:600|3600)/g, '--timeout 50')).join('\n')
    if (!help.trim()) help = guidance
    else if (commands && !help.includes(guidance)) help = help.trimEnd() + '\n' + guidance + '\n'
  }
  if (tool === 'falcon-axi') {
    const rootPosture = help.includes('\nRTR execution requires')
    help = help.replace(new RegExp(`^  (?:${falcon.blockedCommands.join('|')})(?=\\s|$)[^\\r\\n]*(?:\\r?\\n|$)`, 'gm'), '')
      .replace(/\nRTR execution requires[\s\S]*$/, '\n')
      .replace(/ \([^)]*\bexception N[1-4]\)/gi, '')
      .split('\n').filter(line => !falcon.blockedCommands.some(command => line.includes(`falcon-axi ${command}`))).join('\n')
    const guidance = 'Artium manages the Falcon profile, region and member CID. Passive reads are available. Search start/stop, host usb, identity activity, identity rule create and delete, identity traffic-exclusion remove, malquery search and rtr run require exact administrator grants, off by default. Search and MalQuery dispatch immediately. RTR previews without --execute; execution requires profile opt-in, an allowed command and exact --confirm device:command. Identity graphql mutations and raw write send once without an administrator write grant, preview or confirmation. Read-only instances, read-only delegated tokens and delegated read grants refuse both. Raw write requires Raw API read-writes mode, a role raw grant for the instance and a match to any configured write routes. Never automatically replay an uncertain submission. Use artium-axi falcon-axi scopes for permissions.'
    if (rootPosture && !help.includes(guidance)) help = help.trimEnd() + '\n' + guidance + '\n'
  }
  if (tool === 'gh-axi') {
    const guidance = 'Artium manages the GitHub host and credential. Ask an Artium administrator to reconnect the GitHub credential. Use -R OWNER/NAME for repository commands. Writes require an administrator-enabled exact operation: preview, then repeat the exact request with its --confirm value. api accepts GET and relative paths only.'
    help = help.split('\n').filter(line => !/\bgh auth\b|\bGH_[A-Z_]+\b|gh-axi (?:update|setup|stack)|--(?:hostname|watch|attach|input|field|raw-field|header|body-file|notes-file)\b/.test(line)).join('\n')
    if (!help.trim()) help = guidance
    else if (!help.includes(guidance)) help = help.trimEnd() + '\n' + guidance + '\n'
  }
  if (tool === 'ado-axi') {
    const guidance = 'Artium manages the organization, profile, config and PAT. Only authorized named writes receive the native write switch. api defaults to GET. POST/PATCH/PUT/DELETE require Raw API read-writes access, not allowWrites, a relative path matching any configured write route and a JSON --body up to 65536 bytes; decisions are journaled. No write host/query overrides, stdin, attachment uploads or attachment downloads. pipeline runs artifact download <run-id> --name <name> delivers the unextracted ZIP, up to the protected result size limit, through the protected result path, never a file: the same caller retrieves it once within five minutes. Use pipeline watch --timeout 50 or less.'
    if (/^(?:Usage: |(?:Run|Use) [`'"]?)?(?:artium-axi )?ado-axi api(?:\s|$)/.test(help)) {
      help = 'ado-axi api [GET|POST|PATCH|PUT|DELETE] <relative-path> [-X|--method <method>] [--body <json>] [--content-type json|json-patch|merge-patch] [--api-version <version>] [--no-project] [--raw] [--limit <n>] [--full] [--fields <fields>]\nGET also accepts --query <query> and --host dev|vsrm|vssps|almsearch.\n'
    }
    help = help.replace(/\n"built-in":\n[\s\S]*$/, '')
      .replace(/ # [^\n]*\bADO_AXI_WRITES\b[^\n]*/g, '')
      .replace(/^.*\bADO_AXI_WRITES\b.*(?:\n|$)/gm, '')
      .replace(/^\s*(?:ado-axi work-item )?attach(?:ment)?\b.*(?:\n|$)/gm, '')
      .replace(/^.*artifact download.*$/gm, line => line.replace(/ --out [^\s`'"]+(?: \[--force\])?/, '')
        .replace(/ # ZIP;.*$/, ' # ZIP up to the protected result size limit, retrieved once through the protected result path')
        .replace(/ to save an artifact ZIP$/, ' to retrieve an artifact ZIP once through the protected result path'))
      .split('\n').filter(line => /^\s*(?:(?:Run|Use) [`'"]?|Usage: )?(?:artium-axi )?ado-axi (?!config\b|update\b)/.test(line)
        || !/(?:\bado-axi (?:config|update)\b|\baz (?:CLI )?login\b|\baz login\b|\bADO_[A-Z_]+\b|\bPAT\b.*\benv\b|stdin|piped|--profile|--org\b|--config\b)/i.test(line))
      .map(line => line.replace(/<path\|url>/g, '<relative-path>').replace(/--timeout 1800/g, '--timeout 50')
        .replace(/^([ \t]*MSYS_NO_PATHCONV=1 )ado-axi(?=\s|$)/, '$1artium-axi ado-axi')
        .replace(/^(Azure DevOps REST API paths start with _apis\/, for example `)ado-axi api _apis\/pipelines`$/,
          `$1artium-axi${instance === undefined ? '' : ` --instance ${instance}`} ado-axi api _apis/projects --no-project\``)
        .replace('raw REST escape hatch for everything else', 'REST calls on managed paths')
        .replace(/ \| config\b/g, '')).join('\n')
    if (!help.trim()) help = guidance
    else if (commands && !help.includes(guidance)) help = help.trimEnd() + '\n' + guidance + '\n'
  }
  const selectors = flags.join('|')
  if (tool === 'ldap-axi' && !commands && !/^(?:Run|Use) [`'"]?(?:artium-axi )?ldap-axi\b/.test(help)) {
    help = help.replace(new RegExp(`^(?:Use |Pass |Set |Or use |The search base may)[^\\r\\n]*(?:--(?:${selectors})\\b|\\b(?:NODE_EXTRA_CA_CERTS|LDAP_AXI_[A-Z_]+)\\b)[^\\r\\n]*$`, 'gm'),
      'Ask an Artium administrator to update the stored LDAP credentials: use verified LDAPS or LDAP with startTls=true, and supply trusted CA PEM contents in caFile when required.')
  }
  if (tool === 'ldap-axi' && commands && ldapHelp.test(help)) {
    help = help.replace(/^(?:Authentication defaults to auto|Use --auth simple|Select configuration with|The URL scheme selects the GSSAPI transport|Use --tls-max-version)[^\r\n]*(?:\r?\n|$)/gm, '')
      .replace(/^Commands: [^\r\n]*/m, `Commands: ${ldapCommands().join(', ')}`)
      .replace(/^(entry (?:search|show)|auth status) /, 'Usage: ldap-axi $1 ')
      .replace(/^Example: /gm, 'Examples: ')
    if (!help.includes(ldapCredentialGuidance)) help = help.trimEnd() + '\n' + ldapCredentialGuidance + '\n'
  }
  const filtered = help.replace(/^([ \t]*(?:(?:Flags|Globals|Global flags|Selector flags on every command|[Vv]alid flags for `[^`]+`): |(?=--)))([^\r\n]*)(\r?\n|$)/gm,
    (_, label: string, listed: string, ending: string) => {
      const entries = label.trim() || /^--[\w-]+(?: <[^>]+>)?(?:, --[\w-]+(?: <[^>]+>)?)*\.?$/.test(listed) ? listed.split(', ') : [listed]
      const retained = entries.filter(flag => !flags.includes(/^--([\w-]+)/.exec(flag)?.[1] ?? '')).join(', ')
      if (!retained && !label.trim()) return ''
      return label + retained + (listed.endsWith('.') && !retained.endsWith('.') ? '.' : '') + ending
    })
  if (!commands) return filtered
  return filtered.replace(new RegExp(`^[ \t]*(?:(?:(?:Command|Native operation|Usage): )?(?:artium-axi |npx -y @knowttl/)?${tool}\\b|Examples:)[^\\r\\n]*`, 'gm'), line => {
      line = line.replace(new RegExp(` ?\\[--(?:${selectors})\\s+<[^>]+>\\]`, 'g'), '')
      for (const [from, to] of managedFlagRanges(line, tool).reverse()) line = line.slice(0, from) + line.slice(to)
      return line
    })
    .replace(new RegExp(`^([ \t]*(?:(?:Command|Native operation|Examples|Usage): )?)(?:npx -y @knowttl/)?${tool}(?=\\s|$)`, 'gm'), `$1artium-axi ${tool}`)
    .replace(new RegExp(`^Run ${tool}(?=\\s|$)`, 'gm'), `Run artium-axi ${tool}`)
    .replace(/^[ \t]*Examples:[^\r\n]*/gm, line => line.replace(new RegExp(`'[^']*'|"(?:\\\\.|[^"\\\\])*"|(; )(?:npx -y @knowttl/)?${tool}(?=\\s|$)`, 'g'),
      (match, separator) => separator ? `; artium-axi ${tool}` : match))
    .replace(new RegExp('`(?:npx -y @knowttl/)?' + tool + '(?=\\s|`)([^\\r\\n`]*`)', 'g'), '`artium-axi ' + tool + '$1')
    .replace(new RegExp(`^([ \t]*cat [^\\r\\n|]+ \\| )(?:npx -y @knowttl/)?${tool}(?=\\s|$)`, 'gm'), `$1artium-axi ${tool}`)
    .replace(new RegExp(`\\buse ${tool} entry search\\b`, 'g'), `use artium-axi ${tool} entry search`)
}

function jsonHelp(output: string): Help {
  const parsed = JSON.parse(output)
  if (typeof parsed.help !== 'string' && !(Array.isArray(parsed.help) && parsed.help.every((item: unknown) => typeof item === 'string'))) return { spans: [], document: parsed }
  const tokens = [...output.matchAll(/"(?:\\[\s\S]|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}\[\]:,]/g)]
  const spans: Span[] = []
  let index = 0
  let helpFields = 0
  let field: Help['field']
  function value(help = false, root = false): void {
    const token = tokens[index++]
    const start = token.index!
    if (token[0] === '{') {
      while (tokens[index][0] !== '}') {
        const key = JSON.parse(tokens[index++][0])
        index++ // colon
        if (root && key === 'help') helpFields++
        value(root && key === 'help')
        if (tokens[index][0] === ',') index++
      }
      index++
    } else if (token[0] === '[') {
      while (tokens[index][0] !== ']') {
        value(help)
        if (tokens[index][0] === ',') index++
      }
      index++
    } else if (help && token[0].startsWith('"')) {
      spans.push({ start: token.index!, raw: token[0], value: JSON.parse(token[0]), quoted: true })
    }
    if (help) field = { start, end: tokens[index - 1].index! + tokens[index - 1][0].length, array: token[0] === '[' }
  }
  value(false, true)
  return { spans: helpFields === 1 ? spans : [], field: helpFields === 1 ? field : undefined, document: parsed }
}

function toonHelp(output: string): Help {
  const lines = [...output.matchAll(/[^\r\n]*(?:\r\n|\n|$)/g)].filter(line => line[0])
  const spans: Span[] = []
  const validation = lines.map(line => line[0].replace(/\r?\n$/, ''))
  let helpFields = 0
  let range: Help['field']
  function scalar(raw: string, start: number, list?: Span['list']): void {
    const parsed = decode(`value: ${raw}`) as { value: unknown }
    if (typeof parsed.value !== 'string') throw new Error('Unknown suggestion format')
    const quoted = raw.startsWith('"')
    if (quoted && JSON.parse(raw) !== parsed.value) throw new Error('Unknown escaping')
    spans.push({ start, raw, value: parsed.value, quoted, ...(list ? { list } : {}) })
  }
  for (let index = 0; index < lines.length; index++) {
    const text = lines[index][0].replace(/\r?\n$/, '')
    const field = /^(?:help|"help")(?:(\[\d+\]))?:[ \t]*(.*)$/.exec(text)
    if (!field) continue
    const count = field[1] ? Number(field[1].slice(1, -1)) : 0
    if (field[1] && !field[2]) {
      for (const line of lines.slice(index + 1, index + count + 1)) {
        if (!/^  -(?:[ \t\r\n]|$)/.test(line[0])) continue
        const parsed = decode(`value[1]:\n${line[0]}`) as { value: unknown[] }
        if (typeof parsed.value[0] !== 'string') throw new Error('Unknown suggestion item')
      }
    }
    helpFields++
    range = { start: lines[index].index!, end: lines[index].index! + text.length, array: !!field[1] }
    validation[index] = 'help: ""'
    if (!field[1]) {
      scalar(field[2], lines[index].index! + text.length - field[2].length)
      continue
    }
    if (field[2]) {
      const raw = field[2]
      const list = { countStart: lines[index].index! + /^(?:help|"help")\[/.exec(text)![0].length, end: lines[index].index! + text.length }
      let cursor = 0
      let items = 0
      while (cursor < raw.length) {
        while (/[ \t]/.test(raw[cursor] ?? '')) cursor++
        const start = cursor
        if (raw[cursor] === '"') {
          const quoted = /^"(?:\\[\s\S]|[^"\\])*"/.exec(raw.slice(cursor))
          if (!quoted) throw new Error('Incomplete inline suggestion')
          cursor += quoted[0].length
        } else {
          const comma = raw.indexOf(',', cursor)
          cursor = comma === -1 ? raw.length : comma
        }
        scalar(raw.slice(start, cursor).trimEnd(), lines[index].index! + text.length - raw.length + start, list)
        items++
        while (/[ \t]/.test(raw[cursor] ?? '')) cursor++
        if (cursor < raw.length && raw[cursor++] !== ',') throw new Error('Unknown inline suggestion')
        if (cursor === raw.length && raw.endsWith(',')) throw new Error('Incomplete inline suggestion')
      }
      if (items !== count) throw new Error('Incomplete suggestions')
      continue
    }
    for (let item = 0; item < count; item++) {
      index++
      const line = lines[index]
      if (!line) throw new Error('Incomplete suggestions')
      const row = /^  (?:- )?(\S[^\r\n]*)(?:\r?\n)?$/.exec(line[0])
      if (!row) throw new Error('Unknown suggestion item')
      scalar(row[1], line.index! + line[0].indexOf(row[1]))
      range.end = line.index! + line[0].replace(/\r?\n$/, '').length
      validation[index] = ''
    }
    if (lines[index + 1]?.[0].startsWith(' ')) throw new Error('Extra suggestion rows')
  }
  const document = validation.filter(line => line !== '').join('\n')
  const parsed = decode(document) as Help['document']
  if (encode(parsed) !== document) throw new Error('Unknown document structure')
  return { spans: helpFields === 1 ? spans : [], field: helpFields === 1 ? range : undefined, document: parsed }
}
