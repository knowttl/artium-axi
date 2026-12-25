import { decode, encode } from '@toon-format/toon'
import { toolManifests as inv } from '../shared/tool-manifests.js'
import awxParity from '../../tools/inventories/awx-axi-parity.json' with { type: 'json' }
import { discoveryHelp } from '../shared/discovery-help.js'
import { rewriteGhSuggestions } from '../shared/gh-suggestions.js'
import { writeGrantsApply } from '../shared/write-grants.js'

const managedFlagsFor = (tool: string): string[] | undefined => { const m = tool === 'ssh-axi' || tool === 'rest-axi' ? undefined : inv[tool as keyof typeof inv]; return !m ? undefined : 'unsafeOverrides' in m ? m.unsafeOverrides as string[] : 'adapterBoundary' in m ? (m.adapterBoundary as { unsafeOverrides?: string[] }).unsafeOverrides : undefined }
type Span = { start: number, raw: string, value: string, quoted: boolean, list?: { countStart: number, end: number } }
type Help = { spans: Span[], field?: { start: number, end: number, array: boolean }, document: { code?: unknown, error?: { code?: unknown }, description?: unknown, commands?: unknown } }
type ToolRegexes = { executable: RegExp, stripPrefix: RegExp, authCmd: RegExp, cmdLine: RegExp, optBracket: RegExp, linePrefix: RegExp, runPrefix: RegExp, exampleSep: RegExp, backtick: RegExp, pipePrefix: RegExp, useEntry: RegExp, ldapEnv?: RegExp }
const regexCache = new Map<string, ToolRegexes>(), sortedCache = new Map<string, readonly { command: string, flags: Record<string, string> }[]>()
function toolRegexes(tool: string, flags: string[]): ToolRegexes {
  let c = regexCache.get(tool); if (c) return c; const sel = flags.join('|')
  c = { executable: new RegExp(`^(?:artium-axi |npx -y @knowttl/)?${tool}(?=\\s|$)`), stripPrefix: new RegExp(`^(?:artium-axi )?${tool} ?`), authCmd: new RegExp(`\\b${tool} (?:auth|config|profile|setup|update)\\b`), cmdLine: new RegExp(`^[ \t]*(?:(?:(?:Command|Native operation|Usage): )?(?:artium-axi |npx -y @knowttl/)?${tool}\\b|Examples:)[^\\r\\n]*`, 'gm'), optBracket: new RegExp(` ?\\[--(?:${sel})\\s+<[^>]+>\\]`, 'g'), linePrefix: new RegExp(`^([ \t]*(?:(?:Command|Native operation|Examples|Usage): )?)(?:npx -y @knowttl/)?${tool}(?=\\s|$)`, 'gm'), runPrefix: new RegExp(`^Run ${tool}(?=\\s|$)`, 'gm'), exampleSep: new RegExp(`'[^']*'|"(?:\\\\.|[^"\\\\])*"|(; )(?:npx -y @knowttl/)?${tool}(?=\\s|$)`, 'g'), backtick: new RegExp('`(?:npx -y @knowttl/)?' + tool + '(?=\\s|`)([^\\r\\n`]*`)', 'g'), pipePrefix: new RegExp(`^([ \t]*cat [^\\r\\n|]+ \\| )(?:npx -y @knowttl/)?${tool}(?=\\s|$)`, 'gm'), useEntry: new RegExp(`\\buse ${tool} entry search\\b`, 'g'), ...(tool === 'ldap-axi' ? { ldapEnv: new RegExp(`^(?:Use |Pass |Set |Or use |The search base may)[^\\r\\n]*(?:--(?:${sel})\\b|\\b(?:NODE_EXTRA_CA_CERTS|LDAP_AXI_[A-Z_]+)\\b)[^\\r\\n]*$`, 'gm') } : {}) }
  regexCache.set(tool, c); return c
}
const sortedCommands = (tool: string, list: readonly { command: string, flags: Record<string, string> }[]) => sortedCache.get(tool) ?? (sortedCache.set(tool, [...list].sort((a, b) => b.command.length - a.command.length)), sortedCache.get(tool)!)

const ldapHelp = /^(?:Read Active Directory and LDAPv3 directories\.|(?:entry (?:search|show)|auth status) |Usage: (?:artium-axi )?ldap-axi )/m
let cachedLdapCommands: string[] | undefined, cachedFalconBlockedRe: RegExp | undefined
const ldapCommands = () => cachedLdapCommands ??= inv['ldap-axi'].commands.filter(r => r.command !== 'home').map(r => r.command)
const ldapCredentialGuidance = 'Artium uses stored simple-bind credentials over verified LDAPS or StartTLS; an administrator manages the connection. Ambient Kerberos tickets and keytabs are not used.'
const falconBlockedRe = () => cachedFalconBlockedRe ??= new RegExp(`^  (?:${inv['falcon-axi'].blockedCommands.join('|')})(?=\\s|$)[^\\r\\n]*(?:\\r?\\n|$)`, 'gm')
const authErrors: Record<string, { codes: string[], help: string }> = { 'technitium-axi': { codes: ['AUTH_REQUIRED', 'PROFILE_REQUIRED', 'PROFILE_NOT_FOUND', 'PROFILE_AMBIGUOUS', 'CONFIG_INVALID', 'TRANSPORT_FAILED', 'TWO_FACTOR_REQUIRED'], help: 'Ask an administrator to update the managed credential and connection settings.' }, 'ha-axi': { codes: ['AUTH_FAILED', 'CONFIG_INVALID', 'PROFILE_NOT_FOUND'], help: 'Ask an administrator to update the managed Home Assistant credential.' } }
const structuredCatalog: Record<string, { cmdFlags?: { exampleDrop: RegExp, requireKnown?: boolean }, home: { bin?: boolean, matchBin?: boolean, description?: string } }> = {
  'beyondtrust-axi': { cmdFlags: { exampleDrop: /--(?:config|profile|out)\b/ }, home: { bin: true } }, 'checkpoint-axi': { cmdFlags: { exampleDrop: /--(?:config|profile|out)\b/ }, home: { bin: true, matchBin: true, description: 'Investigate Check Point Email Security with managed credentials.' } },
  'hybrid-axi': { cmdFlags: { exampleDrop: /--(?:config|profile|origin|output)\b/, requireKnown: true }, home: { description: 'Investigate Hybrid Analysis with a managed API key.' } }, 'tenable-axi': { home: { description: 'Investigate Tenable One with managed API keys.' } },
}
const lineFilters: Record<string, { drop: RegExp, fallback?: () => string, guidance?: string, requireCommands?: boolean }> = {
  'beyondtrust-axi': { drop: /BEYONDTRUST_AXI_|SecretRef|beyondtrust-axi (?:config|profile)|Valid commands:/, fallback: () => discoveryHelp('beyondtrust-axi') },
  'checkpoint-axi': { drop: /CHECKPOINT_AXI_|SecretRef|checkpoint-axi (?:config|profile)|Valid commands:/, fallback: () => discoveryHelp('checkpoint-axi') },
  'hybrid-axi': { drop: /HYBRID_AXI_|SecretRefs|hybrid-axi (?:setup|config|profile)|--(?:config|profile|origin|output)\b/, requireCommands: true, guidance: 'Artium manages the API key and fixed origin. Submissions, YARA mutations, consuming matches and four reviewed archive downloads require native preview, execute, exact confirmation and journal, and independently selected administrator-enabled operations ' + writeGrantsApply + '. Quick scans transmit the supplied sample or URL. Use artium-axi download --help for authenticated one-shot CLI verified saving and live-malware warnings.' },
  'tenable-axi': { drop: /TENABLE_AXI_|SecretRefs|tenable-axi (?:setup|config|profile|hook)|export (?:attack|inventory) download/, requireCommands: true, guidance: 'Artium manages both API keys and the fixed origin. Named writes require native preview, execute, exact confirmation and a journal, and administrator enablement ' + writeGrantsApply + '. Raw write sends once under Raw API read-writes mode and a role raw grant. Downloads are unavailable.' },
  'gh-axi': { drop: /\bgh auth\b|\bGH_[A-Z_]+\b|gh-axi (?:update|setup|stack)|--(?:hostname|watch|attach|input|field|raw-field|header|body-file|notes-file)\b/, guidance: 'Artium manages the GitHub host and credential. Ask an Artium administrator to reconnect the GitHub credential. Use -R OWNER/NAME for repository commands. Preview each write, then repeat the exact request with its --confirm value. Writes require an administrator-enabled exact operation ' + writeGrantsApply + '. api accepts GET and relative paths only.' },
}
const AWX_NOTES: [string[], string][] = [
  [['api post', 'api put', 'api patch', 'api delete'], 'Artium sends this request immediately, without the administrator write switch, a preview or --confirm. It needs raw API read-writes mode and a role raw API grant, and a read-only token, instance or API read grant refuses it. Launch credential passwords also need the administrator write switch while Restrict commands is on.'],
  [['project create', 'project edit', 'job stdout', 'ad-hoc stdout'], 'SCM URLs must have no userinfo, credential query parameters or fragments. Use --credential with SCM secrets supplied through credential create/edit --inputs-file. Already-retained AWX logs from URLs set outside Artium are AWX-held data, outside Artium SCM input protection.'],
  [['job stdout'], '--download <name> delivers the whole redacted log, up to the protected result size limit, through the protected result path instead of a file: the name only labels the result, which the same caller retrieves once within five minutes.'],
  [['user token-create'], 'Token bytes are delivered only through the protected result path using an authenticated GET by the same caller with current access and the same managed credential revision. Save within five minutes; the result is consumed once and never appears in routine output or audit.'],
]
const FALCON_GUIDE = 'Artium manages the Falcon profile, region and member CID. Passive reads are available. Search start/stop, host usb, identity activity, identity rule create and delete, identity traffic-exclusion remove, malquery search and rtr run require exact administrator grants, and rtr run also requires profile opt-in and an allowed command, ' + writeGrantsApply + '. Search and MalQuery dispatch immediately. RTR previews without --execute; execution requires exact --confirm device:command. Identity graphql mutations and raw write send once without an administrator write grant, preview or confirmation. Read-only instances, read-only delegated tokens and delegated read grants refuse both. Raw write requires Raw API read-writes mode, a role raw grant for the instance and a match to any configured write routes. Never automatically replay an uncertain submission. Use artium-axi falcon-axi scopes for permissions.'
const ADO_GUIDE = 'Artium manages the organization, profile, config and PAT. Only authorized named writes receive the native write switch. api defaults to GET. POST/PATCH/PUT/DELETE require Raw API read-writes access, not allowWrites, a relative path matching any configured write route and a JSON --body up to 65536 bytes; decisions are journaled. No write host/query overrides, stdin, attachment uploads or attachment downloads. pipeline runs artifact download <run-id> --name <name> delivers the unextracted ZIP, up to the protected result size limit, through the protected result path, never a file: the same caller retrieves it once within five minutes. Use pipeline watch --timeout 50 or less.'

export function rewriteDiscoveryHelp(help: string | typeof inv['vectra-axi']['discovery']['help'], tool: string): string {
  const flags = managedFlagsFor(tool); if (!flags) return typeof help === 'string' ? help : JSON.stringify(help)
  return typeof help === 'string' ? hostedHelp(help, tool, flags, true) : JSON.stringify({ ...help, command: hostedHelp(help.command, tool, flags, true), flags: Object.fromEntries(Object.entries(help.flags).filter(([f]) => !flags.includes(/^--([\w-]+)/.exec(f)?.[1] ?? ''))), examples: help.examples.map(ex => hostedHelp(ex, tool, flags, true)) })
}
const encodeSuggestion = (v: string, inline: boolean): string => { try { if (v && !(inline && v.includes(',')) && (decode(`value: ${v}`) as { value?: unknown }).value === v) return v } catch {}; return JSON.stringify(v) }
const parseDoc = (output: string): { json: boolean, doc: Record<string, unknown> } => { const json = output.trimStart().startsWith('{'); return { json, doc: (json ? JSON.parse(output) : decode(output)) as Record<string, unknown> } }
const addLine = (s: string, line: string) => s.includes(line) ? s : s.trimEnd() + '\n' + line + '\n'

export function rewriteSuggestions(output: string, tool: string, truncated = false, invocation?: { command: string, help: boolean, instance?: string }): string {
  if (truncated || !output || tool === 'kubernetes-axi') return output
  if (tool === 'gh-axi') return rewriteGhSuggestions(output, invocation, truncated)
  const flags = managedFlagsFor(tool); if (!flags) return output
  const hasHelp = output.includes('help'), hasTool = output.includes(tool), hasCommands = output.includes('commands'), hasFlags = output.includes('flags')
  if (!hasHelp && !hasTool && !((tool in authErrors && output.includes('error')) || ((tool === 'technitium-axi' || tool === 'unifi-axi' || tool === 'proxmox-axi' || tool === 'gitea-axi') && (hasFlags || hasCommands)) || (tool in structuredCatalog && (hasFlags || hasCommands || output.includes('bin'))) || (tool === 'awx-axi' && (output.includes('awx:') || output.includes('Subcommands:') || output.includes('auth:'))) || (tool === 'ado-axi' && output.startsWith('Dedicated write commands require ADO_AXI_WRITES=1 ')) || (tool === 'ldap-axi' && ldapHelp.test(output)))) return output

  const rx = toolRegexes(tool, flags)
  if (tool in authErrors && (output.includes('error') || (tool === 'technitium-axi' && (hasFlags || hasCommands)))) try {
    const { json, doc } = parseDoc(output), code = doc.error && typeof doc.error === 'object' ? (doc.error as { code?: unknown }).code : undefined
    if (typeof code === 'string' && authErrors[tool].codes.includes(code)) return (json ? JSON.stringify : encode)({ ...doc, help: [authErrors[tool].help] }) + '\n'
    if (tool === 'technitium-axi') {
      if (typeof doc.command === 'string' && Array.isArray(doc.flags)) { const r = inv['technitium-axi'].commands.find(e => e.command === doc.command); if (r) return (json ? JSON.stringify : encode)({ ...doc, command: `artium-axi technitium-axi ${r.command}`, flags: Object.keys(r.flags).map(n => `--${n}`), examples: [`artium-axi technitium-axi ${r.command} --help`], help: [discoveryHelp('technitium-axi')] }) + '\n' }
      if (Array.isArray(doc.commands)) return (json ? JSON.stringify : encode)({ description: 'Read Technitium DNS data with managed credentials.', commands: inv['technitium-axi'].discovery.commands, help: [discoveryHelp('technitium-axi')] }) + '\n'
    }
  } catch {}
  if ((tool === 'unifi-axi' || tool === 'proxmox-axi' || tool === 'gitea-axi') && (hasFlags || hasCommands)) try {
    const { json, doc } = parseDoc(output)
    if (doc.flags || doc.commands) {
      const m = inv[tool], usage = String(invocation?.help ? invocation.command : doc.usage ?? doc.command ?? '').replace(rx.stripPrefix, '').replace(/\s+\[flags\]$/, '')
      const list = sortedCommands(tool, m.commands as unknown as { command: string, flags: Record<string, string> }[]), route = list.find(r => usage === r.command || usage.startsWith(r.command + ' '))
      const group = m.discovery.commands.some(c => c.startsWith(usage + ' ')) ? usage : '', sel = route?.command || group, command = `artium-axi ${tool}${sel && sel !== 'home' ? ` ${sel}` : ''}`
      doc.command = command; doc.usage = `${command} [flags]`; doc.examples = [`${command} --help`]
      doc.flags = !group ? (route?.flags ?? list.find(r => !r.command || r.command === 'home')!.flags) : tool === 'unifi-axi' ? { help: 'boolean' } : tool === 'proxmox-axi' ? { help: 'boolean', format: 'value' } : doc.flags
      if (tool === 'gitea-axi' && route?.command === 'pr checks') doc.flags = { ...route.flags, timeout: `value (1-${inv['gitea-axi'].adapterBoundary.checksWatchTimeoutSeconds} seconds; requires --watch)` }
      if (doc.commands) { const cmds = m.discovery.commands.filter(c => !group || c.startsWith(group + ' ')); doc.commands = cmds; if (Object.hasOwn(doc, 'count')) doc.count = cmds.length }
      if (doc.bin) doc.bin = `artium-axi ${tool}`; doc.help = [rewriteDiscoveryHelp(discoveryHelp(tool), tool)]
      return (json ? JSON.stringify(doc) : encode(doc)) + (output.endsWith('\n') ? '\n' : '')
    }
  } catch {}
  if (tool === 'vectra-axi' && hasHelp && output.includes('live')) try {
    const { json, doc } = parseDoc(output) as { json: boolean, doc: { live?: { help?: unknown } } }, help = doc.live?.help
    if (typeof help === 'string' || (Array.isArray(help) && help.every(i => typeof i === 'string'))) { const orig = encode({ help }), rw = rewriteSuggestions(orig, tool); if (rw !== orig) { doc.live!.help = (decode(rw) as { help: unknown }).help; output = (json ? JSON.stringify(doc) : encode(doc)) + (output.endsWith('\n') ? '\n' : '') } }
  } catch {}
  const catalog = structuredCatalog[tool]
  if (catalog && (hasFlags || hasCommands || (catalog.home.matchBin && output.includes('bin')))) try {
    const { doc } = parseDoc(output) as { doc: { command?: string, flags?: Record<string, unknown>, examples?: string[], bin?: string, commands?: unknown } }, name = tool as 'beyondtrust-axi' | 'checkpoint-axi' | 'hybrid-axi' | 'tenable-axi', m = inv[name], hosted = [discoveryHelp(name).replaceAll(`${tool} `, `artium-axi ${tool} `)]
    if (catalog.cmdFlags && doc.command && doc.flags && (!catalog.cmdFlags.requireKnown || m.commands.some(r => r.command === doc.command))) return encode({ ...doc, command: doc.command.startsWith('artium-axi ') ? doc.command : `artium-axi ${tool} ${doc.command}`, flags: Object.fromEntries(Object.entries(doc.flags).filter(([n]) => !m.adapterBoundary.unsafeOverrides.includes(n.replace(/^--/, '')))), examples: (doc.examples ?? []).filter(ex => !catalog.cmdFlags!.exampleDrop.test(ex)).map(ex => ex.replace(new RegExp(`^${tool}\\b`), `artium-axi ${tool}`)), help: hosted }) + '\n'
    if (doc.commands || (catalog.home.matchBin && doc.bin)) return encode({ ...(catalog.home.bin ? { bin: `artium-axi ${tool}` } : {}), ...(catalog.home.description ? { description: catalog.home.description } : {}), commands: m.commands.filter(r => r.effect !== 'blocked').map(r => r.command), help: hosted }) + '\n'
  } catch {}
  if (tool === 'awx-axi') {
    const diag = /^(awx: [^;\n]+); Run `awx-axi auth (login|status)` (?:to configure credentials|to check configuration and access)\n$/.exec(output)
    if (diag) return `${diag[1]}; ${diag[2] === 'login' ? 'Ask an administrator to update the managed credential' : 'Run `artium-axi awx-axi auth status` to check configuration and access'}\n`
    if (/^(?:job_stdout|ad_hoc_stdout):\n/.test(output)) { const f = /\nhelp\[2\]: [^\n]*(?:\n)?$/.exec(output); return f ? output.slice(0, f.index + 1) + rewriteSuggestions(output.slice(f.index + 1), tool) : output }
    if (output.startsWith('bin: awx-axi\n')) return encode({ bin: 'artium-axi awx-axi', description: 'Inspect AWX automation with managed credentials.', usage: 'artium-axi awx-axi <command> [args] [flags]', commands: inv['awx-axi'].discovery.commands, help: [discoveryHelp('awx-axi')] }) + '\n'
    if (/^(?:auth: authenticate against the controller\nusage: awx-axi auth |usage: awx-axi doctor(?: |\n))/.test(output)) return hostedHelp(`awx-axi ${output.startsWith('auth:') ? 'auth status' : 'doctor'}\n`, tool, flags, true)
    const grp = /^([a-z-]+): [^\n]+\n\nSubcommands:\n/.exec(output)?.[1]
    if (grp && inv['awx-axi'].discovery.commands.includes(grp)) return encode({ command: `artium-axi awx-axi ${grp}`, commands: inv['awx-axi'].commands.filter(r => !['blocked', 'secure-input'].includes(r.effect) && r.command.startsWith(grp + ' ')).map(r => `artium-axi awx-axi ${r.command}${r.positionals.names.map(n => ` ${n}`).join('')}`), help: ['Run a command with --help for its flags.', discoveryHelp('awx-axi')] }) + '\n'
  }
  if (rx.executable.test(output.replace(/^[ \t]*(?:(?:Command|Native operation|Examples|Usage): )?/, '')) || (tool === 'ado-axi' && output.startsWith('Dedicated write commands require ADO_AXI_WRITES=1 ')) || (tool === 'ldap-axi' && ldapHelp.test(output))) return hostedHelp(output, tool, flags, true, invocation?.instance)
  if (!hasHelp) return output

  let spans: Span[], field: Help['field'], unknownOutcome = false
  try {
    const json = output.trimStart().startsWith('{'); let parsed = json ? jsonHelp(output) : toonHelp(output)
    if (tool === 'ldap-axi' && parsed.document.description === 'Read Active Directory and LDAPv3 directories safely with ldap-axi (read-only)' && Array.isArray(parsed.document.commands) && parsed.spans.length) {
      const home = { ...parsed.document, commands: parsed.document.commands.filter(c => ldapCommands().includes(c)), help: [...parsed.spans.map(s => s.value).filter(v => !/^(?:Authentication auto selects|Set LDAP_AXI_URL)/.test(v) && v !== ldapCredentialGuidance), ldapCredentialGuidance] }
      output = (json ? JSON.stringify(home) : encode(home)) + '\n'; parsed = json ? jsonHelp(output) : toonHelp(output)
    }
    spans = parsed.spans; field = parsed.field; if (!spans.length) return output
    if (tool === 'az-axi') unknownOutcome = parsed.document?.code === 'UNKNOWN_OUTCOME' || parsed.document?.error?.code === 'UNKNOWN_OUTCOME'
  } catch { return output }

  const reps = spans.map(s => hostedHelp(s.value, tool, flags, /^[ \t]*(?:Command|Native operation|Examples|Usage):/m.test(s.value), invocation?.instance))
  if (field && reps.some(v => !v.trim())) {
    const vals = reps.filter(v => v.trim()), help = field.array ? vals : vals[0] ?? ''
    output = output.slice(0, field.start) + (output.trimStart().startsWith('{') ? JSON.stringify(help) : field.array && !vals.length ? 'help[0]:' : encode({ help })) + output.slice(field.end)
  } else {
    const edits: { start: number, end: number, text: string }[] = [], lists = new Map<NonNullable<Span['list']>, { items: string[], changed: boolean }>()
    for (let i = 0; i < spans.length; i++) {
      const sp = spans[i], val = reps[i], chg = val !== sp.value, text = sp.quoted ? JSON.stringify(val) : encodeSuggestion(val, Boolean(sp.list))
      if (!sp.list) { if (chg) edits.push({ start: sp.start, end: sp.start + sp.raw.length, text }); continue }
      const list = lists.get(sp.list) ?? { items: [], changed: false }; if (!chg) list.items.push(sp.raw); else if (val) list.items.push(text); list.changed ||= chg; lists.set(sp.list, list)
    }
    for (const [{ countStart, end }, { items, changed }] of lists) if (changed) edits.push({ start: countStart, end, text: `${items.length}]:${items.length ? ` ${items.join(',')}` : ''}` })
    for (const e of edits.sort((a, b) => b.start - a.start)) output = output.slice(0, e.start) + e.text + output.slice(e.end)
  }

  spans = (output.trimStart().startsWith('{') ? jsonHelp(output) : toonHelp(output)).spans
  if (spans.some(s => /\\[`'"]/.test(s.value))) return output
  const ins = new Map<number, string>(), rem = new Map<number, number>()
  for (const sp of spans) {
    const off: number[] = []; for (let i = 0, r = sp.quoted ? 1 : 0; i <= sp.value.length; i++) { off.push(r); r += sp.quoted && sp.raw[r] === '\\' ? (sp.raw[r + 1] === 'u' ? 6 : 2) : 1 }
    const cmdEdit = (start: number, end: number, wrapped: boolean, instance?: string) => {
      const cmd = sp.value.slice(start, end)
      if (!wrapped) { ins.set(sp.start + off[start], instance === undefined ? 'artium-axi ' : `artium-axi --instance ${instance} `); if (cmd.startsWith('npx -y @knowttl/')) rem.set(sp.start + off[start], sp.start + off[start + 16]) }
      if (unknownOutcome && /(?:Check current state before trying again:|Verify with)\s+[`'"]?$/.test(sp.value.slice(0, start)) && /^(?:artium-axi )?az-axi api GET\s/.test(cmd) && ![...cmd.matchAll(/(?:[^\s'"]+|'[^']*'|"(?:\\.|[^"\\])*")+/g)].some(t => /^--full(?:=|$)/.test(t[0]))) ins.set(sp.start + off[end], ' --full')
      for (const [from, to] of managedFlagRanges(cmd, tool, flags)) rem.set(sp.start + off[start + from], sp.start + off[start + to])
    }
    const ranges: [number, number][] = []
    for (const m of sp.value.matchAll(/(?:^|\n)[ \t]*(?:Run |Use )?([`'"]?)([^\n]*)/g)) {
      const q = m[1], cmd = m[2]; if (!q && /^(?:artium-axi |npx -y @knowttl\/)?\S+-axi(?:\s|$)/.test(cmd)) ranges.push([m.index!, m.index! + m[0].length])
      if (!rx.executable.test(q ? cmd.split(q)[0] : cmd)) continue; if (q && !cmd.includes(q)) return output
      const start = m.index! + m[0].length - cmd.length; ranges.push([m.index!, q ? start + cmd.indexOf(q) + 1 : m.index! + m[0].length]); cmdEdit(start, q ? start + cmd.indexOf(q) : start + cmd.length, cmd.startsWith(`artium-axi ${tool}`))
    }
    for (const m of sp.value.matchAll(/(?<![^\s(])([`'"])([^\n]*?)(\1|(?=\n|$))/g)) {
      if (ranges.some(([s, e]) => m.index! >= s && m.index! < e)) continue
      const pre = sp.value.slice(0, m.index!); if (/(?:^|\n)[ \t]*[Vv]alid flags for $/.test(pre) && m[1] === '`' && m[3] === '`') continue
      const rec = tool === 'falcon-axi' && m[1] === '`' && m[2].startsWith('falcon-axi identity graphql --query ') && /(?:^|\n|\S[`'"])[ \t]*Re-read the list with[ \t]+$/.test(pre)
      if (!rec && (!/^(?:artium-axi |npx -y @knowttl\/)?[^\s`'"]+-axi(?:\s|$)/.test(m[2]) || !/(?:^|\n|\S[`'"])[ \t]*(?:(?:Run|Use|run|use|Verify with|If you're unsure, run|Check current state before trying again:|or(?:, if you're unsure, run)?)[ \t]+)?$/.test(pre))) return output
      if (rx.executable.test(m[2])) { if (!m[3]) return output; cmdEdit(m.index! + 1, m.index! + 1 + m[2].length, m[2].startsWith(`artium-axi ${tool}`), rec ? invocation?.instance : undefined) }
    }
  }
  for (const off of [...new Set([...ins.keys(), ...rem.keys()])].sort((a, b) => b - a)) output = output.slice(0, off) + (ins.get(off) ?? '') + output.slice(rem.get(off) ?? off)
  return output
}

function managedFlagRanges(command: string, tool: string, flags = managedFlagsFor(tool) ?? []): [number, number][] {
  const toks = [...command.matchAll(/(?:[^\s;'"`]+|'[^']*'|"(?:\\.|[^"\\])*")+|;/g)], ranges: [number, number][] = []
  for (let i = 1; i < toks.length && toks[i][0] !== '--'; i++) {
    const t = toks[i], name = t[0].split('=')[0].slice(2); if (!t[0].startsWith('--') || !flags.includes(name)) continue
    const last = t[0].includes('=') || ((tool === 'falcon-axi' || tool === 'ldap-axi') && inv[tool].commands.some(c => (c.flags as Record<string, string | undefined>)[name] === 'boolean')) ? t : toks[++i]
    if (last) ranges.push([t.index! - 1, last.index! + last[0].length])
  }
  return ranges
}

function hostedHelp(help: string, tool: string, flags: string[], commands: boolean, instance?: string): string {
  const rx = toolRegexes(tool, flags)
  if ((tool === 'unifi-axi' || tool === 'proxmox-axi' || tool === 'gitea-axi') && (rx.authCmd.test(help) || /\b(?:(?:UNIFI|GITEA)_AXI_[A-Z_]+|PROXMOX_AXI_(?!(?:STREAM|RESULT)_FD\b)[A-Z_]+)\b/.test(help))) return 'Ask an administrator to update the managed credential.'
  const lf = lineFilters[tool]
  if (lf) { help = help.split('\n').filter(l => !lf.drop.test(l)).join('\n'); if (lf.fallback && !help.trim()) help = lf.fallback(); if (lf.guidance) help = !lf.requireCommands && !help.trim() ? lf.guidance : (!lf.requireCommands || commands) ? addLine(help, lf.guidance) : help }
  if (tool === 'awx-axi') {
    const cmd = /^(?:artium-axi )?awx-axi ([a-z-]+ [a-z-]+)(?: |\n|$)/.exec(help)?.[1], known = inv['awx-axi'].commands.find(r => r.command === cmd), route = known?.effect === 'configuration-write' ? known : undefined
    help = help.replace(/^POST bulk\/job_launch\/ starts every .*$/m, 'Raw writes refuse bulk/job_launch/.')
    if (known?.effect === 'write') help = help.replace(/ \[--([a-z-]+)(?: <[^>]+>)?\]/g, (o, n: string) => Object.hasOwn(known.flags, n) ? o : '')
    if (route) {
      const ok = (n: string) => Object.hasOwn(route.flags, n)
      help = addLine(addLine(help.replace(/ \[--([a-z-]+)(?: <[^>]+>)?\]/g, (o, n: string) => ok(n) ? o : '').split('\n').filter(l => ![...l.matchAll(/--([a-z-]+)/g)].some(([, n]) => !ok(n))).join('\n'), awxParity.commands.find(e => e.command === route.command)!.flags.filter(f => ok(f.name)).map(f => `--${f.name}: ${f.description}`).join('\n')), `AWX must authorize ${route.command} and access to each referenced resource.`)
      if (route.securityAdministration) help = help.trimEnd() + '\nThis command additionally requires administrator Allow security administration (allowSecurityAdministration) ' + writeGrantsApply + '. A successful matching --dry-run is required before each --confirm.\n'
    }
    for (const [cmds, note] of AWX_NOTES) if (cmds.includes(cmd ?? '')) help = help.trimEnd() + '\n' + note + '\n'
    const g = discoveryHelp('awx-axi').split('\n')[1] + ' Ask an administrator to update the managed credential.'
    help = help.split('\n').filter(l => !/(?:\bAWX_AXI_[A-Z_]+\b|\bawx-axi (?:auth (?:login|logout)|setup|config|profile|update)\b|--(?:origin|profile|config|verify-ssl|allow-http)\b)/.test(l)).map(l => l.replace(/\[--download <path>\]/, '[--download <name>]').replace(/(--download )\.\//, '$1').replace(/--timeout (?:600|3600)/g, '--timeout 50')).join('\n')
    help = !help.trim() ? g : commands ? addLine(help, g) : help
  }
  if (tool === 'falcon-axi') { const root = help.includes('\nRTR execution requires'); help = help.replace(falconBlockedRe(), '').replace(/\nRTR execution requires[\s\S]*$/, '\n').replace(/ \([^)]*\bexception N[1-4]\)/gi, '').split('\n').filter(l => !inv['falcon-axi'].blockedCommands.some(c => l.includes(`falcon-axi ${c}`))).join('\n'); if (root) help = addLine(help, FALCON_GUIDE) }
  if (tool === 'ado-axi') {
    if (/^(?:Usage: |(?:Run|Use) [`'"]?)?(?:artium-axi )?ado-axi api(?:\s|$)/.test(help)) help = 'ado-axi api [GET|POST|PATCH|PUT|DELETE] <relative-path> [-X|--method <method>] [--body <json>] [--content-type json|json-patch|merge-patch] [--api-version <version>] [--no-project] [--raw] [--limit <n>] [--full] [--fields <fields>]\nGET also accepts --query <query> and --host dev|vsrm|vssps|almsearch.\n'
    help = help.replace(/\n"built-in":\n[\s\S]*$/, '').replace(/ # [^\n]*\bADO_AXI_WRITES\b[^\n]*/g, '').replace(/^.*\bADO_AXI_WRITES\b.*(?:\n|$)/gm, '').replace(/^\s*(?:ado-axi work-item )?attach(?:ment)?\b.*(?:\n|$)/gm, '').replace(/^.*artifact download.*$/gm, l => l.replace(/ --out [^\s`'"]+(?: \[--force\])?/, '').replace(/ # ZIP;.*$/, ' # ZIP up to the protected result size limit, retrieved once through the protected result path').replace(/ to save an artifact ZIP$/, ' to retrieve an artifact ZIP once through the protected result path')).split('\n').filter(l => /^\s*(?:(?:Run|Use) [`'"]?|Usage: )?(?:artium-axi )?ado-axi (?!config\b|update\b)/.test(l) || !/(?:\bado-axi (?:config|update)\b|\baz (?:CLI )?login\b|\baz login\b|\bADO_[A-Z_]+\b|\bPAT\b.*\benv\b|stdin|piped|--profile|--org\b|--config\b)/i.test(l)).map(l => l.replace(/<path\|url>/g, '<relative-path>').replace(/--timeout 1800/g, '--timeout 50').replace(/^([ \t]*MSYS_NO_PATHCONV=1 )ado-axi(?=\s|$)/, '$1artium-axi ado-axi').replace(/^(Azure DevOps REST API paths start with _apis\/, for example `)ado-axi api _apis\/pipelines`$/, `$1artium-axi${instance === undefined ? '' : ` --instance ${instance}`} ado-axi api _apis/projects --no-project\``).replace('raw REST escape hatch for everything else', 'REST calls on managed paths').replace(/ \| config\b/g, '')).join('\n')
    help = !help.trim() ? ADO_GUIDE : commands ? addLine(help, ADO_GUIDE) : help
  }
  if (tool === 'ldap-axi' && !commands && !/^(?:Run|Use) [`'"]?(?:artium-axi )?ldap-axi\b/.test(help)) help = help.replace(rx.ldapEnv!, 'Ask an Artium administrator to update the stored LDAP credentials: use verified LDAPS or LDAP with startTls=true, and supply trusted CA PEM contents in caFile when required.')
  if (tool === 'ldap-axi' && commands && ldapHelp.test(help)) help = addLine(help.replace(/^(?:Authentication defaults to auto|Use --auth simple|Select configuration with|The URL scheme selects the GSSAPI transport|Use --tls-max-version)[^\r\n]*(?:\r?\n|$)/gm, '').replace(/^Commands: [^\r\n]*/m, `Commands: ${ldapCommands().join(', ')}`).replace(/^(entry (?:search|show)|auth status) /, 'Usage: ldap-axi $1 ').replace(/^Example: /gm, 'Examples: '), ldapCredentialGuidance)
  const filtered = help.replace(/^([ \t]*(?:(?:Flags|Globals|Global flags|Selector flags on every command|[Vv]alid flags for `[^`]+`): |(?=--)))([^\r\n]*)(\r?\n|$)/gm, (_, label: string, listed: string, end: string) => { const kept = (label.trim() || /^--[\w-]+(?: <[^>]+>)?(?:, --[\w-]+(?: <[^>]+>)?)*\.?$/.test(listed) ? listed.split(', ') : [listed]).filter(f => !flags.includes(/^--([\w-]+)/.exec(f)?.[1] ?? '')).join(', '); return !kept && !label.trim() ? '' : label + kept + (listed.endsWith('.') && !kept.endsWith('.') ? '.' : '') + end })
  return !commands ? filtered : filtered.replace(rx.cmdLine, l => { l = l.replace(rx.optBracket, ''); for (const [f, t] of managedFlagRanges(l, tool, flags).reverse()) l = l.slice(0, f) + l.slice(t); return l }).replace(rx.linePrefix, `$1artium-axi ${tool}`).replace(rx.runPrefix, `Run artium-axi ${tool}`).replace(/^[ \t]*Examples:[^\r\n]*/gm, l => l.replace(rx.exampleSep, (m, sep) => sep ? `; artium-axi ${tool}` : m)).replace(rx.backtick, '`artium-axi ' + tool + '$1').replace(rx.pipePrefix, `$1artium-axi ${tool}`).replace(rx.useEntry, `use artium-axi ${tool} entry search`)
}

function jsonHelp(output: string): Help {
  const parsed = JSON.parse(output); if (typeof parsed.help !== 'string' && !(Array.isArray(parsed.help) && parsed.help.every((i: unknown) => typeof i === 'string'))) return { spans: [], document: parsed }
  const toks = [...output.matchAll(/"(?:\\[\s\S]|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}\[\]:,]/g)], spans: Span[] = []; let idx = 0, helpFields = 0, field: Help['field']
  const walk = (help = false, root = false): void => {
    const t = toks[idx++], start = t.index!
    if (t[0] === '{') { while (toks[idx][0] !== '}') { const k = JSON.parse(toks[idx++][0]); idx++; if (root && k === 'help') helpFields++; walk(root && k === 'help'); if (toks[idx][0] === ',') idx++ } idx++ }
    else if (t[0] === '[') { while (toks[idx][0] !== ']') { walk(help); if (toks[idx][0] === ',') idx++ } idx++ }
    else if (help && t[0].startsWith('"')) spans.push({ start: t.index!, raw: t[0], value: JSON.parse(t[0]), quoted: true })
    if (help) field = { start, end: toks[idx - 1].index! + toks[idx - 1][0].length, array: t[0] === '[' }
  }
  walk(false, true); return { spans: helpFields === 1 ? spans : [], field: helpFields === 1 ? field : undefined, document: parsed }
}

function toonHelp(output: string): Help {
  if (!output.includes('help')) return { spans: [], document: {} }
  const lines = [...output.matchAll(/[^\r\n]*(?:\r\n|\n|$)/g)].filter(l => l[0]), spans: Span[] = [], val = lines.map(l => l[0].replace(/\r?\n$/, '')); let helpFields = 0, range: Help['field']
  const scalar = (raw: string, start: number, list?: Span['list']) => { const p = decode(`value: ${raw}`) as { value: unknown }, quoted = raw.startsWith('"'); if (typeof p.value !== 'string') throw new Error('Unknown suggestion format'); if (quoted && JSON.parse(raw) !== p.value) throw new Error('Unknown escaping'); spans.push({ start, raw, value: p.value, quoted, ...(list ? { list } : {}) }) }
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i][0].replace(/\r?\n$/, ''), f = /^(?:help|"help")(?:(\[\d+\]))?:[ \t]*(.*)$/.exec(text); if (!f) continue
    const count = f[1] ? Number(f[1].slice(1, -1)) : 0
    if (f[1] && !f[2]) for (const l of lines.slice(i + 1, i + count + 1)) if (/^  -(?:[ \t\r\n]|$)/.test(l[0]) && typeof (decode(`value[1]:\n${l[0]}`) as { value: unknown[] }).value[0] !== 'string') throw new Error('Unknown suggestion item')
    helpFields++; range = { start: lines[i].index!, end: lines[i].index! + text.length, array: !!f[1] }; val[i] = 'help: ""'
    if (!f[1]) { scalar(f[2], lines[i].index! + text.length - f[2].length); continue }
    if (f[2]) {
      const raw = f[2], list = { countStart: lines[i].index! + /^(?:help|"help")\[/.exec(text)![0].length, end: lines[i].index! + text.length }; let cur = 0, items = 0
      while (cur < raw.length) {
        while (/[ \t]/.test(raw[cur] ?? '')) cur++; const start = cur
        if (raw[cur] === '"') { const q = /^"(?:\\[\s\S]|[^"\\])*"/.exec(raw.slice(cur)); if (!q) throw new Error('Incomplete inline suggestion'); cur += q[0].length }
        else { const c = raw.indexOf(',', cur); cur = c === -1 ? raw.length : c }
        scalar(raw.slice(start, cur).trimEnd(), lines[i].index! + text.length - raw.length + start, list); items++
        while (/[ \t]/.test(raw[cur] ?? '')) cur++
        if (cur < raw.length && raw[cur++] !== ',') throw new Error('Unknown inline suggestion')
        if (cur === raw.length && raw.endsWith(',')) throw new Error('Incomplete inline suggestion')
      }
      if (items !== count) throw new Error('Incomplete suggestions'); continue
    }
    for (let item = 0; item < count; item++) { const l = lines[++i]; if (!l) throw new Error('Incomplete suggestions'); const row = /^  (?:- )?(\S[^\r\n]*)(?:\r?\n)?$/.exec(l[0]); if (!row) throw new Error('Unknown suggestion item'); scalar(row[1], l.index! + l[0].indexOf(row[1])); range.end = l.index! + l[0].replace(/\r?\n$/, '').length; val[i] = '' }
    if (lines[i + 1]?.[0].startsWith(' ')) throw new Error('Extra suggestion rows')
  }
  if (helpFields !== 1) return { spans: [], document: {} }
  const doc = val.filter(l => l !== '').join('\n'), parsed = decode(doc) as Help['document']; if (encode(parsed) !== doc) throw new Error('Unknown document structure')
  return { spans, field: range, document: parsed }
}
