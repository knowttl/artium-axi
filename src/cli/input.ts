import { createReadStream } from 'node:fs'
import { parseArgs } from 'node:util'
import { basename } from 'node:path'
import type { Readable } from 'node:stream'
import az from '../../tools/inventories/az-axi.json' with { type: 'json' }
import awx from '../../tools/inventories/awx-axi.json' with { type: 'json' }
import gitea from '../../tools/inventories/gitea-axi.json' with { type: 'json' }
import { inputLimits, parseRunRequest, type RunInput } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'
import { falconGraphqlQueryIndex, ghReleaseUploadFileIndexes, hasHaHelpOption, inputFileFlags, normalizeGiteaFileArguments, validateFileInput } from '../shared/file-input.js'
import { technitiumToolInput } from './technitium-input.js'
import { scanRestCallCliInput } from '../shared/rest-axi.js'

async function readBounded(stream: Readable, limit: number, stdinAlt?: string): Promise<Buffer> {
  const chunks: Buffer[] = []; let bytes = 0
  const deadline = stdinAlt === undefined ? undefined : setTimeout(() => stream.destroy(new ArtiumError('INVALID_INPUT', `no stdin EOF after 5 s; close stdin or pass ${stdinAlt}`)), 5000)
  try {
    for await (const c of stream) { const b = Buffer.from(c); if ((bytes += b.length) > limit) throw new ArtiumError('INVALID_INPUT', 'Tool input exceeds the upload limit.'); chunks.push(b) }
  } catch (e) { if (e instanceof ArtiumError) throw e; throw new ArtiumError('INVALID_INPUT', 'Tool input could not be read.', 'Check the local input file or stdin.') }
  finally { clearTimeout(deadline) }
  return Buffer.concat(chunks)
}

export async function toolInput(tool: string, original: string[]) {
  parseRunRequest({ args: original })
  if (tool === 'technitium-axi') { const p = await technitiumToolInput(original); if (p) return p }
  if (tool === 'rest-axi') {
    const s = scanRestCallCliInput(original), rest: RunInput = {}
    if (s.useStdin) rest.stdin = (await readBounded(process.stdin, inputLimits.stdinBytes, '--stdin')).toString('utf8')
    else if (s.fileOption) {
      const { index, inline, path } = s.fileOption; if (!path || path === '-') throw new ArtiumError('UNSUPPORTED_INPUT', 'A file flag requires a local file path.')
      const name = basename(path), content = await readBounded(createReadStream(path), inputLimits.fileBytes)
      rest.files = [{ name, size: content.length, contentBase64: content.toString('base64') }]; s.args[index] = inline ? `--file=${name}` : name
    }
    const req = parseRunRequest({ args: s.args, ...rest }); validateFileInput(tool, req.args, req); return req
  }
  const args = tool === 'gitea-axi' ? normalizeGiteaFileArguments(original) : [...original], input: RunInput = {}
  if (tool === 'proxmox-axi' && args.includes('--protected-input') && !args.includes('--help')) {
    if (process.stdin.isTTY) throw new ArtiumError('UNSUPPORTED_INPUT', 'Pipe a private JSON object with api and secrets fields on stdin.')
    input.stdin = (await readBounded(process.stdin, 65536, '--protected-input with closed stdin')).toString('utf8')
  }
  let totalFileBytes = 0
  async function stageFile(path: string, name: string, limit: number) {
    if (input.files?.some(f => f.name === name)) throw new ArtiumError('INVALID_INPUT', 'Upload file names must be distinct.')
    if ((input.files?.length ?? 0) >= inputLimits.files) throw new ArtiumError('INVALID_INPUT', 'Too many upload files.')
    const content = await readBounded(createReadStream(path), limit)
    if ((totalFileBytes += content.length) > inputLimits.totalFileBytes) throw new ArtiumError('INVALID_INPUT', 'Uploads exceed the total byte limit.')
    input.files ??= []; input.files.push({ name, size: content.length, contentBase64: content.toString('base64') })
  }
  const fq = tool === 'falcon-axi' ? falconGraphqlQueryIndex(args) : undefined
  if (fq !== undefined) { const p = args[fq].slice(1), n = basename(p); await stageFile(p, n, inputLimits.fileBytes); args[fq] = `@${n}` }
  if (tool === 'gh-axi') for (const i of ghReleaseUploadFileIndexes(args)) { const n = basename(args[i]); await stageFile(args[i], n, inputLimits.fileBytes); args[i] = n }
  if (tool === 'gh-axi' && ['gist create', 'gist edit'].includes(args.slice(0, 2).join(' ')) && args.some(a => a === '--filename' || a.startsWith('--filename=')) && !args.some(a => a === '--help' || a === '-h')) {
    if (process.stdin.isTTY) throw new ArtiumError('UNSUPPORTED_INPUT', 'Pipe gist content on stdin.')
    input.stdin = (await readBounded(process.stdin, inputLimits.stdinBytes, '--filename with closed stdin')).toString('utf8')
  }
  const hunting = tool === 'mg-axi' && args.slice(0, 3).join(' ') === 'security hunting query', mgUpload = hunting || (tool === 'mg-axi' && ['mail rule create', 'mail rule update'].includes(args.slice(0, 3).join(' ')))
  const fileFlags = inputFileFlags(tool, original)
  let giteaFiles: Map<number, { name: string, value: string, inline: boolean }> | undefined
  if (tool === 'gitea-axi' && fileFlags.length) {
    const route = gitea.commands.find(r => r.command && r.command.split(' ').every((w, i) => args[i] === w))!, len = route.command.split(' ').length
    try {
      const flags: Record<string, string | undefined> = route.flags, shorts: Record<string, string | undefined> = route.shortFlags, rep: readonly string[] = route.repeatableFlags
      const parsed = parseArgs({ args: args.slice(len).map(a => { const m = /^--([^=]+)=(true|false)$/.exec(a); return m && flags[m[1]] === 'boolean' ? '--' + m[1] : a }), allowPositionals: true, strict: true, tokens: true, options: Object.fromEntries(Object.entries(flags).map(([n, t]) => { const s = Object.entries(shorts).find(([, v]) => v === n)?.[0]; return [n, { type: t === 'boolean' ? 'boolean' : 'string', multiple: rep.includes(n), ...(s ? { short: s } : {}) }] })) })
      giteaFiles = new Map(parsed.tokens.flatMap(t => t.kind === 'option' && fileFlags.includes(t.name) && !(parsed.values.help && !args.includes('--help=false')) ? [[len + t.index, { name: t.name, value: t.value!, inline: t.inlineValue === true }]] : []))
    } catch { throw new ArtiumError('INVALID_INPUT') }
  }
  const help = tool === 'ha-axi' ? hasHaHelpOption(args) : args.some(a => ['--help', '-h', '--version', '-v', '-V'].includes(a))
  if ((fileFlags.length || tool === 'az-axi') && !help) {
    for (let i = 0; i < args.length && args[i] !== '--'; i++) {
      const sel = giteaFiles?.get(i); if (giteaFiles && !sel) continue
      const flag = sel ? '--' + sel.name : args[i].split('=')[0]; if (!fileFlags.some(n => flag === `--${n}`)) continue
      const eq = sel ? (sel.inline ? 0 : -1) : args[i].indexOf('='); let path = sel?.value ?? (eq < 0 ? args[i + 1] : args[i].slice(eq + 1))
      if (eq < 0) i++; if (sel && !sel.inline) args[i - 1] = flag
      if (tool === 'awx-axi' && awx.adapterBoundary.structuredInputFlags.includes(flag.slice(2))) { if (!path?.startsWith('@')) continue; path = path.slice(1) }
      if (path === '-' && ((tool === 'gitea-axi' && ['--input', '--body-file', '--notes-file'].includes(flag)) || tool === 'tenable-axi' || tool === 'falcon-axi' || (tool === 'hybrid-axi' && flag === '--body-file') || (tool === 'awx-axi' && (flag === '--password-file' || (flag === '--inputs-file' && args[0] === 'credential'))))) {
        if (input.stdin !== undefined) throw new ArtiumError('INVALID_INPUT'); input.stdin = (await readBounded(process.stdin, inputLimits.stdinBytes, flag)).toString('utf8'); continue
      }
      if (!path || path === '-') throw new ArtiumError('UNSUPPORTED_INPUT', 'A file flag requires a local file path.')
      if (mgUpload && (path.split(/[\\/]/).includes('..') || input.files?.length)) throw new ArtiumError('INVALID_INPUT')
      const name = mgUpload ? (hunting ? 'query.kql' : 'rule.json') : basename(path)
      await stageFile(path, name, mgUpload ? 65536 : inputLimits.fileBytes); args[i] = eq < 0 ? name : `${flag}=${name}`
    }
    let lead = 0
    while (args[lead]?.startsWith('-')) {
      const tok = args[lead], name = tok.split('=')[0] === '-s' ? 'subscription' : tok.slice(2).split('=')[0]
      if (!az.adapterBoundary.globalFlags.some(f => f.name === name) || name === 'help') break
      lead++; if (!tok.includes('=') && (name !== 'full' || ['true', 'false'].includes(args[lead]))) lead++
    }
    const route = az.commands.find(r => ['rg query', 'logs query', 'api'].includes(r.handlerCommand) && r.command.split(' ').every((w, i) => args[lead + i] === w))
    let positional = false, explicitInput = false
    if (route) for (let i = lead + route.command.split(' ').length; i < args.length; i++) {
      const tok = args[i]
      if (tok === '--') { positional ||= i + 1 < args.length; break }
      if (!tok.startsWith('-') || tok === '-') { positional = true; continue }
      const raw = tok.slice(tok.startsWith('--') ? 2 : 1).split('=')[0], exp = tok.startsWith('--') ? raw : (route.shortFlags as Partial<Record<string, string>>)[raw] ?? raw, name = (route.flagAliases as Partial<Record<string, string>>)[exp] ?? exp
      if ((route.handlerCommand === 'api' ? ['body', 'body-file', 'data'] : ['graph-query', 'analytics-query']).includes(name)) explicitInput = true
      const kind = (route.flags as Partial<Record<string, string>>)[name]; if (tok.includes('=') || !kind) continue
      if (kind === 'boolean') { if (['true', 'false'].includes(args[i + 1])) i++ }
      else while (args[i + 1] !== undefined && (!args[i + 1].startsWith('-') || /^-\d/.test(args[i + 1]) || (az.adapterBoundary.inputFileFlags.includes(name) && input.files?.some(f => f.name === args[i + 1])))) { i++; if (!['list', 'literal-list'].includes(kind) || route.positionalInput) break }
    }
    if (tool === 'az-axi' && route && !input.files?.length && !explicitInput && (route.handlerCommand === 'api' || !positional) && !process.stdin.isTTY) {
      const stdin = await readBounded(process.stdin, inputLimits.stdinBytes, route.handlerCommand === 'api' ? '--data (supported body flag: --body)' : '--file'); if (stdin.length) input.stdin = stdin.toString('utf8')
    }
  }
  const req = parseRunRequest({ args, ...input }); validateFileInput(tool, req.args, req); return req
}
