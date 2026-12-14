import { fstatSync, writeSync } from 'node:fs'
import { encode } from '@toon-format/toon'
import { createdDelegationSchema, reauthResponseSchema, toolSchema } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'
import { ssoReauth } from './device.js'
import { Client } from './http.js'
import { readPassword } from './password.js'
import { isUuid } from './session.js'
import type { ManagedSession } from './managed-session.js'

const CREATE_FLAGS = ['--label', '--tool', '--expires', '--write', '--reusable', '--command', '--exact', '--api-write', '--instance', '--token-fd', '--password-stdin', '--sso'], MULTI_FLAGS = ['--tool', '--command', '--exact', '--api-write', '--instance'], BOOL_FLAGS = ['--write', '--reusable', '--password-stdin', '--sso']

export async function tokenCommand(args: string[], output: (text: string) => void, managed?: ManagedSession) {
  const action = args[0]
  if (args.includes('--help')) { output('usage: artium-axi token create --label <label> --tool <tool> --expires <ISO-date> [--write] [--reusable] [--command <tool:command>] [--exact <tool:command>] [--api-write <tool:command>] [--instance <tool:name>] [--token-fd <fd>] [--password-stdin|--sso]\n       artium-axi token list\n       artium-axi token revoke <id>\nCommand picks are exact. Wildcards are not supported yet.\n--instance limits every selection for a tool to the named instances; without it a tool selection covers every instance you can use. API and native selections are broad and require an exact pick.\nAPI, raw, native and passthrough picks are read-only; --api-write selects one that may send writes and requires --write.\nRead-only blocks writes, but some reads send data externally or incur costs.\nSSH write access reaches every host and sudo grant available to the creator.\n'); return }
  if (managed) throw new ArtiumError('INVALID_INPUT', 'Token management is unavailable in managed mode.')
  if (action === 'list' && args.length === 1) { output(encode(await new Client().authenticated('/v1/account/tokens', 'GET')) + '\n'); return }
  if (action === 'revoke' && args.length === 2 && isUuid(args[1])) { await new Client().authenticated(`/v1/account/tokens/${args[1]}/revoke`, 'POST'); output('status: revoked\n'); return }
  if (action === 'list' || action === 'revoke') throw new ArtiumError('INVALID_INPUT', 'Invalid token command arguments.', action === 'list' ? 'Use artium-axi token list; valid flags: --help.' : 'Use artium-axi token revoke <id>; valid flags: --help.')
  if (action !== 'create') throw new ArtiumError('INVALID_INPUT', 'Invalid token command.', 'Use artium-axi token --help.')
  const flags = new Map<string, string[]>()
  for (let i = 1; i < args.length; i++) {
    const f = args[i]; if (!CREATE_FLAGS.includes(f)) throw new ArtiumError('INVALID_INPUT', f.startsWith('-') && !/artd_[A-Za-z0-9_-]{43}/.test(f) ? `Unknown flag ${f.split('=')[0]} for token create.` : 'Unexpected argument for token create.', `Valid flags: --help, ${CREATE_FLAGS.join(', ')}.`)
    const vals = flags.get(f) ?? []; if (vals.length && !MULTI_FLAGS.includes(f)) throw new ArtiumError('INVALID_INPUT')
    const val = BOOL_FLAGS.includes(f) ? 'true' : args[++i]; if (!val || val.startsWith('--')) throw new ArtiumError('INVALID_INPUT')
    if (['--exact', '--command', '--api-write'].includes(f) && val.includes('*')) throw new ArtiumError('INVALID_INPUT', 'Wildcards are not supported yet.', 'Select exact commands or use --tool for tool-wide access.')
    vals.push(val); flags.set(f, vals)
  }
  if (flags.has('--sso') && flags.has('--password-stdin')) throw new ArtiumError('INVALID_INPUT')
  const label = flags.get('--label')?.[0], expiresAt = Date.parse(flags.get('--expires')?.[0] ?? '')
  const readTool = (v: string) => { const t = toolSchema.safeParse(v); if (!t.success) throw new ArtiumError('INVALID_INPUT', 'Unknown tool.', 'Use artium-axi tools to list available tools.'); return t.data }
  const pick = (v: string) => { const s = v.indexOf(':'); if (s < 0) throw new ArtiumError('INVALID_INPUT'); return { tool: readTool(v.slice(0, s)), commands: [v.slice(s + 1)] } }
  if (flags.has('--api-write') && !flags.has('--write')) throw new ArtiumError('INVALID_INPUT', 'API write selections need a writable token.', 'Add --write.')
  const tools = (flags.get('--tool') ?? []).map(t => ({ tool: readTool(t) })), picks = [...[...(flags.get('--exact') ?? []), ...(flags.get('--command') ?? [])].map(pick), ...(flags.get('--api-write') ?? []).map(v => ({ ...pick(v), apiWrites: true as const }))], instances = new Map<string, string[]>()
  for (const v of flags.get('--instance') ?? []) { const s = v.indexOf(':'); if (s < 0) throw new ArtiumError('INVALID_INPUT', 'Invalid --instance value.', 'Use --instance <tool>:<name>.'); const t = readTool(v.slice(0, s)); instances.set(t, [...(instances.get(t) ?? []), v.slice(s + 1)]) }
  const selections = [...tools, ...picks].map(item => ({ ...item, ...(instances.has(item.tool) ? { instances: instances.get(item.tool) } : {}) }))
  if (!label || !Number.isFinite(expiresAt) || !selections.length || [...instances.keys()].some(t => !selections.some(i => i.tool === t))) throw new ArtiumError('INVALID_INPUT')
  const fdText = flags.get('--token-fd')?.[0], fd = fdText === undefined ? 1 : Number(fdText)
  if (!fdText && !process.stdout.isTTY) throw new ArtiumError('INVALID_INPUT', 'A private token destination is required.', 'Use --token-fd with an inherited pipe or socket.')
  if (fdText !== undefined) { if (!/^\d+$/.test(fdText) || fd < 3) throw new ArtiumError('INVALID_INPUT'); try { const st = fstatSync(fd); if (!st.isFIFO() && !st.isSocket()) throw new Error(); writeSync(fd, Buffer.alloc(0)) } catch { throw new ArtiumError('INVALID_INPUT', 'The token descriptor must be a writable pipe or socket.') } }
  if (picks.length) output('warning: Exact selections may be broad or issue credentials that outlive this token. Revoke issued credentials separately.\n')
  if (flags.has('--write') && [...tools, ...picks].some(i => i.tool === 'ssh-axi')) output('warning: SSH write access reaches every host and sudo grant available to the creator.\n')
  const client = new Client(), { accessToken } = await client.freshSession()
  const ticket = flags.has('--sso') ? await ssoReauth(client, accessToken, s => output(`status: approval-required\nopen: ${JSON.stringify(s.verificationUri)}\ncode: ${s.userCode}\n`)) : reauthResponseSchema.parse(await client.request('/v1/auth/reauth', 'POST', { password: await readPassword(flags.has('--password-stdin')) }, accessToken)).ticket
  const res = createdDelegationSchema.parse(await client.request('/v1/account/tokens', 'POST', { label, scope: { tools: selections }, readOnly: !flags.has('--write'), reusable: flags.has('--reusable'), expiresAt }, accessToken, false, { 'x-artium-reauth-ticket': ticket }))
  writeSync(fd, `${res.token}\n`); output(`status: created\nid: ${res.id}\nexpiresAt: ${new Date(res.expiresAt).toISOString()}\n`)
}
