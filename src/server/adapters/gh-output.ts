import { decode, encode } from '@toon-format/toon'
import inventory from '../../../tools/inventories/gh-axi.json' with { type: 'json' }
import { ArtiumError } from '../../shared/errors.js'
import { writeGrantsApply } from '../../shared/write-grants.js'
import { RunnerError, type RunnerResult } from '../runner/runner.js'
import type { PreparedCall } from './types.js'

const parseGhDoc = (out: string) => { const json = out.trimStart().startsWith('{'); return { json, doc: (json ? JSON.parse(out) : decode(out.split(/\nhelp\[\d+\]:/)[0])) as Record<string, unknown> } }
const localValRe = /^(?:--[a-z][a-z-]* (?:requires|is required|must|may only|does not|needs)\b|Choose (?:only one|either|exactly one)\b|Use only one\b|unknown flag\b|Unknown issue type\b|Issue types are not configured\b)/i
const authRe = /\b(?:HTTP (?:401|403)|Bad credentials \(HTTP 401\))/i, badCredRe = /\bBad credentials \(HTTP 401\)/i
const singleMut = new Set(['issue comment', 'pr comment', 'discussion comment', 'workflow run', 'workflow enable', 'workflow disable'])

function managedHelp(command: string): string {
  const routes = inventory.commands.filter(r => command === 'help' || r.command === command || r.command.startsWith(command + ' '))
  return encode({ commands: routes.map(r => {
    const pos = r.command === 'api' ? ' [GET] <relative-path>' : r.positionals === 'variadic' ? (r.effect === 'write' ? ' <argument> <argument> [<argument> ...]' : ' [<query> ...]') : ' [<argument>]'.repeat(Number(r.positionals))
    const flags = Object.entries(r.flags).map(([n, t]) => n === 'repo' ? (r.repository ? '-R OWNER/NAME' : '[-R OWNER/NAME]') : n.endsWith('owner') && r.effect === 'write' && r.command.startsWith('project ') ? `--${n} OWNER` : `[--${n}${t === 'value' ? ' <value>' : t === 'boolean-value' ? '[=true|false]' : ''}]`).join(' ')
    return `artium-axi gh-axi ${r.command}${pos} ${flags}`
  }), help: ['Artium supplies the managed GitHub host and credential. Use -R OWNER/NAME for repository commands. Writes require an administrator-enabled exact operation ' + writeGrantsApply + '. Preview without --confirm, then repeat the exact request with its returned --confirm value. API requests accept GET and relative paths only. Deletes, secret set, merge --admin, local git and downloads are refused. Only release upload reads client files. Only gist create/edit with --filename accepts stdin. Ask an Artium administrator to reconnect the GitHub credential or check its permissions.'] }) + '\n'
}

export function hostedGhOutput(invocation: PreparedCall['invocation'], result: RunnerResult): RunnerResult {
  if (!invocation) return result
  if (invocation.checkArgs && result.exitCode !== 0) {
    const out = result.stdout.trim() === '' ? result.stderr : result.stderr.trim() === '' ? result.stdout : '', sm = singleMut.has(invocation.command)
    let refusal = false
    if (!result.truncated.stdout && !result.truncated.stderr) {
      if (invocation.nativeGh) refusal = localValRe.test(out) || sm && authRe.test(out)
      else try { const { doc } = parseGhDoc(out); if (typeof doc.error === 'string' && Object.keys(doc).every(n => ['error', 'code', 'help'].includes(n))) refusal = doc.code === 'VALIDATION_ERROR' && localValRe.test(doc.error) || sm && (['AUTH_REQUIRED', 'FORBIDDEN'].includes(String(doc.code)) || authRe.test(doc.error)) } catch {}
    }
    if (!refusal) throw Object.assign(new RunnerError('UNKNOWN_OUTCOME'), { processStarted: true, durationMs: result.durationMs, outputBytes: result.outputBytes, truncated: result.truncated })
  }
  if (invocation.credentialAuth === 'device' && result.exitCode !== 0 && [result.stdout, result.stderr].some(out => {
    if (invocation.nativeGh && badCredRe.test(out)) return true
    try { const { doc } = parseGhDoc(out); return doc.code === 'AUTH_REQUIRED' || doc.code === 'UNKNOWN' && typeof doc.error === 'string' && badCredRe.test(doc.error) } catch { return false }
  })) throw new ArtiumError('CREDENTIAL_EXPIRED')
  if (invocation.help && result.exitCode === 0) return { ...result, stdout: managedHelp(invocation.command), stderr: '' }
  if (result.exitCode !== 0) {
    const diag = (out: string, trunc: boolean) => {
      if (trunc) return out
      try { const { json, doc } = parseGhDoc(out); if (typeof doc.error !== 'string' || !(['AUTH_REQUIRED', 'FORBIDDEN'].includes(String(doc.code)) || doc.code === 'UNKNOWN' && badCredRe.test(doc.error))) return out; const m = { ...doc, error: 'GitHub authentication or permission check failed.', help: ['Ask an Artium administrator to reconnect the GitHub credential and check its permissions.'] }; return (json ? JSON.stringify(m) : encode(m)) + '\n' } catch { return out }
    }
    return { ...result, stdout: diag(result.stdout, result.truncated.stdout), stderr: diag(result.stderr, result.truncated.stderr) }
  }
  if (!invocation.help && invocation.command === 'issue transfer') return { ...result, stdout: encode({ status: 'transferred', checkArgs: invocation.checkArgs }) + '\n', stderr: '' }
  if (invocation.nativeGh) return { ...result, stdout: encode(invocation.command === 'issue comment' ? { comment: { url: result.stdout.trim() } } : { operation: invocation.command, status: 'completed', output: result.stdout.trim() }) + '\n' }
  if (invocation.command !== 'run view' || !result.stdout.startsWith('run_log:')) return result
  if (result.truncated.stdout) throw new ArtiumError('INVALID_RESPONSE', 'The hosted run output was truncated.')
  const doc = decode(result.stdout.split(/\nhelp\[\d+\]:/)[0]) as { run_log?: Record<string, unknown>, help?: string[] }
  if (!doc.run_log?.truncated) return result
  delete doc.run_log.full_log; doc.help = ['Log output is truncated to its tail. The complete log is unavailable through Artium.']
  return { ...result, stdout: encode(doc) + '\n' }
}
