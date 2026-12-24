import { chmodSync, copyFileSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, expect, test, vi } from 'vitest'
import { CredentialProfile } from '../../src/server/adapters/credential-profile.js'
import { createHybridAdapter } from '../../src/server/adapters/hybrid.js'
import { Audit, type AuditEvent } from '../../src/server/audit/audit.js'
import { loadToolSkill } from '../../src/server/tool-skills.js'
import { earlierRecording, parityHarness, previewField, record, type Observation, type ParityCase, type Step, type Vendor } from './harness.js'
import { earlierHiddenFields, hiddenFieldChunks, hiddenFieldCounts, hiddenFieldRuns, missingControls, newlyShown, recordHiddenFields } from './hidden-fields.js'

const recordPackage = process.env.ARTIUM_PARITY_RECORD_PACKAGE
const pkg = recordPackage ?? join(process.cwd(), 'tools/node_modules/@knowttl/hybrid-axi')
const packageVersion = () => (JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8')) as { version: string }).version
const inventory = JSON.parse(readFileSync(join(process.cwd(), 'tools/inventories/hybrid-axi.json'), 'utf8')) as { commands: { command: string }[], nativeWriteSettings: { supportedOperations: string[] } }
const operations = inventory.nativeWriteSettings.supportedOperations

const apiKey = 'CANARY-hybrid-key', job = 'synthetic-job', sha = 'a'.repeat(64), deniedSha = 'c'.repeat(64)
const hiddenChunks = hiddenFieldChunks('H', 1200)
const control = (i: number) => `shown-control-${i}`
const hiddenSha = (i: number) => String(i).padStart(64, 'd')
/** The generated chunk a request names, by a report, rule or query ID, a URL or a sample hash. */
const chunkOf = (text: string) => { const m = /hidden-(\d+)/.exec(text) ?? /d{50,}(\d+)/.exec(text); return m ? Number(m[1]) : -1 }

// Texts that hold secrets in the forms a vendor text can carry them, each beside words that stay visible.
const secretTexts = ['before token=CANARY-vendor-1 after', 'before password: CANARY-vendor-2 after', 'before Authorization: Bearer CANARY-vendor-3 after', 'before https://files.example.test/a?sig=CANARY-vendor-4&part=1 after',
  'before AccountKey=CANARY-vendor-5;EndpointSuffix=example.test after', 'before https://user:CANARY-vendor-6@example.test/a after', 'before -----BEGIN PRIVATE KEY-----\nCANARYvendor7\n-----END PRIVATE KEY----- after',
  'before {"api_key":"CANARY-vendor-8"} after', 'before api-key: CANARY-vendor-9 after', 'before eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUlkifQ.CANARYvendor10signature after', 'before session=CANARY-vendor-11 after', 'before secret CANARY-vendor-12 after', 'ordinary words only']
// The API key as a vendor may echo it. Each answers on its own, because Artium refuses a whole output that holds one.
const echoes: Record<string, string> = { plain: apiKey, base64: Buffer.from(apiKey).toString('base64'), 'base64 with a name': Buffer.from(`user:${apiKey}`).toString('base64'), hex: Buffer.from(apiKey).toString('hex'),
  percent: [...apiKey].map(c => `%${c.charCodeAt(0).toString(16)}`).join(''), upper: apiKey.toUpperCase(), split: `${apiKey.slice(0, 9)} ${apiKey.slice(9)}` }
const summary = { job_id: job, state: 'SUCCESS', verdict: 'malicious', threat_score: 42, sha256: sha, user: 'CANARY-vendor-user', api_key: 'CANARY-vendor-key', access_token: 'CANARY-vendor-access', webhook_url: 'https://hooks.example.test/CANARY-vendor-hook',
  key: 'CANARY-vendor-bare-key', signature: 'CANARY-vendor-signature', tags: ['one', 'two'], nested: { password: 'CANARY-vendor-nested', family: 'synthetic' }, 'token=CANARY-vendor-name': 'named', texts: secretTexts }
// Fields and public key texts that only a raw read of 0.2 hides.
const block = (name: string) => `before -----BEGIN ${name}-----\nc3ludGhldGlj\n-----END ${name}----- after`
const publicTexts = { note: block('CERTIFICATE'), public_key: block('PGP PUBLIC KEY BLOCK') }
const certificates = { job_id: job, state: 'SUCCESS', verdict: 'malicious', threat_score: 42, ...publicTexts, certificate: 'synthetic certificate', tokens_found: ['one', 'two'], client_id: 'synthetic-client', access_token: 'CANARY-vendor-access' }
const long = { ...summary, verdict: `${'word '.repeat(150)}token=CANARY-vendor-long-${'x'.repeat(400)} ${'tail '.repeat(100)}` }
const amount = { quota: { hour: 5, day: 200 }, used: { hour: 1, day: 2 }, available: { hour: 4, day: 198 }, quota_reached: false }
const quota = { apikey: amount, quota_reached: false, user: 'CANARY-vendor-user', note: 'before token=CANARY-vendor-quota after' }
const sample = { sha256: sha, verdict: 'malicious', threat_score: 42, job_id: job, submit_name: 'synthetic.exe', score: 9, api_key: 'CANARY-vendor-key', note: secretTexts[0] }
const rule = { id: 'synthetic-rule', identifier: 'Synthetic rule', active: false, rule: 'rule a { condition: false }', threat_categories: ['trojan'], password: 'CANARY-vendor-rule', note: secretTexts[1] }
const scan = { id: 'synthetic-scan', finished: true, sha256: sha, scanners: [{ name: 'synthetic', status: 'clean' }], token: 'CANARY-vendor-scan', note: secretTexts[2] }
const submission = { job_id: job, submission_id: 'synthetic-submission', environment_id: 160, sha256: sha, token: 'CANARY-vendor-submission' }
const dump = { filename: 'synthetic.mdmp', address: '0x1', flags: 'rw', file_process_pid: 4 }

/** Every read by its path below the API root. `more` holds the fields of a generated chunk when the request names one. */
const reads: [RegExp, (id: string, more: Record<string, unknown>) => unknown][] = [
  [/^\/key\/current$/, () => ({ auth_level_name: 'default', key: 'CANARY-vendor-own', api_key: apiKey, user: { email: 'CANARY-vendor-user' } })],
  [/^\/key\/submission-quota$/, (_id, more) => ({ detonation: { ...quota, ...more }, quick_scan: quota, api_key: 'CANARY-vendor-key' })],
  [/^\/report\/([^/]+)\/summary$/, (id, more) => id === 'synthetic-certificates' ? certificates : id.startsWith('echo-') ? { ...summary, verdict: `before ${echoes[id.slice(5).replaceAll('_', ' ')]} after` } : { ...id === 'synthetic-long' ? long : summary, ...more }],
  [/^\/report\/([^/]+)\/state$/, () => ({ state: 'SUCCESS', error: null, note: secretTexts[0] })],
  [/^\/report\/[^/]+\/children$/, () => ['synthetic-child', 'before token=CANARY-vendor-child after']],
  [/^\/report\/[^/]+\/memory-dumps-list$/, (_id, more) => [{ ...dump, ...more }]],
  [/^\/report\/[^/]+\/memory-dump\/(?:extracted-strings|hex-dump)$/, () => ({ data: secretTexts })],
  [/^\/report\/[^/]+\/screenshots$/, () => [{ name: 'synthetic.png', date: '2026-01-01', image: Buffer.from('synthetic image').toString('base64') }]],
  [/^\/overview\/[^/]+$/, (_id, more) => ({ ...sample, reports: [job], ...more })], [/^\/sample\/[^/]+\/overview$/, (_id, more) => ({ ...sample, report_ids: { sandbox_job_ids: [job] }, ...more })],
  [/^\/search\/hash$/, (_id, more) => ({ sha256s: [sha], reports: [{ id: job, verdict: 'malicious' }], api_key: 'CANARY-vendor-key', ...more })],
  [/^\/search\/query\/[^/]+\/results$/, (_id, more) => [{ id: 'synthetic-query', query_status: 'finished', number_of_results: 1, number_of_pages: 1, results: [{ ...sample, ...more }] }]],
  [/^\/feed\/latest$/, () => ({ count: 1, status: 'ok', data: [sample] })], [/^\/feed\/detonation$/, () => [{ report_id: job, sha256: sha, verdict: 5, verdict_human: 'malicious', api_key: 'CANARY-vendor-key' }]],
  [/^\/feed\/quick-scan$/, () => [{ quick_scan_id: 'synthetic-scan', sha256: sha, verdict: 5, verdict_human: 'malicious' }]],
  [/^\/abuse-reports\/feed$/, () => ({ number_of_results: 2, number_of_pages: 2, link_to_next_page: null, results: [{ sha256: sha, deleted_at: null }] })],
  [/^\/system\/version$/, () => ({ sandbox: '1', api: '2', token: 'CANARY-vendor-version' })], [/^\/system\/environments$/, () => [{ environment_id: 160, description: 'Synthetic', architecture: 'x64', analysis_mode: 'full' }]],
  [/^\/system\/action-scripts$/, () => [{ name: 'default', description: 'Synthetic' }]], [/^\/system\/stats$/, () => ({ total_submissions: 1, total_samples: 1 })],
  [/^\/system\/configuration$/, () => ({ submit_allow_offline: true, submit_allow_tor: false, enable_quick_scan: true, smtp_password: 'CANARY-vendor-smtp' })],
  [/^\/system\/(?:queue-size|total-submissions)$/, () => ({ value: 3 })],
  [/^\/quick-scan\/state$/, () => [{ name: 'all', available: true, description: 'Synthetic', supported_types: ['file'] }]], [/^\/quick-scan\/[^/]+$/, (_id, more) => ({ ...scan, ...more })],
  [/^\/hunting\/yara-rules$/, () => [rule]], [/^\/hunting\/yara-rules\/([^/]+)$/, (id, more) => ({ ...rule, ...more, id })],
  [/^\/hunting\/matches\/recent$/, (_id, more) => [{ id: 'synthetic-match', rule_id: 'synthetic-rule', sample_sha256: sha, match_date: '2026-01-01T00:00:00Z', token: 'CANARY-vendor-match', ...more }]],
]
// How often each rule was read, so a rule can change or fail between a preview and its write.
const ruleReads = new Map<string, number>()
const vendor: Vendor = (request, res) => {
  // The multipart boundary is random, so the recorded request names it instead.
  request.body = request.body.replace(/----formdata-undici-\d+/g, '<boundary>')
  const url = new URL(request.path, 'https://vendor.invalid'), p = url.pathname.replace(/^\/api\/(?:v2|labs)/, ''), { method } = request, text = `${request.path}\n${request.body}`
  const json = (status: number, body: unknown) => { res.statusCode = status; res.end(status === 204 ? undefined : JSON.stringify(body)) }
  const chunk = chunkOf(text), more = chunk < 0 ? {} : { ...hiddenChunks[chunk]!.body, control: control(chunk) }
  // A write asks for its answer in its own target, so the read that a preview makes still succeeds.
  const asked = (method === 'GET' ? /read-status-(\d{3})/ : /(?<!read-)status-(\d{3})/).exec(text)
  if (asked) return json(Number(asked[1]), { message: chunk < 0 ? `Vendor text for ${asked[1]} with token=CANARY-vendor-error` : `${control(chunk)} ${String(hiddenChunks[chunk]!.body.summary)}`, validation_errors: [{ field: 'synthetic', password: 'CANARY-vendor-validation' }], ...more })
  if (method !== 'GET' && text.includes('synthetic-drop')) { res.socket?.destroy(); return }
  if (/^\/(?:overview\/[^/]+\/sample|report\/[^/]+\/(?:sample|dropped-files-v2|file\/memory))$/.test(p)) {
    if (p.includes(deniedSha)) return json(403, { message: 'Vendor text for a denied download' })
    res.setHeader('content-type', 'application/octet-stream'); res.end(Buffer.alloc(257, 0xa5)); return
  }
  // A refusal that repeats the key in base64. The rule of that name still reads, so its update has a preview.
  if (text.includes('conflict-key') && (method !== 'GET' || p.startsWith('/report/'))) return json(409, { message: `before ${echoes.base64} after` })
  if (method === 'GET') {
    const seen = (ruleReads.get(p) ?? 0) + 1; ruleReads.set(p, seen)
    if (p.endsWith('/changing-rule')) return json(200, { ...rule, id: 'changing-rule', active: seen > 2 })
    if (p.endsWith('/gaining-rule')) { const { password, ...shown } = rule; return json(200, { ...shown, id: 'gaining-rule', ...seen > 2 ? { password } : {} }) }
    if (p.endsWith('/losing-rule')) return json(200, { ...rule, id: 'losing-rule', nested: [{ family: 'synthetic', ...seen > 2 ? {} : { token: 'CANARY-vendor-nested' } }] })
    if (p.endsWith('/failing-rule') && seen > 2) return json(400, { message: 'Vendor text for a failed read' })
    for (const [path, body] of reads) { const m = path.exec(p); if (m) return json(200, body(m[1] ?? '', more)) }
    return json(404, { message: 'Vendor text for an unknown path' })
  }
  if (method === 'DELETE' && p.startsWith('/hunting/yara-rules/')) return json(204, undefined)
  if (p.endsWith('/echo-key')) return json(200, { ...rule, id: 'echo-key', note: `before ${echoes.base64} after` })
  if (p.startsWith('/hunting/yara-rules')) return json(200, { ...rule, ...more, id: p.split('/')[3] ?? 'synthetic-rule' })
  if (p === '/search/hashes') return json(200, [sample])
  if (p === '/search/terms') return json(200, { count: 1, search_terms: [{ id: 'filename', value: 'synthetic' }], result: [{ ...sample, ...more }] })
  if (p === '/search/query/run') return json(200, [{ id: 'synthetic-query', query_status: 'finished', number_of_results: 1, number_of_pages: 1, results: [sample] }])
  if (/^\/quick-scan\/(?:file|url)$/.test(p)) return json(200, { ...scan, ...more })
  json(200, { ...submission, ...more })
}

const writes = (ops: string[], allowWrites = true) => ({ writes: { allowWrites, operations: ops } })
const all = { settings: writes(operations) }
const upload = { 'sample.bin': 'Synthetic inert sample' }, ruleFile = { 'rule.json': JSON.stringify({ identifier: 'Synthetic rule', threat_categories: ['trojan'], rule: 'rule a { condition: false }' }) }
const submitUrl = (target = 'synthetic') => ['submit', 'url', '--url', `https://example.com/${target}`, '--environment-id', '160']
/** Every named write by its operation. */
const namedWrites: Record<string, Pick<Step, 'files'> & { args: string[] }> = {
  submitUrl: { args: submitUrl() }, submitFile: { args: ['submit', 'file', '--file', 'sample.bin', '--environment-id', '160', '--comment', 'synthetic note', '--document-password', 'CANARY-caller-password'], files: upload },
  submitDroppedFile: { args: ['submit', 'dropped-file', '--id', job, '--file-hash', sha] }, convertQuickScan: { args: ['quick-scan', 'submit', 'synthetic-scan', '--environment-id', '160'] },
  yaraCreate: { args: ['hunting', 'yara', 'create', '--body-file', 'rule.json'], files: ruleFile }, yaraUpdate: { args: ['hunting', 'yara', 'update', 'synthetic-rule', '--body-file', 'rule.json'], files: ruleFile },
  yaraDelete: { args: ['hunting', 'yara', 'delete', 'synthetic-rule'] }, huntingMatches: { args: ['hunting', 'matches', '--items-count', '5'] },
}
/** A preview and the write it confirms. */
const confirmed = ({ args, files }: { args: string[], files?: Step['files'] }): Step[] => [{ args, files }, { args: stdout => [...args, '--execute', '--confirm', previewField(stdout, 'confirm')], files }]
const unconfirmed = ({ args, files }: { args: string[], files?: Step['files'] }): Step => ({ args: [...args, '--execute', '--confirm', 'synthetic'], files })
const deleteRule = (id: string) => ({ args: ['hunting', 'yara', 'delete', id] })
const quickScans: Step[] = [{ args: ['quick-scan', 'file', '--file', 'sample.bin', '--scan-type', 'all', '--comment', 'synthetic note'], files: upload }, { args: ['quick-scan', 'url', '--url', 'https://example.com/synthetic?token=CANARY-caller-token', '--scan-type', 'all'] }]
// The tool saves only into a directory without symbolic links, so the archives go to a private one outside the call directory.
const saved = realpathSync(mkdtempSync(join(tmpdir(), 'artium-hybrid-parity-')))
const out = join(saved, 'archive.bin'), outFor = (operation: string) => join(saved, `${operation}.bin`)
const downloads: Record<string, { args: string[], selector: string }> = { 'hash-download-bin': { args: ['hash', 'file', sha, '--output', outFor('hash-download-bin')], selector: sha },
  ...Object.fromEntries(['bin', 'dropped-files', 'memory'].map(type => [`report-download-${type}`, { args: ['report', 'file', job, '--type', type, '--output', outFor(`report-download-${type}`)], selector: job }])) }
const download = (operation: string, selector = downloads[operation]!.selector, args = downloads[operation]!.args): Step[] => confirmed({ args }).map(s => ({ ...s, artifact: { operation, selector } }))
const quotaRead: Step = { args: ['quota'] }, getSummary: Step = { args: ['api', 'get', `report/${job}/summary`] }
const every = { get: ['**'], write: ['POST **', 'PATCH **', 'PUT **', 'DELETE **'] }

// Raw reads 0.1 admitted, refused as unreviewed, or refused as malformed. Each is typed with and without a leading slash or suffix somewhere below.
const rawReads = [`report/${job}/summary`, `/report/${job}/summary`, `report/${sha}:160/state`, `report/${job}/children`, `report/${job}/memory-dump/extracted-strings?filename=synthetic`, `overview/${sha}`, `search/hash?hash=${sha}`, 'search/query/synthetic-query/results',
  'key/current', 'key/submission-quota', 'feed/detonation', 'abuse-reports/feed?page=2', 'system/version',
  'hunting/yara-rules', 'hunting/yara-rules/synthetic-rule', 'hunting/matches', 'quick-scan/synthetic-scan', 'quick-scan/state', `overview/${sha}/summary`, `overview/${sha}/refresh`, `overview/${sha}/sample`, `report/${job}/sample`, `report/${job}/file/pdf`, `report/${job}/dropped-files-v2`, 'unknown/path',
  `report/${job}/summary/`, `report/${job}/summary?x=1`, `REPORT/${job}/summary`, `report/${job}/summary.json`, `report/${job}/summary;x`, `report//${job}/summary`, `report/${job}/%73ummary`, `../v2/report/${job}/summary`, 'report/bad!id/summary', 'abuse-reports/feed?page=1&page=2', 'https://other.example.test/report', '?x=1']
const rawWrites = ['search/terms', '/search/terms', 'search/terms/', 'search/terms;x=1', 'search//terms', 'search/../key/current', 'search/%2e%2e/terms', 'SEARCH/Terms', 'search/terms?x=1', 'unknown/path.json', 'submit/url#x', '?x=1', 'a b']
const post = (path: string, ...rest: string[]): Step => ({ args: ['api', 'post', path, ...rest] })
const statuses = [401, 403, 404, 409, 500, 503]

// Stored keys the form accepts, and keys and settings it refuses.
const oddKeys = ['k', 'a"b', 'a\\b', "a'b", 'a&b', '$HOME', '{}', 'a%2Fb', 'null', '__proto__', '\u00fcnicode-\u00e9', '\u043a\u043b\u044e\u0447', 'x'.repeat(300)], refusedKeys = ['', 'a b', 'a=b', 'a;b', 'a,b', 'a\u0001b', ' a', 'a\n']
const oddWrites = [writes(['submitUrl', 'submitUrl']), writes(['unknown-operation', 'submitUrl']), writes(['api-write', 'submitUrl']), writes([]), { ...writes(['submitUrl']), origin: 'https://hybrid-analysis.com' }]
const refusedFields: Record<string, unknown>[] = [{ writes: {} }, { writes: { allowWrites: true } }, { writes: { operations: ['submitUrl'] } }, { writes: null }, writes(['bad operation!']), { writes: { allowWrites: 'true', operations: ['submitUrl'] } }, { writes: { ...writes([]).writes, extra: 1 } },
  { showSecrets: true }, { showSecrets: false }, { allowDownloads: true }, { allowDownloads: false }, { origin: 'https://other.example.test' }, { extra: 1 }]
const helpArgs = [[], ...inventory.commands.map(c => c.command.split(' '))]

const cases: ParityCase[] = [
  { name: 'reads with writes off', access: { settings: {} }, steps: [[], ['--version'], ['home', '--offline'], ['quota'], ['auth', 'status'], ['doctor'], ['hash', 'show', sha], ['hash', 'show', sha, '--labs', '--full'], ['hash', 'search', '--hash', sha],
    ['report', 'show', job], ['report', 'show', job, '--full'], ['report', 'show', job, '--fields', 'job_id,api_key,webhook_url,key'], ['report', 'show', 'synthetic-long'], ['report', 'state', job, '--full'], ['report', 'children', job], ['report', 'memory', 'list', job], ['report', 'memory', 'strings', job, '--filename', 'synthetic.mdmp'],
    ['report', 'memory', 'hex', job, '--filename', 'synthetic.mdmp', '--limit', '1'], ['report', 'screenshots', job], ['report', 'batch', job, 'synthetic-long', '--limit', '1'], ['report', 'wait', job, '--timeout', '2'], ['search', 'terms', '--filename', 'synthetic'], ['search', 'run', '--query', 'synthetic'], ['search', 'results', 'synthetic-query', '--full'],
    ['feed', 'latest'], ['feed', 'detonation', '--full'], ['feed', 'quick-scan'], ['feed', 'abuse'], ['hunting', 'yara', 'list', '--full'], ['hunting', 'yara', 'show', 'synthetic-rule', '--full'], ['quick-scan', 'show', 'synthetic-scan', '--full'], ['quick-scan', 'scanners'], ['quick-scan', 'wait', 'synthetic-scan', '--timeout', '2'],
    ...['version', 'environments', 'action-scripts', 'stats', 'configuration', 'queue-size', 'total-submissions'].map(name => ['system', name, '--full'])].map(args => ({ args })) },
  { name: 'read with an uploaded hash list', access: { settings: {} }, steps: [{ args: ['hash', 'search', '--hashes-file', 'hashes.txt'], files: { 'hashes.txt': `${sha}\n` } }] },
  { name: 'refused reads', access: { settings: {} }, steps: [400, 401, 403, 404, 410].map(status => ({ args: ['report', 'show', `read-status-${status}`] })) },
  { name: 'API key in an answer', access: { settings: {} }, steps: [...Object.keys(echoes).map(name => `echo-${name.replaceAll(' ', '_')}`), 'conflict-key'].map(id => ({ args: ['report', 'show', id] })) },
  { name: 'quick scans with writes off', access: { settings: {} }, steps: quickScans },
  { name: 'quick scans on a read-only credential for a role without writes', access: { settings: {}, readOnlyCredential: true, roleWrites: false }, steps: quickScans },
  ...operations.filter(o => namedWrites[o]).map((o): ParityCase => ({ name: `${o} listed alone`, access: { settings: writes([o]) }, steps: confirmed(namedWrites[o]!) })),
  { name: 'unlisted writes are refused', access: { settings: writes(['submitUrl']) }, steps: Object.entries(namedWrites).filter(([o]) => o !== 'submitUrl').flatMap(([, w]) => [w, unconfirmed(w)]) },
  { name: 'write settings only in the tool settings', access: { settings: writes(['submitUrl']) }, steps: confirmed(namedWrites.submitUrl!) },
  { name: 'write settings only in the credential', access: { settings: {}, credential: writes(['submitUrl']) }, steps: [namedWrites.submitUrl!, unconfirmed(namedWrites.submitUrl!)] },
  { name: 'write listed in the settings but not in the credential', access: { settings: writes(['submitUrl', 'yaraDelete']), credential: writes(['submitUrl']) }, steps: [...confirmed(namedWrites.submitUrl!), namedWrites.yaraDelete!, unconfirmed(namedWrites.yaraDelete!)] },
  { name: 'writes off in the credential', access: { settings: writes(['submitUrl']), credential: writes(['submitUrl'], false) }, steps: [namedWrites.submitUrl!, unconfirmed(namedWrites.submitUrl!)] },
  { name: 'writes off in the settings', access: { settings: writes(['submitUrl'], false), credential: writes(['submitUrl']) }, steps: [namedWrites.submitUrl!, unconfirmed(namedWrites.submitUrl!)] },
  { name: 'no write settings anywhere', access: { settings: {} }, steps: Object.values(namedWrites).flatMap(w => [w, unconfirmed(w)]) },
  { name: 'partial write settings', access: { settings: { writes: { allowWrites: true } } }, steps: [quotaRead, namedWrites.submitUrl!, unconfirmed(namedWrites.submitUrl!)] },
  { name: 'empty write settings', access: { settings: { writes: {} } }, steps: [quotaRead, namedWrites.submitUrl!] },
  { name: 'writes on a read-only credential', access: { ...all, readOnlyCredential: true }, steps: [quotaRead, ...Object.values(namedWrites).flatMap(w => [w, unconfirmed(w)])] },
  { name: 'writes for a role without writes', access: { ...all, roleWrites: false }, steps: [quotaRead, ...Object.values(namedWrites).flatMap(w => confirmed(w))] },
  { name: 'wrong or missing confirmation', access: all, steps: [unconfirmed(namedWrites.submitUrl!), { args: [...submitUrl(), '--execute'] }, { args: [...submitUrl(), '--dry-run'] }, { args: [...submitUrl(), '--execute', '--dry-run'] }] },
  { name: 'vendor refuses or fails a sent write', access: all, steps: [...statuses, 400, 422].flatMap(s => confirmed({ args: submitUrl(`status-${s}`) })) },
  { name: 'connection lost during a sent write', access: all, steps: confirmed({ args: submitUrl('synthetic-drop') }) },
  { name: 'rule changed or unreadable before its write', access: all, steps: [...confirmed(deleteRule('changing-rule')), ...confirmed(deleteRule('failing-rule'))] },
  { name: 'hidden field added to a rule before its deletion', access: all, steps: confirmed(deleteRule('gaining-rule')) },
  { name: 'nested hidden field removed from a rule before its deletion', access: all, steps: confirmed(deleteRule('losing-rule')) },
  { name: 'tool-run downloads are refused', access: all, steps: Object.values(downloads).map(d => ({ args: d.args })) },
  ...Object.keys(downloads).map((o): ParityCase => ({ name: `managed ${o} with the operation selected`, access: { settings: writes([o]) }, steps: download(o) })),
  { name: 'managed download without the operation selected', access: { settings: writes(['submitUrl', 'report-download-bin']) }, steps: download('hash-download-bin').slice(0, 1) },
  { name: 'managed download with writes off', access: { settings: writes(['hash-download-bin'], false) }, steps: download('hash-download-bin').slice(0, 1) },
  { name: 'managed download with no write settings', access: { settings: {} }, steps: download('hash-download-bin').slice(0, 1) },
  { name: 'managed download the vendor denies', access: { settings: writes(['hash-download-bin']) }, steps: download('hash-download-bin', deniedSha, ['hash', 'file', deniedSha, '--output', out]) },
  { name: 'raw API off', access: { settings: {}, rawApi: 'off' }, steps: [getSummary, post('search/terms')] },
  { name: 'raw reads', access: { settings: {}, rawApi: 'read', rawRoutes: every }, steps: [...rawReads.map(path => ({ args: ['api', 'get', path] })), ...[`sample/${sha}/overview`, 'hunting/yara-rules', `report/${job}/summary`].map(path => ({ args: ['api', 'get', path, '--labs'] })),
    { args: ['api', 'get', `report/${job}/summary`, '--full'] }, { args: ['api', 'get', `report/${job}/summary`, '--fields', 'job_id,webhook_url,key'] }, { args: ['api', 'get', 'feed/detonation', '--limit', '1'] }, { args: ['api', 'get', `overview/${sha}`, '--limit', '1', '--full'] }, { args: ['api', 'get', 'report/read-status-403/summary'] },
    { args: ['api', 'get', 'report/synthetic-certificates/summary', '--full'] }, { args: ['report', 'show', 'synthetic-certificates', '--full'] }, post('search/terms')] },
  { name: 'raw reads for a role without the raw grant', access: { settings: {}, rawApi: 'read-writes', roleRawApi: false }, steps: [getSummary, post('search/terms')] },
  { name: 'raw writes without write settings', access: { settings: {}, rawApi: 'read-writes' }, steps: [...rawWrites.map(path => post(path)), ...['put', 'patch', 'delete'].map(verb => ({ args: ['api', verb, 'hunting/yara-rules/synthetic-rule', '--labs'] })),
    post('hunting/yara-rules', '--labs', '--body', '{"identifier":"x","password":"CANARY-caller-body"}'), post('search/terms', '--form', '{"filename":"x","ids":["1","2"],"n":1.5}'), post('search/terms', '--body', '{'), post('search/terms', '--body', '{}', '--form', '{}'), post('search/terms', '--form', '[1]'), getSummary] },
  { name: 'raw writes with writes off', access: { settings: writes(['submitUrl'], false), rawApi: 'read-writes' }, steps: [post('search/terms')] },
  { name: 'raw writes outside the write list', access: { settings: writes(['submitUrl']), rawApi: 'read-writes' }, steps: [post('search/terms')] },
  { name: 'raw writes on a read-only credential', access: { settings: {}, rawApi: 'read-writes', readOnlyCredential: true }, steps: [getSummary, post('search/terms')] },
  { name: 'raw writes for a role without writes', access: { settings: {}, rawApi: 'read-writes', roleWrites: false }, steps: [getSummary, post('search/terms')] },
  { name: 'raw writes outside the routes', access: { settings: {}, rawApi: 'read-writes', rawRoutes: { get: [], write: ['POST api/v2/search/terms'] } }, steps: [post('search/terms'), post('search/terms/'), post('submit/url')] },
  // Without a route list Artium leaves a malformed path to the tool.
  { name: 'raw calls without a route list', access: { settings: {}, rawApi: 'read-writes', rawRoutes: { get: [], write: [] } }, steps: [...rawReads.map(path => ({ args: ['api', 'get', path] })), ...rawWrites.map(path => post(path))] },
  { name: 'API key in base64 in the answer to a write', access: { ...all, rawApi: 'read-writes' }, steps: ['echo-key', 'conflict-key'].flatMap(id => [...confirmed({ args: ['hunting', 'yara', 'update', id, '--body-file', 'rule.json', '--full'], files: ruleFile }), post(id)]) },
  { name: 'vendor refuses or fails a raw write', access: { settings: {}, rawApi: 'read-writes' }, steps: [...statuses, 400].map(s => post(`status-${s}`)) },
  { name: 'connection lost during a raw write', access: { settings: {}, rawApi: 'read-writes' }, steps: [post('synthetic-drop')] },
  ...oddKeys.map((key): ParityCase => ({ name: `stored key ${JSON.stringify(key.slice(0, 20))}`, access: { settings: {}, credential: { apiKey: key } }, steps: [quotaRead, { args: ['report', 'show', job, '--full'] }] })),
  ...refusedKeys.map((key): ParityCase => ({ name: `refused key ${JSON.stringify(key)}`, access: { settings: {}, credential: { apiKey: key } }, steps: [quotaRead] })),
  ...oddWrites.map((fields): ParityCase => ({ name: `stored settings ${JSON.stringify(fields)}`, access: { settings: { writes: fields.writes }, credential: fields }, steps: [quotaRead, ...confirmed(namedWrites.submitUrl!)] })),
  ...refusedFields.map((fields): ParityCase => ({ name: `refused settings ${JSON.stringify(fields)}`, access: { settings: {}, credential: fields }, steps: [quotaRead, unconfirmed(namedWrites.submitUrl!)] })),
  { name: 'blocked flags and commands', access: all, steps: [['quota', '--profile', 'other'], ['quota', '--config', '/tmp/other.json'], ['report', 'show', job, '--origin', 'https://other.example.test'], ['profile', 'list'], ['config', 'path'], ['setup'], ['setup', 'hooks'], ['report', 'file', job, '--type', 'json', '--output', out],
    ['report', 'show', job, '--show-secrets'], ['submit', 'url', '--url', 'https://example.com/x', '--environment-id', '160', '--allow-community-access', 'true'], ['unknown']].map(args => ({ args })) },
  { name: 'agent-visible help', access: { settings: {}, rawApi: 'read-writes' }, steps: helpArgs.map(args => ({ args: [...args, '--help'] })) },
]

type Ran = Extract<Observation, { outcome: 'ran' }>
/** Replaces text in the recorded output of the named steps, and fails when a step no longer holds that text. */
const replaced = (steps: Record<number, [from: string, to: string][]>) => (recorded: Observation[]): Observation[] => recorded.map((o, i) => {
  if (!steps[i]) return o
  return { ...o as Ran, stdout: steps[i].reduce((text, [from, to]) => { expect(text).toContain(from); return text.replace(from, to) }, (o as Ran).stdout) }
})
// 0.2 answers a write the vendor refused or failed with a fixed sentence. The status, the exit code, the request and, for 401 and 403, the code stay the same.
const refused = 'The write was refused and nothing changed'
const unknown = (status: number): [string, string][] => [['  code: UPSTREAM_ERROR\n', '  code: OUTCOME_UNKNOWN\n'], [`  message: Vendor text for ${status} with token=CANARY-vendor-error\n`, '  message: Operation may have succeeded; never replay this intent\n'],
  ['  validation_errors[1]{field,password}:\n    synthetic,***redacted***\n', '']]
const failedWrites: Record<number, [string, string][]> = { 401: [['API authentication failed', refused]], 403: [['API operation denied for this key', refused]], 500: unknown(500), 503: unknown(503) }
const failedWriteSteps = (at: (index: number) => number) => replaced(Object.fromEntries(statuses.flatMap((status, i) => failedWrites[status] ? [[at(i), failedWrites[status]]] : [])))
const inspectRule = 'help[1]: Inspect the rule with hybrid-axi hunting yara show <id> before a new intent; never replay an ambiguous write.\n'
/** The vendor's 409 that repeats the key in base64, as 0.2 prints it. */
const conflict = (operation: string, end = 'help: []\n') => `error:\n  code: UPSTREAM_ERROR\n  message: before ***redacted***= after\n  operation: ${operation}\n  status: 409\n  rateLimits:\n${end}`
// 0.2 adds to the refusal of a changed rule that nothing was sent.
const unsent: [string, string] = ['Target changed after preview; review it again', 'Target changed after preview; review it again. The write was not sent']
const refusedDeletion = (recorded: Observation[]) => {
  expect(recorded[1]!.requests.map(request => request.method)).toEqual(['GET', 'GET'])
  expect((recorded[1] as Ran).stdout).toContain('  code: PREVIEW_CHANGED\n')
  return replaced({ 1: [unsent] })(recorded)
}
const hook: [string, string] = ['webhook_url: "https://hooks.example.test/CANARY-vendor-hook"', 'webhook_url: ***redacted***']

/** Each place where the re-pinned output may differ from the recorded output. None changes an access decision or a vendor request. */
const expectedDifferences: Record<string, (recorded: Observation[]) => Observation[]> = {
  // The version command names the pinned release.
  'reads with writes off': recorded => replaced({ 1: [[earlierRecording('hybrid-axi')!.recording.version, packageVersion()]] })(recorded),
  'API key in an answer': recorded => {
    // Artium refused the whole output for the key in base64. 0.2 hides it itself, so the rest of the answer prints.
    const last = recorded.length - 1
    for (const i of [1, last]) expect(recorded[i]).toMatchObject({ outcome: 'refused', code: 'SECRET_IN_OUTPUT' })
    const answer = (verdict: string) => `result:\n  job_id: ${job}\n  state: SUCCESS\n  verdict: before ${verdict} after\n  threat_score: 42\n`
    const shown = replaced({ 2: [[echoes['base64 with a name']!, 'dXNlcjp***redacted***Q==']] })(recorded)
    return shown.map((o, i) => i === 1 ? { ...shown[2] as Ran, requests: o.requests, stdout: answer('***redacted***=') } : i === last ? { ...shown[2] as Ran, exitCode: 1, requests: o.requests, stdout: conflict('report show') } : o)
  },
  // The same for a write that was sent. Artium ended the named call with SECRET_IN_OUTPUT and the raw one with UNKNOWN_OUTCOME, although the vendor had made the change.
  'API key in base64 in the answer to a write': recorded => {
    const changed = (indent: string) => ['id: echo-key', 'identifier: Synthetic rule', 'active: false', 'rule: "rule a { condition: false }"', 'threat_categories[1]: trojan', 'password: ***redacted***', 'note: before ***redacted***= after'].map(line => `${indent}${line}\n`).join('')
    const ended = [{ outcome: 'ran' }, { outcome: 'refused', code: 'SECRET_IN_OUTPUT' }, { outcome: 'refused', code: 'UNKNOWN_OUTCOME' }]
    expect(recorded).toMatchObject([...ended, ...ended])
    const preview = recorded[0] as Ran, refusedPreview = recorded[3] as Ran
    const rawHanded = preview.handed.map(h => ({ ...h, files: { 'hybrid-axi/config.json': h.files['hybrid-axi/config.json'] } }))
    expect(preview.stdout).toContain('kind: dry-run\n')
    return [preview, { ...preview, requests: recorded[1]!.requests, stdout: `${preview.stdout.replace('kind: dry-run\n', 'kind: success\n')}auditId: <uuid>\nstatus: 200\nresponse:\n${changed('  ')}${inspectRule}` },
      { ...preview, handed: rawHanded, requests: recorded[2]!.requests, stdout: `method: POST\npath: /api/v2/echo-key\nstatus: 200\nresult:\n${changed('  ')}` },
      // The vendor refused these two, so the answer is its error with the key hidden.
      refusedPreview, { ...refusedPreview, exitCode: 1, requests: recorded[4]!.requests, stdout: conflict('yaraUpdate', `  auditId: <uuid>\n${inspectRule}`) },
      { ...refusedPreview, exitCode: 1, handed: rawHanded, requests: recorded[5]!.requests, stdout: conflict('api post') }]
  },
  'vendor refuses or fails a sent write': failedWriteSteps(i => 2 * i + 1),
  'vendor refuses or fails a raw write': failedWriteSteps(i => i),
  // A write that was never sent says so. The vendor's text of the failed second read gives way to its code.
  'rule changed or unreadable before its write': replaced({ 1: [unsent],
    3: [['  code: UPSTREAM_ERROR\n  message: Vendor text for a failed read\n  operation: yaraShow\n  status: 400\n  rateLimits:\nhelp: []\n',
      '  code: NOT_SENT\n  message: Reading the target again before sending failed with UPSTREAM_ERROR. The write was not sent\n  operation: yaraDelete\n  auditId: <uuid>\n' + inspectRule]] }),
  'hidden field added to a rule before its deletion': refusedDeletion,
  'nested hidden field removed from a rule before its deletion': refusedDeletion,
  // A raw read also hides fields whose name marks a credential, a client ID beside one, and a text with any BEGIN block. The named read after it prints as before.
  'raw reads': recorded => {
    const full = recorded.findIndex(o => o.outcome === 'ran' && o.stdout.includes('"token=CANARY-vendor-name": named')), fields = full + 1
    const shown = recorded.findIndex(o => o.outcome === 'ran' && o.stdout.includes('tokens_found[2]: one,two'))
    return replaced({ [shown]: [...Object.entries(publicTexts).map(([name, text]): [string, string] => [`${name}: ${JSON.stringify(text)}`, `${name}: ***redacted***`]),
      ['certificate: synthetic certificate', 'certificate: ***redacted***'], ['tokens_found[2]: one,two', 'tokens_found: ***redacted***'], ['client_id: synthetic-client', 'client_id: ***redacted***']],
      [full]: [hook, ['"token=CANARY-vendor-name": named', '"token=CANARY-vendor-name": ***redacted***']], [fields]: [hook] })(recorded)
  },
  // 0.1.6 hid a one-letter key inside a token first and then no longer found the token.
  'stored key "k"': replaced({ 1: [['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUl***redacted***ifQ.CANARYvendor10signature', '***redacted***']] }),
}

/** Replaces recorded entries in their order, each with the rest of its list. No other entry may equal a replaced one. */
const outcomes = (changes: [from: string, ...to: string[]][]) => (recorded: string[]): string[] => {
  const replacedEntries = new Set(changes.map(([from]) => from)), left = [...changes]
  expect(recorded.filter(entry => replacedEntries.has(entry))).toEqual(changes.map(([from]) => from))
  return recorded.flatMap(entry => replacedEntries.has(entry) ? left.shift()!.slice(1) : [entry])
}
/** Each place where the audit record may differ. */
const auditDifferences: Record<string, (recorded: string[]) => string[]> = {
  // The tool hides its own key in base64, so Artium no longer ends these calls.
  'API key in an answer': outcomes([['run-terminal SECRET_IN_OUTPUT', 'run-terminal completed 0'], ['run-terminal SECRET_IN_OUTPUT', 'run-terminal completed UPSTREAM_ERROR 1']]),
  'API key in base64 in the answer to a write': outcomes([['run-terminal SECRET_IN_OUTPUT', 'run-terminal completed 0'], ['run-terminal UNKNOWN_OUTCOME', 'raw-api-result success 0', 'run-terminal completed 0'],
    ['run-terminal SECRET_IN_OUTPUT', 'run-terminal completed UPSTREAM_ERROR 1'], ['run-terminal UNKNOWN_OUTCOME', 'raw-api-result failure 1', 'run-terminal completed UPSTREAM_ERROR 1']]),
  // A write answered with 500 or 503 may have changed something.
  ...Object.fromEntries(['a sent', 'a raw'].map(kind => [`vendor refuses or fails ${kind} write`, (recorded: string[]) => {
    const failed = recorded.flatMap((entry, i) => entry === 'run-terminal completed UPSTREAM_ERROR 1' ? [i] : []), unsure = failed.slice(2, 4)
    return recorded.map((entry, i) => unsure.includes(i) ? 'run-terminal UNKNOWN_OUTCOME OUTCOME_UNKNOWN 1' : entry)
  }])),
  'rule changed or unreadable before its write': outcomes([['run-terminal completed UPSTREAM_ERROR 1', 'run-terminal completed NOT_SENT 1']]),
}

// 0.2 allows writes when the writes block is absent, so Artium now passes writes off whenever neither the credential nor the settings have them.
const writesOff = (o: Observation): Observation => o.outcome !== 'ran' ? o : { ...o, handed: o.handed.map(h => ({ ...h, files: Object.fromEntries(Object.entries(h.files).map(([name, file]) => {
  const profile = (file as { profiles?: { artium: Record<string, unknown> } }).profiles?.artium
  return [name, profile ? { ...(file as object), profiles: { artium: { ...profile, writes: profile.writes ?? { allowWrites: false, operations: [] } } } } : file]
})) })) }

let harness: Awaited<ReturnType<typeof parityHarness>>, writeLog = ''
const journal = join(process.cwd(), 'test/pin-parity/hybrid-axi.journal.log')
beforeAll(async () => {
  harness = await parityHarness({ tool: 'hybrid-axi', adapter: (source, log) => { writeLog = log; return createHybridAdapter(source, log) }, bin: 'bin/hybrid-axi.js', transport: 'test/fake-service/hybrid-transport.ts', vendor, credential: { apiKey } })
}, 30_000)
afterAll(async () => { await harness?.close(); rmSync(saved, { recursive: true, force: true }) })
// What the audit record keeps of each call, such as `run-terminal completed 0`.
const audited: string[] = [], auditFile = join(process.cwd(), 'test/pin-parity/hybrid-axi.audit.json')
beforeAll(() => {
  const change = Audit.prototype.change
  vi.spyOn(Audit.prototype, 'change').mockImplementation(function <T>(this: Audit, event: AuditEvent | AuditEvent[], mutation: () => T) {
    for (const e of [event].flat()) audited.push(['event', 'outcome', 'errorCode', 'exitCode', 'upstreamStatus'].map(name => (e as unknown as Record<string, unknown>)[name]).filter(v => v !== undefined && v !== null).join(' '))
    return change.call(this, event, mutation) as ReturnType<typeof change<T>>
  })
})
// Recordings name the archive directory instead of holding this machine's path.
const observe = async (list: readonly ParityCase[]) => JSON.parse(JSON.stringify(await harness.observe(list)).replaceAll(saved, '<saved>')) as Record<string, Observation[]>

test('re-pinned hybrid-axi gives every case the access, requests, visible fields and audit outcomes of the recorded earlier version', async () => {
  expect(new Set(cases.map(c => c.name)).size).toBe(cases.length)
  const earlier = earlierRecording('hybrid-axi')
  // The tool reads its whole write journal before each named write, so it starts with the one the earlier version left behind.
  if (earlier) { copyFileSync(journal, writeLog); chmodSync(writeLog, 0o600) }
  const observed: Record<string, Observation[]> = {}, audit: Record<string, string[]> = {}
  for (const c of cases) { audited.length = 0; Object.assign(observed, await observe([c])); audit[c.name] = [...audited] }
  if (record('hybrid-axi', observed) || !earlier) { copyFileSync(writeLog, journal); writeFileSync(auditFile, JSON.stringify(audit, null, 2) + '\n'); return }
  expect(earlier.version).not.toBe(earlier.recording.version)
  expect(observed).toEqual(Object.fromEntries(cases.map(c => [c.name, (expectedDifferences[c.name] ?? (r => r))(earlier.recording.cases[c.name]!.map(writesOff))])))
  const before = JSON.parse(readFileSync(auditFile, 'utf8')) as Record<string, string[]>
  expect(audit).toEqual(Object.fromEntries(cases.map(c => [c.name, (auditDifferences[c.name] ?? (r => r))(before[c.name]!)])))
}, 900_000)

const full = (...args: string[]) => ({ args: [...args, '--full'] })
const hiddenIds = hiddenChunks.map((_, i) => `hidden-${i}`)
const raw = { settings: {}, rawApi: 'read-writes' as const, rawRoutes: every }
/** What each surface prints of a generated answer. A preview step comes before each write, and `last` keeps only the write. */
const hiddenSurfaces: Record<string, { access: ParityCase['access'], steps: (id: string, i: number) => Step[], last?: boolean, control?: string }> = {
  'report show': { access: { settings: {} }, steps: id => [full('report', 'show', id)] },
  'hash show': { access: { settings: {} }, steps: (_id, i) => [full('hash', 'show', hiddenSha(i))] },
  'search terms': { access: { settings: {} }, steps: id => [full('search', 'terms', '--filename', id)] },
  'search results': { access: { settings: {} }, steps: id => [full('search', 'results', id)] },
  'quick scan': { access: { settings: {}, readOnlyCredential: true }, steps: id => [full('quick-scan', 'url', '--url', `https://example.com/${id}`, '--scan-type', 'all')] },
  'yara show': { access: { settings: {} }, steps: id => [full('hunting', 'yara', 'show', id)] },
  'yara preview': { access: all, steps: id => [{ ...full('hunting', 'yara', 'update', id, '--body-file', 'rule.json'), files: ruleFile }] },
  'yara answer': { access: all, steps: id => confirmed({ ...full('hunting', 'yara', 'update', id, '--body-file', 'rule.json'), files: ruleFile }), last: true },
  'raw report': { access: raw, steps: id => [full('api', 'get', `report/${id}/summary`)] },
  'raw overview': { access: raw, steps: (_id, i) => [full('api', 'get', `overview/${hiddenSha(i)}`)] },
  'raw write': { access: raw, steps: id => [post(`answer/${id}`)] },
  'read error': { access: { settings: {} }, steps: id => [{ args: ['report', 'show', `${id}-read-status-400`] }] },
  'write error': { access: all, steps: id => confirmed({ args: submitUrl(`${id}-status-400`) }), last: true },
  'raw write error': { access: raw, steps: id => [post(`${id}-status-400`)] },
  // Neither version prints the vendor's text here, or the new one no longer does, so the control is the status line.
  ...Object.fromEntries([401, 403, 503].flatMap(status => [
    [`write ${status}`, { access: all, steps: (id: string) => confirmed({ args: submitUrl(`${id}-status-${status}`) }), last: true, control: `status: ${status}` }],
    [`raw write ${status}`, { access: raw, steps: (id: string) => [post(`${id}-status-${status}`)], control: `status: ${status}` }]])),
}

test('re-pinned hybrid-axi prints no returned value the earlier version hid', async () => {
  const observed: Record<string, Observation[]> = {}
  for (const [surface, { access, steps, last }] of Object.entries(hiddenSurfaces)) {
    const seen = (await observe([{ name: surface, access, steps: hiddenIds.flatMap(steps) }]))[surface]!
    observed[surface] = last ? seen.filter((_, i) => i % 2) : seen
  }
  expect(missingControls(observed, (surface, i) => hiddenSurfaces[surface]!.control ?? control(i))).toEqual([])
  const counts = hiddenFieldCounts(observed, hiddenChunks), runs = hiddenFieldRuns(observed), earlier = earlierRecording('hybrid-axi')
  if (!earlier) { recordHiddenFields('hybrid-axi', { version: packageVersion(), runs, counts }); return }
  const before = earlierHiddenFields('hybrid-axi')
  expect(before.version).toBe(earlier.recording.version)
  expect(runs).toEqual(before.runs)
  expect(newlyShown(before.counts, counts, hiddenChunks)).toEqual([])
}, 900_000)

test('re-pinned hybrid-axi keeps the credential form and saved-value checks of the recorded earlier version', () => {
  const earlier = earlierRecording('hybrid-axi')
  if (!earlier) return
  const before = new CredentialProfile(earlier.recording.credentialSchema, 'hybrid-axi'), now = createHybridAdapter({ getCredential: async () => ({ apiKey }) }, '/nonexistent/writes.log').credentialProfile!
  expect(now.fields()).toEqual(before.fields())
  const accepted = [{}, ...oddKeys.map(key => ({ apiKey: key })), ...oddWrites], refused = [...refusedKeys.map(key => ({ apiKey: key })), ...refusedFields]
  for (const [values, valid] of [[accepted, true], [refused, false]] as const) for (const v of values) {
    const value = { apiKey, ...v }
    expect(before.credentialSchema.safeParse(value).success, JSON.stringify(value)).toBe(valid)
    expect(now.credentialSchema.safeParse(value).success, JSON.stringify(value)).toBe(valid)
  }
})

test('re-pinned hybrid-axi serves agents the skill text of the recorded earlier version', () => {
  const served = loadToolSkill('hybrid-axi', join(pkg, 'skills/hybrid-axi/SKILL.md')).replaceAll(`/blob/v${packageVersion()}/`, '/blob/v<version>/'), recorded = join(process.cwd(), 'test/pin-parity/hybrid-axi.skill.md')
  if (recordPackage) { writeFileSync(recorded, served); return }
  expect(served).toBe(readFileSync(recorded, 'utf8'))
})
