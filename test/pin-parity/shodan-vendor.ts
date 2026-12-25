import type { Chunk } from './hidden-fields.js'

// The answers of the loopback Shodan fake that both Shodan parity tests use.

export const apiKey = 'CANARY-shodan+key/42=synthetic'
/** Text that holds the own key in several forms, a JWT around it, a signed address and a private key block. */
export const vendorText = (key = apiKey) => `shown text ${key} ${encodeURIComponent(key)} https://u:VENDORPW@host.example.test/p?key=${encodeURIComponent(key)}&sig=VENDORSIG#f eyJVENDORHEAD.eyJ${Buffer.from(`u:${key}`).toString('base64url')}VENDORBODY.VENDORTAIL `
  + '?sig=-----BEGIN PRIVATE KEY-----\nVENDORPEM\n-----END PRIVATE KEY----- after'
/** Text that repeats the whole key in base64 with nothing encoded around it, the form Artium's own output check looks for. */
export const wholeKeyText = (key = apiKey, encoding: 'base64' | 'base64url' = 'base64') => `shown text ${Buffer.from(key).toString(encoding)} after`
export const banner = (ip = '192.0.2.7', data = vendorText(), extra: object = {}) => ({ ip_str: ip, port: 443, transport: 'tcp', timestamp: '2026-01-01', data, hostnames: ['host.example.test'], metadata: {}, ...extra })

type Answer = { status?: number, body: string }
const json = (value: unknown): Answer => ({ body: JSON.stringify(value) })

/** What the vendor says about a refused or failed call, in each shape Shodan or a proxy in front of it may use. */
export const failures: Record<string, string> = {
  json: JSON.stringify({ error: `VENDORTEXT denied ${vendorText()}` }), 'json string': JSON.stringify(`VENDORTEXT ${vendorText()}`), list: JSON.stringify([`VENDORTEXT ${vendorText()}`]),
  text: `VENDORTEXT denied\nsecond ${vendorText()}`, html: `<html><body>VENDORTEXT ${vendorText()}</body></html>`, 'cut json': `{"error":"VENDORTEXT ${apiKey}`,
}

/** Answers of the read endpoints. A generated chunk adds its fields to every object the endpoint returns. `says` replaces the text they hold. */
export function readAnswer(url: URL, chunk?: Chunk, says?: string): Answer | undefined {
  const extra = chunk?.body ?? {}, text = says ?? (chunk ? String(chunk.body.summary) : vendorText(url.searchParams.get('key') ?? apiKey))
  const rows = (count: number) => Array.from({ length: count }, (_, i) => banner(`192.0.2.${i}`, i === 1 ? 'x'.repeat(490) + apiKey + 'tail'.repeat(9) : i ? 'shown row' : text, extra))
  const answers: Record<string, () => unknown> = {
    'api.shodan.io/api-info': () => ({ query_credits: 20, scan_credits: 98, plan: 'dev', unlocked: true, https: false, telnet: false, monitored_ips: 1, unlocked_left: 20, usage_limits: { scan_credits: 100, query_credits: 100, monitored_ips: 16 }, ...extra }),
    'api.shodan.io/account/profile': () => ({ member: true, credits: 1, display_name: text, created: '2026-01-01', ...extra }),
    'api.shodan.io/shodan/host/192.0.2.7': () => ({ ip_str: '192.0.2.7', ports: [443], data: rows(1), ...extra }),
    'api.shodan.io/shodan/host/count': () => ({ total: 2, facets: { [(url.searchParams.get('facets') ?? 'port').split(/[:,]/)[0]!]: [{ value: 443, count: 2 }] } }),
    'api.shodan.io/shodan/host/search': () => ({ total: 250, matches: rows(100) }),
    'api.shodan.io/shodan/host/search/facets': () => ['port'],
    'api.shodan.io/shodan/host/search/filters': () => ['asn'],
    'api.shodan.io/shodan/host/search/tokens': () => ({ attributes: { ports: [443] }, errors: [], string: '', filters: ['port'], ...extra }),
    'api.shodan.io/shodan/ports': () => [22],
    'api.shodan.io/shodan/protocols': () => ({ https: text }),
    'api.shodan.io/shodan/scans': () => ({ matches: [{ id: 'scan-a', status: 'DONE', created: '2026-01-01', status_check: '2026-01-02', credits_left: 98, size: 2, api_key: 'VENDORISSUED', ...extra }], total: 1 }),
    'api.shodan.io/shodan/scan/scan-a': () => ({ id: 'scan-a', status: 'DONE', count: 2, created: '2026-01-01', ...extra }),
    'api.shodan.io/dns/domain/example.test': () => ({ domain: 'example.test', data: [{ type: 'A', value: '192.0.2.7', subdomain: 'www' }, { type: 'TXT', value: text }], more: true, ...extra }),
    'api.shodan.io/dns/resolve': () => ({ 'example.test': '192.0.2.7' }),
    'api.shodan.io/dns/reverse': () => ({ '192.0.2.7': ['example.test'] }),
    'api.shodan.io/tools/httpheaders': () => ({ Authorization: 'Bearer VENDORBEARER', 'User-Agent': text, ...extra }),
    'api.shodan.io/tools/myip': () => '192.0.2.7',
    'apiv6.shodan.io/tools/myip': () => '2001:db8::7',
    'internetdb.shodan.io/192.0.2.7': () => ({ ip: '192.0.2.7', ports: [443], cpes: [], hostnames: ['host.example.test'], tags: [], vulns: [], ...extra }),
    'api.shodan.io/shodan/query': () => ({ total: 1, matches: [{ title: text, query: 'port:443', votes: 3, ...extra }] }),
    'api.shodan.io/shodan/query/search': () => ({ total: 1, matches: [{ title: text, query: 'port:443', ...extra }] }),
    'api.shodan.io/shodan/query/tags': () => ({ total: 1, matches: [{ value: 'tag', count: 3 }] }),
    'trends.shodan.io/api/v1/search/filters': () => ['all'],
    'trends.shodan.io/api/v1/search/facets': () => ['asn'],
    'api.shodan.io/shodan/alert/alert-a/info': () => ({ id: 'alert-a', name: text, filters: { ip: ['192.0.2.0/24'] }, triggers: {}, notifiers: [], expiration: null, ...extra }),
    'api.shodan.io/shodan/alert/info': () => [{ id: 'alert-a', name: text, filters: { ip: ['192.0.2.0/24'] }, triggers: {}, notifiers: [], expiration: null, ...extra }],
    'api.shodan.io/shodan/alert/triggers': () => [{ name: 'any', rule: '*', description: text }],
    'api.shodan.io/notifier': () => ({ matches: [{ id: 'notifier-a', provider: 'slack', description: text, args: { token: 'VENDORARG', count: 5, nested: { value: 'VENDORARG' }, ...extra }, ...extra }], total: 1 }),
    'api.shodan.io/notifier/notifier-a': () => ({ id: 'notifier-a', provider: 'slack', description: text, args: chunk ? Object.fromEntries(Object.entries(extra).filter(([, v]) => typeof v !== 'object')) : { token: 'VENDORARG', count: 5 }, ...extra }),
    'api.shodan.io/notifier/provider': () => ({ email: { required: ['to'] } }),
    'api.shodan.io/org': () => ({ id: 'org-a', name: text, admins: [], members: [{ username: 'member', email: 'member@example.test', ...extra }], domains: [], logo: false, api_key: 'VENDORISSUED', created: '2026-01-01', upgrade_type: 'none', ...extra }),
    'api.shodan.io/shodan/data': () => [{ name: 'raw-daily', description: text, scope: 'daily' }],
    'api.shodan.io/shodan/data/raw-daily': () => [{ name: 'synthetic.json', size: 10, sha1: 'd68c19a0a345b7eab78d5e11e991c026ec60db63', timestamp: 1, url: 'https://host.example.test/x?signature=VENDORSIG' }],
  }
  const answer = answers[url.pathname.slice(1)]
  return answer && json(answer())
}

/** The re-pinned tool also hides the own key inside base64, for example in a token around it, and no other text of a recording. A key of a few characters is not looked for in base64. */
export function hidesEncodedKey<T>(recorded: T, key: string): T {
  if (key.length < 8) return recorded
  // `vendorText` encodes the key after two other bytes, so the first and the last character of the key share their base64 letter with neighbours.
  const encoded = Buffer.from(`u:${key}`).toString('base64url').slice(3, Math.floor((16 + 8 * Buffer.byteLength(key)) / 6))
  return JSON.parse(JSON.stringify(recorded).replaceAll(encoded, '[REDACTED]')) as T
}
