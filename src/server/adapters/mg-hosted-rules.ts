import { ArtiumError } from '../../shared/errors.js'

// mg-axi 0.2 dropped these 0.1 refusals even in hosted runs, so Artium keeps them. Hunting KQL keeps the 0.1 read-only grammar: one allowlisted table, allowlisted pipeline stages and functions, no statements.
const tables = new Set('DeviceEvents DeviceProcessEvents DeviceNetworkEvents DeviceFileEvents DeviceFileCertificateInfo DeviceRegistryEvents DeviceLogonEvents DeviceImageLoadEvents DeviceInfo DeviceNetworkInfo DeviceTvmSoftwareInventory DeviceTvmSoftwareVulnerabilities DeviceTvmSoftwareVulnerabilitiesKB EmailEvents EmailPostDeliveryEvents EmailUrlInfo EmailAttachmentInfo UrlClickEvents IdentityLogonEvents IdentityQueryEvents IdentityDirectoryEvents CloudAppEvents AlertInfo AlertEvidence BehaviorInfo BehaviorEntities ExposureGraphNodes ExposureGraphEdges'.split(' '))
const operators = new Set('where project project-away project-rename project-reorder extend summarize distinct count take limit top sort order'.split(' '))
const functions = new Set('ago now datetime timespan time bin bin_at floor ceiling round abs iff iif case coalesce isnull isnotnull isempty isnotempty tostring toint tolong todouble tobool todatetime totimespan tolower toupper strlen substring strcat split replace_string trim trim_start trim_end extract extract_all parse_json parse_url parse_path array_length set_has_element bag_keys count countif dcount dcountif sum sumif min max avg percentile percentiles arg_max arg_min make_set make_list startofday endofday startofweek startofmonth datetime_diff datetime_add format_datetime format_timespan hash_sha256 ipv4_is_private ipv4_is_in_range'.split(' '))
const lex = /\s+|\/\/[^\r\n]*|'(?:[^'\\\r\n]|\\[^\r\n]|'')*'|"(?:[^"\\\r\n]|\\[^\r\n]|"")*"|[A-Za-z_][A-Za-z_0-9-]*|\d+(?:\.\d+)?(?:[dhms])?|[|(),.[\]+*/%<>=!~:-]/gy

/** Refuses hunting KQL that mg-axi 0.1 refused for leaving its read-only grammar, before anything is sent. */
export function assertReadOnlyHunting(query: string): void {
  const refuse = (message: string): never => { throw new ArtiumError('INVALID_INPUT', `${message}. The query was not sent.`, 'Use one allowlisted table followed by allowlisted pipeline stages and functions.') }
  const tokens: string[] = []
  for (let offset = 0; offset < query.length;) {
    if (query.startsWith('/*', offset)) refuse('KQL block comments are unsupported; use // line comments')
    lex.lastIndex = offset
    const match = lex.exec(query)
    if (!match) return refuse('KQL must be one read-only table pipeline; statements, control commands and unsupported syntax are refused')
    offset = lex.lastIndex
    if (!/^\s|^\/\//.test(match[0])) tokens.push(match[0])
  }
  if (!tables.has(tokens[0] ?? '')) refuse('Table is not in the read-only allowlist')
  if (tokens.length > 1 && tokens[1] !== '|') refuse('Only a table source followed by a pipeline is supported; no statements or source functions')
  const stack: string[] = []
  for (let i = 1; i < tokens.length; i++) {
    const token = tokens[i]!
    if (token === '|') {
      if (stack.length) refuse('Nested KQL pipelines are unsupported')
      if (!operators.has(tokens[i + 1] ?? '')) refuse('Operator is not in the read-only allowlist')
      const operator = tokens[++i], end = tokens[i + 1] === undefined || tokens[i + 1] === '|'
      if (operator === 'count' ? !end : end) refuse('KQL pipeline stage has invalid or missing operands')
      continue
    }
    if (token === '(' || token === '[') {
      const before = tokens[i - 1] ?? ''
      if (token === '(' && /^[A-Za-z_]/.test(before) && !functions.has(before) && !['in', 'in~', '!in', 'between'].includes(before)) refuse('Function is not in the read-only allowlist')
      stack.push(token)
    } else if ((token === ')' || token === ']') && stack.pop() !== (token === ')' ? '(' : '[')) refuse('KQL has unbalanced parentheses or brackets')
    if (token === '.' && tokens[i + 2] === '(') refuse('Qualified KQL function calls are unsupported')
  }
  if (stack.length) refuse('KQL has unbalanced parentheses or brackets')
}

const mailWords = new Set(['messages', 'mailfolders', 'mailboxsettings', 'outlook', 'sendmail', 'microsoft.graph.sendmail'])
const fileWords = new Set(['drive', 'drives', 'file', 'files', 'shares'])
const queryOf = (url: string) => url.includes('?') ? url.slice(url.indexOf('?') + 1) : ''
const valueOf = (args: readonly string[], flag: string) => args.flatMap((a, i) => a === flag ? [args[i + 1] ?? ''] : a.startsWith(`${flag}=`) ? [a.slice(flag.length + 1)] : [])

/** Refuses a raw request that expands mail or file relationships, which mg-axi 0.1 never expanded, before anything is sent. */
export function assertNoSensitiveExpand(args: readonly string[]): void {
  if (args[0] !== 'api') return
  const path = args[2] ?? '', queries = [...valueOf(args, '--query'), ...valueOf(args, '--odata')]
  if (args[1] === 'post' && /(?:^|\/)(?:\$|%24)batch\/?(?:\?|$)/i.test(path)) for (const body of valueOf(args, '--body')) {
    let parsed: unknown; try { parsed = JSON.parse(body) } catch { continue }
    const requests = parsed && typeof parsed === 'object' && 'requests' in parsed && Array.isArray(parsed.requests) ? parsed.requests as unknown[] : []
    for (const r of requests) if (r && typeof r === 'object' && 'url' in r && typeof r.url === 'string') queries.push(queryOf(r.url))
  }
  for (const query of queries) for (const [key, value] of new URLSearchParams(query)) {
    if (key.toLowerCase() !== '$expand') continue
    const identifiers = value.replace(/'(?:''|[^'])*'/g, '').replace(/%([0-9a-f]{2})/gi, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16))).match(/[a-zA-Z][a-zA-Z0-9.]*/g) ?? []
    if (identifiers.some(id => mailWords.has(id.toLowerCase()) || fileWords.has(id.toLowerCase())))
      throw new ArtiumError('INVALID_INPUT', 'Sensitive relationships cannot be expanded. The request was not sent.', 'Read mail and file content through their own routes, without $expand.')
  }
}
