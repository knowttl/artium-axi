import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'
import { decode, encode } from '@toon-format/toon'
import { rewriteDiscoveryHelp, rewriteSuggestions } from './rewrite.js'
import { toolView } from './views.js'
import falcon from '../../tools/inventories/falcon-axi.json' with { type: 'json' }
import vectra from '../../tools/inventories/vectra-axi.json' with { type: 'json' }
import graph from '../../tools/inventories/mg-axi.json' with { type: 'json' }

test('Vectra live suggestions rewrite in JSON and TOON, are idempotent, and skip truncated streams', () => {
  const input = { help: ['Run vectra-axi --help'], live: { error: 'Synthetic', help: [
    'Run `vectra-axi detection list --config /synthetic/vectra.json --profile artium --limit 1`',
    'Run `vectra-axi detection show 42 --config=/synthetic/vectra.json --profile=artium`',
    'Use `vectra-axi auth status --config \'/synthetic/config file.json\' --profile artium`',
  ] }, data: { help: ['Run vectra-axi detection show 99 --profile resource'] } }
  const expected = { ...input, help: ['Run artium-axi vectra-axi --help'], live: { ...input.live, help: [
    'Run `artium-axi vectra-axi detection list --limit 1`',
    'Run `artium-axi vectra-axi detection show 42`',
    'Use `artium-axi vectra-axi auth status`',
  ] } }
  for (const serialize of [encode, JSON.stringify]) {
    const raw = serialize(input), output = rewriteSuggestions(raw, 'vectra-axi')
    expect(output.trimStart().startsWith('{') ? JSON.parse(output) : decode(output)).toEqual(expected)
    expect(rewriteSuggestions(output, 'vectra-axi')).toBe(output)
    expect(rewriteSuggestions(raw, 'vectra-axi', true)).toBe(raw)
  }
})

test('home suggestions stay valid TOON across tools, drop removed local-config hints, and preserve native data', () => {
  const beyondtrustGuidance = 'artium-axi beyondtrust-axi computer list [--limit <n>]\nArtium manages host, client ID and secret. Writes require native preview, --execute and exact --confirm, and deletes also --confirm-delete. '
    + 'Writes require administrator-selected exact operations, and deletes Allow deletes, while the tool\'s Restrict commands setting is on, and always for commands that handle credentials. Upload private files with --file. Use artium-axi download for authenticated saving.\n'
  for (const [tool, help, count] of [
    ['beyondtrust-axi', ['Run beyondtrust-axi config path to locate configuration', 'Run beyondtrust-axi auth status to validate local credentials'], 2],
    ['hybrid-axi', ['Run hybrid-axi setup', 'Run hybrid-axi quota'], 1],
    ['tenable-axi', ['Run tenable-axi config path; configure API keys', 'Run tenable-axi card list'], 1],
    ['ldap-axi', ['Set LDAP_AXI_URL and LDAP_AXI_BIND_PASSWORD', 'Run ldap-axi user list'], 2],
    ['ado-axi', ['Run ado-axi config show', 'Run ado-axi project list'], 2],
    ['awx-axi', ['Run awx-axi auth login', 'Run awx-axi job list'], 2],
    ['checkpoint-axi', ['Run checkpoint-axi config path', 'Run checkpoint-axi email search'], 2],
    ['falcon-axi', ['Run falcon-axi detection list'], 1],
    ['az-axi', ['Run az-axi sub list'], 1],
    ['mg-axi', ['Run mg-axi entra user list'], 1],
  ] as const) {
    const out = rewriteSuggestions(encode({ status: 'unconfigured', help: [...help], data: { help: ['Keep'] } }) + '\n', tool)
    const doc = decode(out) as { help: string[], data: unknown }
    expect(doc.help).toHaveLength(count)
    expect(doc.help).toContain(`Run artium-axi ${tool} ${help.at(-1)!.split(`${tool} `)[1]}`)
    expect(doc.data).toEqual({ help: ['Keep'] })
  }
  expect(rewriteSuggestions('bin: gh-axi\nhelp[1]:\n  Run `gh-axi repo list`\n', 'gh-axi', false, { command: 'home', help: false }))
    .toBe('bin: gh-axi\nhelp[1]:\n  Run `artium-axi gh-axi repo list`\n')
  const ghHome = 'issues: 0 open\nhelp[1]:\n  Run `gh-axi <command> <subcommand>`\n'
  expect(rewriteSuggestions(ghHome, 'gh-axi')).toBe(ghHome)
  for (const [input, expected] of [
    ['help[1]: Run hybrid-axi setup\n', 'help[0]:\n'],
    ['help[2]:\n  Run hybrid-axi setup\n  Run hybrid-axi quota\n', 'help[1]: Run artium-axi hybrid-axi quota\n'],
    ['{"data":"untouched","help":["Run hybrid-axi setup","Run hybrid-axi quota"]}', '{"data":"untouched","help":["Run artium-axi hybrid-axi quota"]}'],
    ['help: Run hybrid-axi setup\n', 'help: ""\n'],
  ]) expect(rewriteSuggestions(input, 'hybrid-axi')).toBe(expected)
  expect((decode(rewriteSuggestions('bin: beyondtrust-axi\nhelp[2]: Run beyondtrust-axi config path to locate configuration,Run beyondtrust-axi auth status to validate local credentials\n', 'beyondtrust-axi')) as { help: string[] }).help)
    .toEqual([beyondtrustGuidance, 'Run artium-axi beyondtrust-axi auth status to validate local credentials'])
  expect((decode(rewriteSuggestions('bin: tenable-axi\nhelp[1]: Run tenable-axi config path; configure a profile with accessKey and secretKey SecretRefs\n', 'tenable-axi')) as { help: string[] }).help).toEqual([])
})

test('tool discovery, managed flag stripping, ADO artifact download, and upstream captures', () => {
  const fView = decode(toolView({ name: 'falcon-axi', status: 'ok', version: falcon.version, instances: [] })) as { upstreamHelp: string }
  expect(fView.upstreamHelp).toBe(falcon.discovery.help.replace(/^(\s*)falcon-axi/gm, '$1artium-axi falcon-axi'))
  expect(rewriteDiscoveryHelp(fView.upstreamHelp, 'falcon-axi')).toBe(fView.upstreamHelp)
  const vView = decode(toolView({ name: 'vectra-axi', status: 'ok', version: vectra.version, instances: [] })) as { upstreamHelp: string }
  expect(JSON.parse(vView.upstreamHelp)).toEqual({ ...vectra.discovery.help, command: 'artium-axi vectra-axi detection list', examples: ['artium-axi vectra-axi detection list'] })
  const mgView = toolView({ name: 'mg-axi', status: 'ok', version: graph.version, instances: [] })
  expect(mgView).toContain('artium-axi mg-axi')
  expect(mgView).not.toMatch(/--(?:profile|config|scopes)\b|npx -y @knowttl\/mg-axi/)

  expect(decode(rewriteSuggestions(encode({ run: 8, help: ['Run `ado-axi pipeline runs artifact download 8 --name <name> --out <path>` to save an artifact ZIP'] }), 'ado-axi'))).toEqual({
    run: 8, help: ['Run `artium-axi ado-axi pipeline runs artifact download 8 --name <name>` to retrieve an artifact ZIP once through the protected result path'],
  })
  for (const [tool, cmd] of [['vectra-axi', 'host close --id 7 --execute --confirm "host 7"'], ['falcon-axi', 'rtr run'], ['falcon-axi', 'identity rule create']]) {
    expect(rewriteSuggestions(encode({ help: [`Run \`${tool} ${cmd}\``] }), tool)).toBe(encode({ help: [`Run \`artium-axi ${tool} ${cmd}\``] }))
  }
  expect(rewriteSuggestions(encode({ help: ['Run `falcon-axi host list --no-member-cid --limit 1`'] }), 'falcon-axi'))
    .toBe(encode({ help: ['Run `artium-axi falcon-axi host list --limit 1`'] }))
  expect(rewriteSuggestions('falcon-axi 0.8.4\n  profile list   configured profiles\nGlobal flags:\n  --help, --region <name|url>, --member-cid <cid>, --no-member-cid\n  --config <path>, --profile <name>\n', 'falcon-axi'))
    .toBe('artium-axi falcon-axi 0.8.4\nGlobal flags:\n  --help\n')
  expect(rewriteSuggestions(JSON.stringify({ code: 'VALIDATION_ERROR', help: ['valid flags for `detection list`: --help, --region, --member-cid, --profile, --limit'] }), 'falcon-axi'))
    .toBe(JSON.stringify({ code: 'VALIDATION_ERROR', help: ['valid flags for `detection list`: --help, --limit'] }))
  expect(rewriteSuggestions('ldap-axi user show <name>\nFlags:\n  --base <dn>  Search base (default: configured base, otherwise root)\n  --config <path>  Config (default: env, then dir)\n  --start-tls  Upgrade (default: configured, otherwise false)\n  --ca-file <path>  CA (default: env, then system)\n  --gssapi-service <name>  Service (default: configured, otherwise ldap)\n', 'ldap-axi'))
    .toBe('artium-axi ldap-axi user show <name>\nFlags:\n  --base <dn>  Search base (default: configured base, otherwise root)\n')
  expect(rewriteSuggestions('mg-axi entra user list\n--profile <name>: Profile\n--scopes <scopes>: Scopes\n--limit <n>: Cap\nmg-axi entra user list --profile=artium --filter "--profile artium"\n', 'mg-axi'))
    .toBe('artium-axi mg-axi entra user list\n--limit <n>: Cap\nartium-axi mg-axi entra user list --filter "--profile artium"\n')
  expect(rewriteSuggestions(encode({ help: ['Valid flags for `mg-axi entra user list`: --profile <name>, --limit <n>', 'Run `npx -y @knowttl/mg-axi entra user list --profile artium --limit 1`'] }), 'mg-axi'))
    .toBe(encode({ help: ['Valid flags for `mg-axi entra user list`: --limit <n>', 'Run `artium-axi mg-axi entra user list --limit 1`'] }))

  const captures = JSON.parse(readFileSync(new URL('../../test/fake-tool/fixtures/upstreams.json', import.meta.url), 'utf8')) as
    Record<string, Record<string, { stdout: string, stderr: string }>>
  for (const [tool, cases] of Object.entries(captures)) {
    for (const { stdout, stderr } of Object.values(cases)) {
      const expected = stdout.replace(`Run \`${tool}`, `Run \`artium-axi ${tool}`)
      expect(rewriteSuggestions(stdout, tool)).toBe(expected)
      expect(rewriteSuggestions(stderr, tool)).toBe(stderr)
    }
  }
})

test('recovery rules: Azure unknown-outcome --full, Falcon exclusion instance qualification, and LDAP TLS/auth guidance', () => {
  for (const [code, suffix] of [['UNKNOWN_OUTCOME', ' --full'], ['VALIDATION_ERROR', '']] as const) {
    const recovery = 'Check current state before trying again: `az-axi api GET /subscriptions/synthetic --config /tmp/s --profile artium --tenant s`'
    const verify = 'Verify with `az-axi api GET /subscriptions/synthetic --profile artium`'
    const input = { code, help: [recovery, verify, 'Run `az-axi api GET /subscriptions/synthetic`'], data: { help: recovery } }
    for (const format of ['json', 'toon'] as const) {
      const out = rewriteSuggestions(format === 'json' ? JSON.stringify(input) : encode(input), 'az-axi')
      const parsed = (format === 'json' ? JSON.parse(out) : decode(out)) as typeof input
      expect(parsed.help).toEqual([
        `Check current state before trying again: \`artium-axi az-axi api GET /subscriptions/synthetic${suffix}\``,
        `Verify with \`artium-axi az-axi api GET /subscriptions/synthetic${suffix}\``,
        'Run `artium-axi az-axi api GET /subscriptions/synthetic`',
      ])
      expect(parsed.data).toEqual(input.data)
    }
  }
  expect(rewriteSuggestions("Command: az-axi api\nExamples: az-axi api GET /s --query 'az-axi=literal; az-axi sub list'; az-axi sub list --profile artium\n", 'az-axi'))
    .toBe("Command: artium-axi az-axi api\nExamples: artium-axi az-axi api GET /s --query 'az-axi=literal; az-axi sub list'; artium-axi az-axi sub list\n")

  const fCmd = "falcon-axi identity graphql --query 'query TrafficInspectionExclusions { trafficInspectionExclusionListStatus { ip status protocol port } }'"
  const fInv = { command: 'identity traffic-exclusion remove', help: false, instance: 'synthetic-a' }
  const fIn = JSON.stringify({ help: [`Re-read the list with \`${fCmd} --member-cid '<cid>'\``] })
  expect(rewriteSuggestions(fIn, 'falcon-axi')).toBe(JSON.stringify({ help: [`Re-read the list with \`artium-axi ${fCmd}\``] }))
  const fQual = JSON.stringify({ help: [`Re-read the list with \`artium-axi --instance synthetic-a ${fCmd}\``] })
  expect(rewriteSuggestions(fIn, 'falcon-axi', false, fInv)).toBe(fQual)
  expect(rewriteSuggestions(fQual, 'falcon-axi', false, fInv)).toBe(fQual)
  const alt = JSON.stringify({ help: [`Re-read the list with \`npx -y @knowttl/${fCmd} --member-cid '<cid>'\``] })
  expect(rewriteSuggestions(alt, 'falcon-axi', false, fInv)).toBe(alt)
  const nonRec = JSON.stringify({ help: ['Re-read the list with `falcon-axi host list`'] })
  expect(rewriteSuggestions(nonRec, 'falcon-axi')).toBe(nonRec)

  const ldapHosted = 'Ask an Artium administrator to update the stored LDAP credentials: use verified LDAPS or LDAP with startTls=true, and supply trusted CA PEM contents in caFile when required.'
  for (const [code, hint] of [
    ['TLS_UNTRUSTED', 'Set NODE_EXTRA_CA_CERTS to trust a private CA'],
    ['TLS_REQUIRED', 'Use ldaps:// or --start-tls without --tls-no-verify'],
    ['AUTH_REQUIRED', 'Set LDAP_AXI_BIND_DN and LDAP_AXI_BIND_PASSWORD, or select a profile with bindDn and a bindPassword SecretRef'],
    ['NOT_FOUND', 'The search base may be absent or hidden by access control; if using --anonymous, try an authenticated bind with read access'],
  ]) {
    const doc = { code, error: 'Fail', data: { hint }, help: [hint, 'Run `ldap-axi entry search --help`'] }
    expect(rewriteSuggestions(encode(doc), 'ldap-axi')).toBe(encode({ ...doc, help: [ldapHosted, 'Run `artium-axi ldap-axi entry search --help`'] }))
  }
  expect(rewriteSuggestions(JSON.stringify({ code: 'VALIDATION_ERROR', help: ['Use `ldap-axi user list --name "--ca-file NODE_EXTRA_CA_CERTS"`'] }), 'ldap-axi'))
    .toBe(JSON.stringify({ code: 'VALIDATION_ERROR', help: ['Use `artium-axi ldap-axi user list --name "--ca-file NODE_EXTRA_CA_CERTS"`'] }))
})

test('preserves surrounding bytes, same-line quotes, and refuses ambiguous/malformed/unconsumed/truncated documents', () => {
  for (const [input, expected] of [
    ['help: falcon-axi host list --filter \'falcon-axi host show\'\n', 'help: artium-axi falcon-axi host list --filter \'falcon-axi host show\'\n'],
    ['help[2]: "Verify with `falcon-axi host list --id \\"two,words\\"`",Run `vectra-axi host list`\n',
      'help[2]: "Verify with `artium-axi falcon-axi host list --id \\"two,words\\"`",Run `vectra-axi host list`\n'],
    ['help[2]:\r\n  Run `falcon-axi host show --id "two words"`\r\n  Run `vectra-axi host list`\r\n',
      'help[2]:\r\n  Run `artium-axi falcon-axi host show --id "two words"`\r\n  Run `vectra-axi host list`\r\n'],
    ['{ "data": "falcon-axi host list", "help": ["Run \'falcon-axi host list\'", "falcon\\u002daxi host list\\nUse \\"falcon-axi host show\\""] }',
      '{ "data": "falcon-axi host list", "help": ["Run \'artium-axi falcon-axi host list\'", "artium-axi falcon\\u002daxi host list\\nUse \\"artium-axi falcon-axi host show\\""] }'],
    ['data:\n  help: falcon-axi host list\nhelp: "Run `falcon-axi host list`"\n',
      'data:\n  help: falcon-axi host list\nhelp: "Run `artium-axi falcon-axi host list`"\n'],
    ['help: Run `falcon-axi host list --filter \'falcon-axi host show\'` or `falcon-axi host show --id 7`\n',
      'help: Run `artium-axi falcon-axi host list --filter \'falcon-axi host show\'` or `artium-axi falcon-axi host show --id 7`\n'],
  ]) {
    expect(rewriteSuggestions(input, 'falcon-axi')).toBe(expected)
    expect(rewriteSuggestions(expected, 'falcon-axi')).toBe(expected)
  }

  for (const unchanged of [
    JSON.stringify({ help: ['Run `echo \'falcon-axi host list\'` or `falcon-axi host show`'] }),
    JSON.stringify({ help: ['falcon-axi host show', "echo 'falcon-axi host list'", 'falcon-axi host show'] }),
    'help: Run `falcon-axi host list` or "falcon-axi host show --filter \\"synthetic\\" --other \\"falcon-axi host list\\""\n',
    'help[2]:\n  - Run `falcon-axi host list`\n  - \n',
    'help[2]:\n  - "Run `falcon-axi host list`"\n  - message: Run `falcon-axi host list`\n',
    'help[1]:\n  - null\n',
    'help: falcon-axi host list\n  dangling\n',
    'data:\nhelp: falcon-axi host list\n  sibling: synthetic\n',
    'help[2]:\n  Run `falcon-axi host list`\n',
    'help[1]: Run `falcon-axi host list`,\n',
    '{ "help": ["falcon-axi host list"',
    'diagnostic text\nhelp: falcon-axi host list\n',
    'help: Run `falcon-axi-other host list`\n',
    '{ "help": "falcon-axi host list", "help": "falcon-axi host show" }',
    'help: falcon-axi host list\nhelp: falcon-axi host show\n',
  ]) {
    expect(rewriteSuggestions(unchanged, 'falcon-axi')).toBe(unchanged)
  }
  expect(rewriteSuggestions('help: falcon-axi host list\n', 'falcon-axi', true)).toBe('help: falcon-axi host list\n')
})
