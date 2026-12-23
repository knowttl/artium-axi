import { expect, test } from 'vitest'
import { toolManifests } from '../shared/tool-manifests.js'
import { takesInstanceFlag } from '../shared/instance-flag.js'
import { instanceAdvice, toolsView, toolView } from './views.js'

const instances = [
  { name: 'lab', status: 'ok' as const, readOnly: false, description: 'Lab tenant, safe for tests.' },
  { name: 'production', status: 'error' as const, readOnly: true, description: 'Production, "read-only" checks only.' },
]
const falcon = { name: 'falcon-axi' as const, status: 'ok' as const, version: toolManifests['falcon-axi'].version, readOnly: false, instances: [] }

test('the tools listing shows instance counts without suggesting an ambiguous call', () => {
  const view = toolsView([{ ...falcon, instances }, { name: 'ldap-axi', status: 'ok', version: toolManifests['ldap-axi'].version, instances: [] }])
  expect(view).toContain(`tools[2]{name,status,version,readOnly,instances}:\n  falcon-axi,ok,"${falcon.version}",false,2\n  ldap-axi,ok,`)
  expect(view).toMatch(/ldap-axi,ok,"[^"]+",true,0\n/)
  expect(view).toContain('next[1]:\n  - artium-axi tools show falcon-axi\n')
  expect(view).not.toContain('note:')
})

test('tools show lists instances and starts the first call with --instance when several are usable', () => {
  const lines = toolView({ ...falcon, instances }).split('\n')
  expect(lines).toContain('instances[2]{name,status,readOnly,description}:')
  expect(lines).toContain('  lab,ok,false,"Lab tenant, safe for tests."')
  expect(lines).toContain('  production,error,true,"Production, \\"read-only\\" checks only."')
  expect(lines.find(line => line.startsWith('example:'))).toMatch(/^example: artium-axi --instance <name> falcon-axi /)
  expect(lines.some(line => line.startsWith('note:'))).toBe(false)
})

test('tools show includes the instance block and neutral selector for one or no instances', () => {
  const single = toolView({ ...falcon, instances: instances.slice(0, 1) }).split('\n')
  expect(single).toContain('instances[1]{name,status,readOnly,description}:')
  expect(single.find(line => line.startsWith('example:'))).toMatch(/^example: artium-axi --instance <name> falcon-axi /)
  expect(single.some(line => line.startsWith('note:'))).toBe(false)
  expect(toolView(falcon)).toContain('instances[0]{name,status,readOnly,description}:\n')
})

test('delegated tool detail includes the instance block and neutral example', () => {
  const view = toolView({ ...falcon, instances, commands: ['host list'] })
  expect(view).toContain('instances[2]{name,status,readOnly,description}:\n')
  expect(view).toContain('example: artium-axi --instance <name> falcon-axi ...\n')
  expect(view).not.toContain('note:')
})

test('tools show renders the full-session detail for every tool in the manifest list', () => {
  for (const name of Object.keys(toolManifests) as (keyof typeof toolManifests)[]) {
    const view = toolView({ name, status: 'ok', version: toolManifests[name].version, instances: [] })
    const selector = takesInstanceFlag(name) ? '--instance <name> ' : ''
    expect(view, name).toContain(`\nexample: artium-axi ${selector}${name} `)
    expect(view, name).toMatch(/\nupstreamHelp: ".+"\n$/s)
  }
})

test('delegated tool detail and instance advice offer --instance only for tools that take it', () => {
  const tool = (name: keyof typeof toolManifests) => ({ name, status: 'ok' as const, version: toolManifests[name].version, instances, commands: ['list'] })
  for (const name of ['rest-axi', 'ssh-axi', 'gitea-axi'] as const) expect(toolView(tool(name)), name).toContain(`\nexample: artium-axi ${takesInstanceFlag(name) ? '--instance <name> ' : ''}${name} ...\n`)
  expect(toolView(tool('rest-axi'))).not.toContain('--instance')
  const restAdvice = 'rest-axi has several instances. Run artium-axi tools show rest-axi for descriptions. When the user has not named an instance, ask which one to use, reading back the descriptions. Then pass its name as the <instance> argument of artium-axi rest-axi describe, doctor or call.'
  expect(instanceAdvice([tool('rest-axi')])).toBe(restAdvice)
  expect(instanceAdvice([{ ...tool('rest-axi'), instances: instances.slice(0, 1) }])).toBeUndefined()
  const both = instanceAdvice([tool('rest-axi'), tool('gitea-axi')])
  expect(both).toMatch(/^gitea-axi has several instances\..*artium-axi --instance <name> <tool> \.\.\. rest-axi has several/)
  expect(both?.endsWith(restAdvice)).toBe(true)
  expect(restAdvice).not.toContain('--instance')
})
