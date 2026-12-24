import { toolManifests as manifests } from '../shared/tool-manifests.js'
import type { z } from 'zod'
import { commandEffectsResponseSchema, meResponseSchema, toolsResponseSchema } from '../shared/cli-api.js'
import { discoveryHelp } from '../shared/discovery-help.js'
import { ArtiumError } from '../shared/errors.js'
import { takesInstanceFlag } from '../shared/instance-flag.js'
import { rewriteDiscoveryHelp } from './rewrite.js'

type Tools = z.input<typeof toolsResponseSchema>['tools']
export const identityView = (u: z.infer<typeof meResponseSchema>, server: string): string =>
  `user: ${JSON.stringify(u.username)}\nserver: ${JSON.stringify(server)}\n${'roles' in u ? `roles[${u.roles.length}]: ${u.roles.map(r => JSON.stringify(r)).join(',')}\n` : `delegation: ${JSON.stringify(u.delegation.label)}\n`}sessionExpiresAt: ${sessionExpiryView(u.sessionExpiresAt)}\naccessExpiresAt: ${sessionExpiryView(u.accessExpiresAt)}\nnote: Access tokens refresh automatically when a refresh token is available.\n`

export function sessionExpiryView(expiresAt: number, now = Date.now()): string {
  const m = Math.max(0, Math.floor((expiresAt - now) / 60_000))
  return `${new Date(expiresAt).toISOString().replace('.000Z', 'Z')} (${expiresAt <= now ? 'expired' : `in ${Math.floor(m / 60)}h ${m % 60}m`})`
}
export function toolsView(tools: Tools): string {
  if (!tools.length) return 'tools: 0 available\nreason: No enabled runtime tool is available through your assigned roles.\ncontact: Ask an administrator to check your role assignments and enabled tools.\nnext[1]:\n  - artium-axi whoami\n'
  const ex = tools[0].commands || tools[0].instances.length > 1 ? '' : `  - artium-axi ${tools[0].name} ${manifests[tools[0].name].discovery.example.join(' ')}\n`
  return `tools[${tools.length}]{name,status,version,readOnly,instances}:\n${tools.map(t => `  ${t.name},${t.status},${JSON.stringify(t.version)},${t.readOnly ?? true},${t.instances.length}`).join('\n')}\nnext[${ex ? 2 : 1}]:\n  - artium-axi tools show ${tools[0].name}\n${ex}`
}
export function instanceAdvice(tools: Tools): string | undefined {
  const several = tools.filter(t => t.instances.length > 1), s = several.filter(t => takesInstanceFlag(t.name)).map(t => t.name), rest = several.some(t => t.name === 'rest-axi')
  const ask = 'When the user has not named an instance, ask which one to use, reading back the descriptions.'
  const advice = [s.length ? `${s.join(', ')} ${s.length > 1 ? 'have' : 'has'} several instances. Run artium-axi tools show <tool> for descriptions. ${ask} Then run artium-axi --instance <name> <tool> ...` : '',
    rest ? `rest-axi has several instances. Run artium-axi tools show rest-axi for descriptions. ${ask} Then pass its name as the <instance> argument of artium-axi rest-axi describe, doctor or call.` : ''].filter(Boolean).join(' ')
  return advice || undefined
}
const instancesView = (t: Tools[number]) => `instances[${t.instances.length}]{name,status,readOnly,description}:\n${t.instances.map(i => `  ${i.name},${i.status},${i.readOnly},${JSON.stringify(i.description)}\n`).join('')}`
export function commandEffectsView(effects: z.infer<typeof commandEffectsResponseSchema>['commands'] | undefined): string {
  if (!effects) return ''
  const list = (cs: typeof effects) => cs.map(c => JSON.stringify(c.command)).join(','), reads = effects.filter(c => c.readOnly), destructive = effects.filter(c => c.destructive)
  return `neverWrites[${reads.length}]: ${list(reads)}\n${destructive.length ? `destructive[${destructive.length}]: ${list(destructive)}\n` : ''}`
}
export function toolView(tool: Tools[number]): string {
  const m = manifests[tool.name]
  if (tool.version !== m.version) throw new ArtiumError('INVALID_RESPONSE', 'The server tool version differs from the bundled manifest.', 'Download the current CLI from /cli/artium-axi.mjs.')
  const sel = takesInstanceFlag(tool.name) ? '--instance <name> ' : '', head = `tool: ${tool.name}\nversion: ${JSON.stringify(tool.version)}\nstatus: ${tool.status}\nreadOnly: ${tool.readOnly ?? true}\n${instancesView(tool)}`
  if (tool.commands) return `${head}commands[${tool.commands.length}]: ${tool.commands.map(c => JSON.stringify(c)).join(',')}\nexample: artium-axi ${sel}${tool.name} ...\n`
  return `${head}commands[${m.discovery.commands.length}]: ${m.discovery.commands.join(',')}\nexample: artium-axi ${sel}${tool.name} ${m.discovery.example.join(' ')}\nupstreamHelp: ${JSON.stringify(rewriteDiscoveryHelp(discoveryHelp(tool.name), tool.name))}\n`
}
