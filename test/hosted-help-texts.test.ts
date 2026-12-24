import { encode } from '@toon-format/toon'
import { expect, test } from 'vitest'
import { commandHelp } from '../src/cli/help.js'
import { rewriteDiscoveryHelp, rewriteSuggestions } from '../src/cli/rewrite.js'
import { toolView } from '../src/cli/views.js'
import { haHostedHelp } from '../src/server/adapters/ha.js'
import { hostedStatus } from '../src/server/adapters/hosted-status.js'
import { loadToolSkill } from '../src/server/tool-skills.js'
import { toolSchema } from '../src/shared/api.js'
import { discoveryHelp, discoveryHelpCorrections } from '../src/shared/discovery-help.js'
import { toolManifests } from '../src/shared/tool-manifests.js'

// With Restrict commands off, the vendor decides and the stored write settings limit only commands that handle credentials.
// The inventories say those settings always apply, so every help text Artium emits must say when they do.

type Tool = keyof typeof toolManifests
const applies = "while the tool's Restrict commands setting is on, and always for commands that handle credentials"
const awxRule = `Named AWX writes and their previews need Allow writes (allowWrites). Deletes and bulk host operations also need Allow destructive deletes (allowDeletes), and security administration also needs Allow security administration (allowSecurityAdministration). These settings decide ${applies}.`
const setting = /allowWrites|allowDeletes|allowSecurityAdministration|Allow (?:writes|deletes|destructive deletes|security administration)|administrator-(?:selected|enabled)|administrator (?:host|write|enablement|grant)|native grant|operation grants?|off by default|defaults? off|selected independently|hostWrites|writes are unavailable/i
const saysWhen = /Restrict commands (?:setting )?is on|without (?:the )?(?:administrator write switch|allowWrites|an administrator write grant)|not (?:the |administrator )?Allow ?writes|need (?:none of them|no administrator grant)/i
/** The sentences that name a stored write setting without saying when it applies. */
const unqualified = (text: string) => text.replaceAll(awxRule, '').split(/(?<=\.)\s+|\\n|\n/).filter(s => setting.test(s) && !saysWhen.test(s))

const result = { stderr: '', exitCode: 0, durationMs: 1, outputBytes: { stdout: 0, stderr: 0 }, timedOut: false, truncated: { stdout: false, stderr: false } }
const readme = ['proxmox-axi', 'technitium-axi', 'ssh-axi']
const skillPath = (tool: Tool) => tool === 'gh-axi' ? 'tools/node_modules/gh-axi/skills/gh-axi/SKILL.md' : tool === 'awx-axi' ? 'tools/skills/awx-axi/SKILL.md' : tool === 'ado-axi' ? 'tools/node_modules/@knowttl/ado-axi/SKILL.md'
  : tool === 'unifi-axi' ? 'tools/node_modules/@knowttl/unifi-axi/dist/SKILL.md' : tool === 'gitea-axi' ? 'tools/node_modules/@knowttl/gitea-axi/generated/SKILL.md'
    : readme.includes(tool) ? `tools/node_modules/@knowttl/${tool}/README.md` : `tools/node_modules/@knowttl/${tool}/skills/${tool}/SKILL.md`

/** Every hosted text a tool's help reaches a caller through, from the shape its CLI prints. */
function emitted(tool: Tool): Record<string, string> {
  const command = toolManifests[tool].commands.find(c => c.command && c.command !== 'home')!.command
  const status = (invocation: { command: string, help: boolean }, doc: object) => hostedStatus(tool, invocation, { ...result, stdout: encode(doc) + '\n' }).stdout
  return {
    home: rewriteSuggestions(encode({ bin: tool, commands: [command], help: [`Run ${tool} --help`] }) + '\n', tool),
    command: rewriteSuggestions(encode({ command, flags: tool === 'technitium-axi' ? ['--limit'] : { limit: 'value' }, examples: [`${tool} ${command}`], help: [`Run ${tool} --help`] }) + '\n', tool),
    text: rewriteSuggestions(`${tool} ${command} [--limit <n>]\n`, tool),
    dropped: rewriteSuggestions(encode({ status: 'unconfigured', help: [`Run ${tool} config path`] }) + '\n', tool),
    view: toolView({ name: tool, status: 'ok', version: toolManifests[tool].version, instances: [] }),
    discovery: rewriteDiscoveryHelp(discoveryHelp(tool), tool),
    command_help: commandHelp(tool),
    skill: loadToolSkill(tool, skillPath(tool)),
    ...tool === 'proxmox-axi' || tool === 'ssh-axi' || tool === 'shodan-axi' ? { status: status({ command: 'home', help: true }, { command: 'home' }) } : {},
    ...tool === 'gh-axi' ? { status: status({ command: 'help', help: true }, { command: 'help' }) } : {},
    ...tool === 'falcon-axi' ? { status: status({ command: 'auth status', help: false }, { scopes: 'native' }), scopes: status({ command: 'scopes', help: false }, { scopes: [] }) } : {},
    ...tool === 'ha-axi' ? { status: haHostedHelp(encode({ description: 'Synthetic', commands: [{ name: 'actions list', effect: 'read', summary: 'Synthetic' }] })) } : {},
    ...tool === 'awx-axi' ? {
      group: rewriteSuggestions('job: Manage jobs\n\nSubcommands:\n  list\n', tool),
      ...Object.fromEntries(['inventory create', 'organization create', 'user token-create', 'api post'].map(c => [c, rewriteSuggestions(`awx-axi ${c} [--name <name>]\n`, tool)])),
    } : {},
  }
}

// Kubernetes keeps its write settings whatever Restrict commands says, so it names them without a condition.
test.each(toolSchema.options.filter(t => t !== 'kubernetes-axi'))('no hosted help of %s names a write setting without saying when it applies', tool => {
  for (const [path, text] of Object.entries(emitted(tool))) {
    expect.soft(text.trim(), path).not.toBe('')
    expect.soft(unqualified(text), path).toEqual([])
  }
})

const promises: [tool: Tool, paths: string[], sentence: string][] = [
  ['awx-axi', ['home', 'group', 'text', 'dropped', 'view', 'discovery', 'skill', 'inventory create', 'organization create', 'user token-create', 'api post'], awxRule],
  ['beyondtrust-axi', ['home', 'command', 'dropped', 'view', 'discovery'], `Writes require administrator-selected exact operations, and deletes Allow deletes, ${applies}.`],
  ['checkpoint-axi', ['home', 'command', 'dropped', 'view', 'discovery'], `administrator-enabled exact operations ${applies}. An event action always needs its exact name selected.`],
  ['hybrid-axi', ['home', 'command', 'text', 'view', 'discovery'], `independently selected administrator-enabled operations ${applies}.`],
  ['shodan-axi', ['status', 'view', 'discovery'], `Confirmed writes need an owner session, a saved write policy, and an administrator grant for each operation ${applies}.`],
  ['tenable-axi', ['home', 'view', 'discovery'], `administrator-enabled operations ${applies}.`],
]
test.each(promises)('%s says when its write settings apply wherever its inventory help is served', (tool, paths, sentence) => {
  const texts = emitted(tool)
  for (const path of paths) expect.soft(texts[path], path).toContain(sentence)
})

test('every corrected sentence is still in its inventory, so a new pin cannot bring an old one back', () => {
  for (const [tool, corrections] of Object.entries(discoveryHelpCorrections) as [Tool, readonly (readonly [string, string])[]][]) {
    const help = toolManifests[tool].discovery.help as string
    for (const [generated] of corrections) expect.soft(help.split(generated).length - 1, `${tool}: ${generated}`).toBe(1)
    expect.soft(unqualified(help), tool).not.toEqual([])
    expect.soft(unqualified(discoveryHelp(tool) as string), tool).toEqual([])
  }
})
