import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, expect, test } from 'vitest'
import { instanceFlagRefused, takesInstanceFlag } from '../../shared/instance-flag.js'
import { toolManifests } from '../../shared/tool-manifests.js'
import { renderInstances } from '../../views/pages-tools.js'
import { withInstanceGuidance } from '../tool-skills.js'
import { createAdoAdapter } from './ado.js'
import { createAwxAdapter } from './awx.js'
import { createAzAdapter } from './az.js'
import { createBeyondtrustAdapter } from './beyondtrust.js'
import { createCheckpointAdapter } from './checkpoint.js'
import { createFalconAdapter } from './falcon.js'
import { createGhAdapter } from './gh.js'
import { createGiteaAdapter } from './gitea.js'
import { createHaAdapter } from './ha.js'
import { createHybridAdapter } from './hybrid.js'
import { createKubernetesAdapter } from './kubernetes.js'
import { createLdapAdapter } from './ldap.js'
import { createMgAdapter } from './mg.js'
import { createProxmoxAdapter } from './proxmox.js'
import { createRestAdapter } from './rest.js'
import { createShodanAdapter } from './shodan.js'
import { createSshAdapter } from './ssh.js'
import { createTechnitiumAdapter } from './technitium.js'
import { createTenableAdapter } from './tenable.js'
import { createUnifiAdapter } from './unifi.js'
import { createVectraAdapter } from './vectra.js'

const tmp = mkdtempSync(join(tmpdir(), 'artium-instance-flag-')), log = join(tmp, 'writes.log'), source = { getCredential: async () => ({}) } as never
afterAll(() => rmSync(tmp, { recursive: true, force: true }))
const adapters = [
  createAdoAdapter(source), createAwxAdapter(source), createAzAdapter(source, log), createBeyondtrustAdapter(source, log), createCheckpointAdapter(source, log),
  createFalconAdapter(source, log), createGhAdapter(source), createGiteaAdapter(source, log), createHaAdapter(source, log), createHybridAdapter(source, log),
  await createKubernetesAdapter(source), createLdapAdapter(source), createMgAdapter(source, log), createProxmoxAdapter(source, log),
  createRestAdapter({} as never, {} as never, {}, source), createShodanAdapter(source), createSshAdapter({} as never, log), createTechnitiumAdapter(source, log),
  createTenableAdapter(source, log), createUnifiAdapter(source, log), createVectraAdapter(source, log),
]

test('a tool takes --instance exactly when its adapter has no prepareForCaller, which the run path refuses instance for', () => {
  expect(adapters.map(a => a.name).sort()).toEqual(Object.keys(toolManifests).sort())
  for (const a of adapters) expect(takesInstanceFlag(a.name), a.name).toBe(!a.prepareForCaller)
  expect([...instanceFlagRefused].sort()).toEqual(adapters.filter(a => a.prepareForCaller).map(a => a.name).sort())
})

test('skill and admin guidance recommend --instance only for tools that take it', () => {
  const rest = withInstanceGuidance('# rest-axi\n', 'rest-axi')
  expect(rest).toContain('## Instances\n')
  expect(rest).toContain('ask the user which one to use, reading back the descriptions, and never guess.\nThen pass its name as the `<instance>` argument of `artium-axi rest-axi describe`, `doctor` or `call`.\n')
  expect(rest).not.toContain('--instance')
  expect(withInstanceGuidance('# ssh-axi\n', 'ssh-axi')).toBe('# ssh-axi\n')
  expect(withInstanceGuidance('# gitea-axi\n', 'gitea-axi')).toContain('artium-axi --instance <name> gitea-axi ...')
  const page = (tool: string) => renderInstances({ csrf: 'synthetic-csrf', name: tool, product: tool, panel: { page: `/admin/tools/${tool}`, testGuide: null, rows: [], github: null,
    addInstance: { tool, product: tool, api: `/v1/admin/tools/${tool}`, toolRevision: 1, open: true, awx: false, hasInstances: true, editor: null, roles: [], shadow: false } } }).value
  expect(page('rest-axi')).not.toContain('--instance')
  expect(page('rest-axi')).toContain('artium-axi rest-axi describe &lt;name&gt;')
  expect(page('gitea-axi')).toContain('Calls that omit --instance fail with INSTANCE_REQUIRED')
  expect(page('gitea-axi')).toContain('artium-axi --instance &lt;name&gt; gitea-axi')
})
