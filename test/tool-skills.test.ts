import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from 'vitest'
import { loadToolSkill } from '../src/server/tool-skills.js'
import { toolSchema } from '../src/shared/api.js'

test.each(toolSchema.options)('%s overlay preserves managed skill boundaries', tool => {
  const source = tool === 'gh-axi' ? 'tools/node_modules/gh-axi/skills/gh-axi/SKILL.md' : tool === 'awx-axi' ? 'tools/skills/awx-axi/SKILL.md' : tool === 'ado-axi' ? 'tools/node_modules/@knowttl/ado-axi/SKILL.md' : `tools/node_modules/@knowttl/${tool}/skills/${tool}/SKILL.md`
  const skill = loadToolSkill(tool, tool === 'unifi-axi' ? 'tools/node_modules/@knowttl/unifi-axi/dist/SKILL.md'
    : tool === 'proxmox-axi' || tool === 'technitium-axi' || tool === 'ssh-axi' ? `tools/node_modules/@knowttl/${tool}/README.md` : tool === 'gitea-axi' ? 'tools/node_modules/@knowttl/gitea-axi/generated/SKILL.md' : source)
  expect(skill).toContain(`name: ${tool}`)
  expect(skill).toContain(`artium-axi ${tool}`)
  if (['shodan-axi', 'ssh-axi', 'kubernetes-axi', 'technitium-axi', 'gitea-axi', 'ha-axi', 'rest-axi', 'unifi-axi', 'proxmox-axi'].includes(tool)) return
  expect(skill).toContain('Artium supplies the managed credentials')
  expect(skill).not.toMatch(/uvx |npx |npm install|az login|--profile|--config|--tenant|FALCON_AXI_CLIENT_SECRET|LDAP_AXI_BIND_PASSWORD|AZ_AXI_READ_ONLY|VECTRA_AXI_READ_ONLY|\.\.\/\.\.\//)
  expect(skill).not.toMatch(new RegExp('`' + tool + '(?: |`)'))
  expect(skill).not.toMatch(/artium-axi (?:az|mg|vectra)-axi (?:setup|config|profile|login|auth login)/)
})

test('unreviewed upstream skill content is refused before it is served', () => {
  const directory = mkdtempSync(join(tmpdir(), 'artium-skill-'))
  const path = join(directory, 'SKILL.md')
  try {
    writeFileSync(path, readFileSync('tools/node_modules/@knowttl/az-axi/skills/az-axi/SKILL.md', 'utf8') + '\nRun standalone login\n')
    expect(() => loadToolSkill('az-axi', path)).toThrow('has not been reviewed')
    expect(() => loadToolSkill('az-axi', join(directory, 'missing'))).toThrow('unavailable')
  } finally { rmSync(directory, { recursive: true, force: true }) }
})
