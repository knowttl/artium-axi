const nm = '/opt/tools/node_modules', bin = `${nm}/.bin`, kt = `${nm}/@knowttl`
export const toolPaths = {
  'ssh-axi': `${kt}/ssh-axi/dist/hosted.js`, 'kubernetes-axi': `${kt}/kubernetes-axi/bin/kubernetes-axi.js`,
  'technitium-axi': `${kt}/technitium-axi/bin/technitium-axi.js`, 'shodan-axi': `${kt}/shodan-axi/bin/shodan-axi.js`,
  'gitea-axi': `${kt}/gitea-axi/dist/cli.js`, 'unifi-axi': `${kt}/unifi-axi/dist/bin.js`, 'proxmox-axi': `${kt}/proxmox-axi/bin/proxmox-axi.mjs`,
  'gh-axi': `${bin}/gh-axi`, 'checkpoint-axi': `${bin}/checkpoint-axi`, 'beyondtrust-axi': `${bin}/beyondtrust-axi`,
  'hybrid-axi': `${bin}/hybrid-axi`, 'tenable-axi': `${bin}/tenable-axi`, 'awx-axi': `${bin}/awx-axi`,
  'falcon-axi': `${kt}/falcon-axi/.typescript-build/src/bin.js`, 'vectra-axi': `${bin}/vectra-axi`,
  'az-axi': `${bin}/az-axi`, 'mg-axi': `${bin}/mg-axi`, 'ldap-axi': `${bin}/ldap-axi`, 'ado-axi': `${bin}/ado-axi`,
  'ha-axi': `${kt}/ha-axi/dist/cli.js`, 'rest-axi': 'rest-axi',
} as const
export const toolSkillPaths = {
  'ssh-axi': `${kt}/ssh-axi/README.md`, 'kubernetes-axi': `${kt}/kubernetes-axi/skills/kubernetes-axi/SKILL.md`,
  'technitium-axi': `${kt}/technitium-axi/README.md`, 'shodan-axi': `${kt}/shodan-axi/skills/shodan-axi/SKILL.md`,
  'gitea-axi': `${kt}/gitea-axi/generated/SKILL.md`, 'unifi-axi': `${kt}/unifi-axi/dist/SKILL.md`,
  'proxmox-axi': `${kt}/proxmox-axi/README.md`, 'gh-axi': `${nm}/gh-axi/skills/gh-axi/SKILL.md`,
  'checkpoint-axi': '/opt/tools/skills/checkpoint-axi/SKILL.md', 'beyondtrust-axi': '/opt/tools/skills/beyondtrust-axi/SKILL.md',
  'hybrid-axi': '/opt/tools/skills/hybrid-axi/SKILL.md', 'tenable-axi': '/opt/tools/skills/tenable-axi/SKILL.md',
  'awx-axi': '/opt/tools/skills/awx-axi/SKILL.md', 'falcon-axi': `${kt}/falcon-axi/skills/falcon-axi/SKILL.md`,
  'vectra-axi': `${kt}/vectra-axi/skills/vectra-axi/SKILL.md`, 'az-axi': `${kt}/az-axi/skills/az-axi/SKILL.md`,
  'mg-axi': `${kt}/mg-axi/skills/mg-axi/SKILL.md`, 'ldap-axi': `${kt}/ldap-axi/skills/ldap-axi/SKILL.md`,
  'ado-axi': `${kt}/ado-axi/SKILL.md`, 'ha-axi': `${kt}/ha-axi/skills/ha-axi/SKILL.md`, 'rest-axi': '',
} as const
const cs = (t: string, sub = '') => `${kt}/${t}/${sub}axi-credential.schema.json`
export const toolCredentialSchemaPaths = {
  'ssh-axi': undefined, 'kubernetes-axi': cs('kubernetes-axi'), 'technitium-axi': cs('technitium-axi'), 'shodan-axi': cs('shodan-axi'),
  'gitea-axi': cs('gitea-axi'), 'unifi-axi': cs('unifi-axi', 'dist/'), 'proxmox-axi': cs('proxmox-axi'), 'gh-axi': undefined,
  'checkpoint-axi': cs('checkpoint-axi'), 'beyondtrust-axi': cs('beyondtrust-axi'), 'hybrid-axi': cs('hybrid-axi'), 'tenable-axi': cs('tenable-axi'),
  'awx-axi': cs('awx-axi'), 'falcon-axi': cs('falcon-axi', '.typescript-build/src/'), 'vectra-axi': cs('vectra-axi'),
  'az-axi': cs('az-axi'), 'mg-axi': cs('mg-axi'), 'ldap-axi': cs('ldap-axi'), 'ado-axi': undefined, 'ha-axi': cs('ha-axi'), 'rest-axi': undefined,
} as const
export const runtimePath = '/opt/tools/node_modules/.bin:/usr/local/bin:/usr/bin:/bin'
export const adoPathPrefix = '/opt/artium/libexec/ado-axi'
export const serverDefaults = { host: '0.0.0.0', port: 8080, database: '/data/artium.db', temporaryDirectory: '/tmp/artium-calls' } as const
export const passwordDefaults = { memoryCost: 65536, timeCost: 3, parallelism: 1, concurrentHashes: 2 } as const
export const tokenDefaults = { accessMs: 3_600_000, familyMs: 43_200_000, ssoFamilyMs: 28_800_000, passwordChangeMs: 600_000 } as const
export const authDefaults = { windowMs: 900_000, usernameAttempts: 5, addressAttempts: 30, counterKeys: 4096, recentAuthMs: 900_000 } as const
export const browserDefaults = { idleMs: 1_800_000, absoluteMs: 43_200_000 } as const
export const ssoDefaults = { transactionMs: 600_000, pendingLimit: 4096 } as const
export const intakeDefaults = { lifetimeMs: 300_000, intervalMs: 2000, pendingLimit: 50, submitAttempts: 5, sweepMs: 30_000 } as const
export const deviceDefaults = { lifetimeMs: 600_000, intervalMs: 5000, pendingLimit: 4096 } as const
export const healthDefaults = { intervalMs: 900_000, retryMs: 60_000, tickMs: 10_000, backgroundCalls: 2, actor: 'system:tool-health' } as const
export const protectedResultLimits = { bytes: 4 * 1024 * 1024, perUser: 4, total: 16, lifetimeMs: 5 * 60 * 1000 } as const
export const runnerLimits = {
  globalCalls: 8, userCalls: 4, admissionWaitMs: 3000, timeoutMs: 60_000, terminationGraceMs: 2_000,
  outputBytesPerStream: 4 * 1024 * 1024, floodBytes: 64 * 1024 * 1024, nodeHeapMiB: 128, pythonAddressSpaceBytes: 512 * 1024 * 1024,
} as const
