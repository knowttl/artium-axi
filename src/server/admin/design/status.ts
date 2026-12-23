import type { z } from 'zod'
import type { adminToolSchema, toolSchema } from '../../../shared/api.js'

export type Tone = 'ok' | 'warn' | 'err' | 'info' | 'off' | 'neutral' | 'solid'

const vocabulary = {
  health: { healthy: ['Healthy', 'ok'], failing: ['Failing', 'err'], unchecked: ['Not checked', 'neutral'], checking: ['Checking', 'info'], disabled: ['Disabled', 'off'], 'needs-credential': ['Needs credential', 'warn'] },
  person: { enabled: ['Enabled', 'ok'], disabled: ['Disabled', 'off'], archived: ['Archived', 'neutral'], locked: ['Locked', 'warn'] },
  invitation: { pending: ['Pending', 'info'], expired: ['Expired', 'neutral'], claimed: ['Claimed', 'ok'], revoked: ['Revoked', 'neutral'] },
  grant: { direct: ['Direct', 'neutral'], rule: ['SSO rule', 'info'] },
  level: { none: ['No access', 'off'], read: ['Read only', 'neutral'], write: ['Read/write', 'info'] },
  access: { yes: ['Yes', 'ok'], 'tool-disabled': ['No, tool disabled', 'off'], 'person-disabled': ['No, person disabled', 'off'] },
  token: { active: ['Active', 'ok'], used: ['Used', 'neutral'], paused: ['Paused until creator signs in via SSO', 'warn'], expired: ['Expired', 'neutral'], revoked: ['Revoked', 'neutral'] },
  execution: { running: ['Running', 'info'], completed: ['Completed', 'ok'], failed: ['Failed', 'err'], cancelled: ['Cancelled', 'off'], timed_out: ['Timed out', 'warn'], unknown: ['Unknown', 'warn'] },
  signIn: { password: ['Password', 'neutral'], sso: ['SSO', 'info'], 'break-glass': ['Break-glass', 'warn'], admin: ['Admin', 'solid'] },
} as const satisfies Record<string, Record<string, readonly [string, Tone]>>

type Vocabulary = typeof vocabulary
type StatusDomain = keyof Vocabulary

export const describe = <D extends StatusDomain>(domain: D, state: keyof Vocabulary[D]): { word: string, tone: Tone } => {
  const [word, tone] = vocabulary[domain][state] as readonly [string, Tone]
  return { word, tone }
}
export const statusWord = <D extends StatusDomain>(domain: D, state: keyof Vocabulary[D]) => describe(domain, state).word

export const toolWrites = (tool: { readOnly: boolean, writeAccess: { capable: boolean, enabled: boolean, allowedOperations: string[] } }) =>
  describeWrites(tool.readOnly, tool.writeAccess.capable, (tool.writeAccess.enabled ? tool.writeAccess.allowedOperations.length : 0) || null)

export const rawApiModeWords: Record<z.infer<typeof adminToolSchema>['rawApi']['mode'], { label: string, detail: string }> = {
  off: { label: 'Off', detail: 'Raw API calls are refused.' },
  read: { label: 'Read', detail: 'Raw requests classified as reads are allowed.' },
  'read-writes': { label: 'Read and writes', detail: 'Raw reads are allowed. Raw writes are allowed only for tools with writable raw routes; write gates, operation grants and native confirmation still apply unless the tool opens its raw writes.' },
}

export const toolProducts: Record<z.infer<typeof toolSchema>, { name: string, mark: string }> = {
  'ssh-axi': { name: 'SSH', mark: 'SH' }, 'technitium-axi': { name: 'Technitium DNS', mark: 'TD' }, 'shodan-axi': { name: 'Shodan', mark: 'SD' },
  'gitea-axi': { name: 'Gitea', mark: 'GT' }, 'kubernetes-axi': { name: 'Kubernetes', mark: 'K8' }, 'unifi-axi': { name: 'UniFi', mark: 'UN' },
  'proxmox-axi': { name: 'Proxmox', mark: 'PX' }, 'falcon-axi': { name: 'CrowdStrike Falcon', mark: 'FA' }, 'vectra-axi': { name: 'Vectra', mark: 'VE' },
  'mg-axi': { name: 'Microsoft Graph', mark: 'MG' }, 'ldap-axi': { name: 'LDAP', mark: 'LD' }, 'az-axi': { name: 'Azure', mark: 'AZ' },
  'ado-axi': { name: 'Azure DevOps', mark: 'AD' }, 'awx-axi': { name: 'AWX', mark: 'AW' }, 'gh-axi': { name: 'GitHub', mark: 'GH' },
  'tenable-axi': { name: 'Tenable One', mark: 'TE' }, 'hybrid-axi': { name: 'Hybrid Analysis', mark: 'HA' }, 'checkpoint-axi': { name: 'Check Point Email', mark: 'CP' },
  'beyondtrust-axi': { name: 'BeyondTrust PM Cloud', mark: 'BT' }, 'ha-axi': { name: 'Home Assistant', mark: 'HS' }, 'rest-axi': { name: 'REST APIs', mark: 'RS' },
}

export function toolState(tool: Pick<z.infer<typeof adminToolSchema>, 'enabled' | 'health'>): { word: string, tone: Tone } {
  if (!tool.enabled || tool.health.status === 'disabled') return describe('health', 'disabled')
  const map = { checking: 'checking', ok: 'healthy', error: 'failing', unconfigured: 'needs-credential' } as const
  return describe('health', map[tool.health.status as keyof typeof map] ?? 'unchecked')
}

export function auditOutcome(r: { event: string, outcome: string, exit_code: number | null }): { word: string, tone: Tone } {
  if (r.event === 'run-terminal') return r.outcome === 'completed' && r.exit_code === 0 ? { word: 'completed', tone: 'ok' } : { word: r.outcome === 'completed' ? `completed · exit ${r.exit_code ?? 'unknown'}` : r.outcome, tone: 'err' }
  if (r.event === 'raw-api' || r.event === 'ado-api') return { word: r.outcome, tone: r.outcome === 'allowed' ? 'ok' : 'err' }
  if (r.event === 'transfer') return { word: r.outcome, tone: r.outcome === 'ready' || r.outcome === 'delivery-completed' ? 'ok' : ['preview', 'deleted', 'expired'].includes(r.outcome) ? 'neutral' : 'err' }
  if (r.outcome === 'success') return { word: r.outcome, tone: 'ok' }
  return { word: r.outcome, tone: r.event === 'run-start' ? 'neutral' : 'err' }
}

const setupStates = {
  healthy: { word: 'Healthy', tone: 'ok' }, failing: { word: 'Failing', tone: 'err' }, notSetUp: { word: 'Not set up', tone: 'neutral' },
  needsCredential: { word: 'Needs credential', tone: 'warn' }, readyToTest: { word: 'Ready to test', tone: 'neutral' }, hostChecks: { word: 'Check per host', tone: 'neutral' },
} as const satisfies Record<string, { word: string, tone: Tone }>
type SetupState = keyof typeof setupStates

export const toolSetupState = (t: { enabled: boolean, configured: boolean, health: { errorCode: string | null, checkedAt: number | null } }): SetupState =>
  !t.configured ? (t.enabled ? 'needsCredential' : 'notSetUp') : t.health.errorCode ? 'failing' : t.health.checkedAt !== null ? 'healthy' : 'readyToTest'
export const setupStatus = (name: SetupState): { word: string, tone: Tone } => setupStates[name]
export const describeWrites = (readOnly: boolean, capable: boolean, ops: number | null): { word: string, tone: 'neutral' | 'warn' } =>
  readOnly ? { word: capable ? 'Read-only' : 'Always read-only', tone: 'neutral' } : { word: ops === null ? 'Writes on' : `${ops} operation${ops === 1 ? '' : 's'} on`, tone: 'warn' }
