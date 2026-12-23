import type Database from 'better-sqlite3'
import type { FastifyReply } from 'fastify'
import type { BrowserSession } from '../auth/sessions.js'
import { listUserSessions } from '../auth/user-sessions.js'
import { toolProducts } from './design/status.js'
import { sessionsProps } from './session-card.js'
import { transferLimits, transferWarning, transferWarningFor } from '../../shared/api.js'
import { accessModel, type AccessModel } from '../store/role-access.js'
import type { AccessCheckContext } from './access-check.js'
import { accountAccess } from './person-access.js'
import type { AccountGuideProps, AccountProps } from '../../views/account.js'
import { accountTokens } from './delegated-tokens.js'
import { stmt } from './forms.js'

const hosts = [['claude', 'Claude'], ['codex', 'Codex'], ['opencode', 'OpenCode'], ['pi', 'Pi']] as const
const savingTools = ['hybrid-axi', 'checkpoint-axi', 'mg-axi', 'beyondtrust-axi']
const shellQuote = (v: string) => "'" + v.replaceAll("'", "'\"'\"'") + "'"

// Outside shadow a person's one role is the new model's, also while a paused trial lets the old model decide.
export const accountRoles = (db: Database.Database, current: BrowserSession): string[] => accessModel(db) !== 'shadow'
  ? (stmt(db, 'SELECT roles.name FROM roles JOIN users ON users.role_id = roles.id WHERE users.id = ?').all(current.user_id) as { name: string }[]).map(r => r.name)
  : (stmt(db, 'SELECT DISTINCT roles.name FROM roles JOIN user_roles ON roles.id = user_roles.role_id WHERE user_roles.user_id = ? ORDER BY roles.name').all(current.user_id) as { name: string }[]).map(r => r.name)

const accessNote: Record<AccessModel, string | null> = { shadow: null, trial: null, final: null, 'trial-paused': 'The access trial is paused, so the old access model decides. Where it gives less than your role, that is shown beside the row.' }

export async function accountProps(db: Database.Database, current: BrowserSession, reply: FastifyReply, origin: string, accessCheck: AccessCheckContext): Promise<AccountProps> {
  const csrf = reply.generateCsrf(), adapters = accessCheck.adapters, roles = accountRoles(db, current)
  const rows = await accountAccess(accessCheck, current.user_id)
  // Outside shadow the saving guidance follows what the Account page lists, so it names no tool the person cannot use.
  const tools = accessModel(db) === 'shadow'
    ? stmt(db, 'SELECT DISTINCT tools.name, tools.enabled FROM tools JOIN role_tools ON role_tools.tool = tools.name JOIN user_roles ON user_roles.role_id = role_tools.role_id WHERE user_roles.user_id = ? ORDER BY tools.name').all(current.user_id) as { name: keyof typeof toolProducts }[]
    : [...new Set(rows.map(r => r.toolId as keyof typeof toolProducts))].sort().map(name => ({ name }))
  const transfers = stmt(db, "SELECT tool, artifact_type, artifact_selector, archive_bytes, archive_sha256, outcome, client_save_outcome, native_journal_result, EXISTS(SELECT 1 FROM audit AS delivery WHERE delivery.transfer_id = prior.transfer_id AND delivery.outcome = 'delivery-completed') AS delivered FROM audit AS prior WHERE event = 'transfer' AND user_id = ? AND NOT EXISTS (SELECT 1 FROM audit AS later WHERE later.transfer_id = prior.transfer_id AND later.id > prior.id) ORDER BY id DESC LIMIT 20").all(current.user_id) as { tool: string, artifact_type: string, artifact_selector: string, archive_bytes: number | null, archive_sha256: string | null, outcome: string, client_save_outcome: string, native_journal_result: string | null, delivered: number }[]
  const has = (n: string) => tools.some(t => t.name === n), sso = current.source === 'sso' ? ' --sso' : '', saved = tools.filter(t => savingTools.includes(t.name))
  const download = `export ARTIUM_AXI_URL=${shellQuote(origin)}\ncurl --fail --output artium-axi.mjs "$ARTIUM_AXI_URL/cli/artium-axi.mjs" &&\ncurl --fail --output artium-axi.mjs.sha256 "$ARTIUM_AXI_URL/cli/artium-axi.mjs.sha256" &&\nsha256sum --check artium-axi.mjs.sha256 &&\nchmod 755 artium-axi.mjs`
  const signIn = `${current.source === 'sso' ? './artium-axi.mjs login --sso' : './artium-axi.mjs login --username ' + shellQuote(current.username)}\n./artium-axi.mjs tools`
  const signInHelp = current.source === 'sso'
    ? 'Open the displayed /device URL in any browser, enter your terminal code, choose your sign-in provider and review the requesting IP and time. Approve only a request you started on a device you control. Choose “This wasn\'t me” for an unexpected request. Codes expire after 10 minutes; CLI access ends after 8 hours and requires a new sign-in. This works on headless and SSH hosts without enabling an identity provider device-code grant.'
    : 'Login prompts for your password without displaying it. If a temporary password must be changed, run ./artium-axi.mjs passwd, then sign in again.'
  const guide: AccountGuideProps = {
    cli: { download, signIn, signInHelp, hosts: hosts.map(([id, label]) => ({ id, label, command: `./artium-axi.mjs setup --host ${id}` })) },
    saving: saved.length ? {
      tools: saved.map(t => toolProducts[t.name].name).join(', '),
      paragraphs: [
        [has('hybrid-axi') || has('checkpoint-axi') ? transferWarning : transferWarningFor(has('beyondtrust-axi') ? 'policy.download' : 'mail.message.export')],
        ['Use the local CLI on a dedicated controlled Linux analysis client. The browser provides guidance and metadata only. Artifact bytes are never saved, rendered, opened or executed here. Downloads require administrator selection of the requested write operation and a configured dedicated artifact mount.'],
        ['Run ', { code: 'artium-axi download --help' }, ` for preview and explicit save commands. Choose a new absolute destination in a dedicated private directory (mode 0700), with no symlink components. Review type, exact selector, local destination, the ${transferLimits.artifactBytes / 1024 ** 2} MiB limit (50 MiB for Check Point, Graph and BeyondTrust) and exact expiry before executing. Limits are ${transferLimits.reservationsPerUser} reservation per user, ${transferLimits.reservations} globally and ${transferLimits.reservedBytes / 1024 ** 3} GiB total artifact capacity. The ten-minute deadline includes generation and retrieval. There is no resume or automatic retry.`],
        ['After preview, repeat the exact selection and destination with ', { code: '--transfer <transferId> --execute --confirm <exact-confirm>' }, '. The CLI reports archive size, archive SHA-256 and local save outcome. Server delivery completion is separate from upstream success and verified saving. Missing verified-save receipt remains unconfirmed. Absolute local paths are not stored by the server.'],
      ],
      sections: [
        ...(has('hybrid-axi') ? [{ title: 'Hybrid Analysis archive saving', before: [], command: `artium-axi download --operation report-download-bin --selector <report-id> --type bin --destination /controlled/artifacts/new-archive.bin${sso}`, after: [['HTTP 403 with KEY_LEVEL_RESTRICTED requires vetted-account download access. PERMISSION_DENIED with unknown key level does not prove restriction. Administrator write settings cannot grant upstream entitlement. Never retry another key or route.']] }] : []),
        ...(has('checkpoint-axi') ? [{ title: 'Check Point email and attachment saving', before: [['Select email.download (type email or original), attachment.download (type attachment; selector entity-id/attachment-id) or attachment.download-all (type zip). Each requires its own administrator selection. Check Point uses host-owned confirmation and evidence, a 50 MiB cap, mandatory upstream SHA-256 and independent host byte verification. It has no native download journal. Scope and email/ZIP hash availability remain uncommissioned; ZIP responses may be partial.']], command: `artium-axi download --operation email.download --selector <entity-id> --type email --destination /controlled/artifacts/new-message.eml${sso}`, after: [] }] : []),
        ...(has('mg-axi') ? [{ title: 'Microsoft Graph mail saving', before: [[`${transferWarningFor('mail.message.export')} Select mail.message.export with type mime and selector mailbox/message-id, or mail.attachment.save with type attachment and selector mailbox/message-id/attachment-id. Each requires the mail pack, application sign-in, its exact administrator-selected operation and scoped Exchange Application Mail.Read. Host-owned confirmation binds the destination and selection; native journal and SHA-256 are verified before retrieval. Audit selectors are hashed.`]], command: `artium-axi download --operation mail.message.export --selector <mailbox>/<message-id> --type mime --destination /controlled/artifacts/new-message.eml${sso}`, after: [] }] : []),
        ...(has('beyondtrust-axi') ? [{ title: 'BeyondTrust endpoint content saving', before: [['Select computer.log.download, policy.download or policy.revision.download with type content and a UUID selector; api-definition.download uses type yaml and selector api. Each operation requires administrator selection. Host-owned confirmation binds the destination and selection; native SHA-256 and bytes are independently verified, with no native download journal. Maximum 50 MiB; save only.']], command: null, after: [] }] : []),
      ],
      transfers: transfers.map(r => ({ tool: r.tool, type: r.artifact_type, selector: r.artifact_selector, bytes: String(r.archive_bytes ?? 'Unknown'), sha256: r.archive_sha256 ?? 'Unknown', native: r.tool === 'checkpoint-axi' || r.tool === 'beyondtrust-axi' ? 'Host-owned evidence; no native journal' : r.native_journal_result ?? 'Unknown', delivered: r.delivered ? 'Completed' : 'Unconfirmed', outcome: r.outcome, receipt: r.client_save_outcome })),
    } : null,
  }
  const access = { roleName: roles.length === 1 ? roles[0]! : null, rows, note: accessNote[accessModel(db)] }
  return { csrf, guide, access, tokens: accountTokens(db, current, adapters, new Set(rows.map(r => `${r.toolId}\0${r.target}`))), sessions: sessionsProps(csrf, '/v1/account/sessions', listUserSessions(db, current.user_id, current.family_id).sessions) }
}
