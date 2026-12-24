import type { z } from 'zod'
import type { certificateInspectionSchema, githubDeviceRoutes } from '../shared/api.js'
import { evaluateCredentialSchema } from './credential-schema.js'
import { attrs, html, raw, type RawHtml } from './html.js'
import { completePemFields, pemPrefix, readPem } from './pem.js'
import { actionForm, banner, btn, fieldWrap, hid, modal, panel, revisionInput, textArea, textInput, timeEl } from './ui.js'
export { completePemFields, pemPrefix, readPem }

export interface TlsField { path: string, id: string, label: string, help: string, value: string, required: boolean, clearable: boolean, upload?: string }
export interface TlsRemoval { path: string, label: string }
export interface TlsSection {
  legend: string, intro: string, connection: ({ field: TlsField } | { label: string, unsupported: string })[]
  saved: { certificateLabel: string, certificate: string, fingerprintLabel: string, fingerprint: string }
  certificate: { summary: string, open: boolean, note: string, fields: TlsField[] } | null, certificateRemoval: TlsRemoval | null
  pin: { summary: string, fingerprint: TlsField, hostname: { id: string, path: string, label: string, emptyLabel: string, help: string } } | null, pinRemoval: TlsRemoval | null, note: string
}

function renderTlsInput({ path, id, label, help, value, required, clearable, upload }: TlsField): RawHtml {
  const hint = `${id}-hint`, name = `profile.${path}`
  const common = { id, name, 'data-profile-field': path, 'data-profile-type': 'string', 'data-tls-input': '', 'aria-describedby': hint, autocomplete: 'off', required: required || undefined }
  return html`<div class="stack gap-3" data-credential-field="${path}">${fieldWrap({
    label, inputId: id, description: help, descriptionId: hint,
    children: upload ? html`<textarea${attrs({ ...common, rows: 6, spellcheck: 'false', class: 'input mono' })}></textarea>`
      : html`<input${attrs({ ...common, type: 'text', value, class: 'input', 'data-profile-clearable': clearable ? '' : undefined })} />`,
  })}${upload ? fieldWrap({ label: upload, inputId: `${id}-file`, children: html`<input id="${id}-file" type="file" name="${pemPrefix}${name}" data-tls-file="${path}" data-pem-target="${name}" accept=".pem" />` }) : ''}</div>`
}

const renderTlsRemove = (r: TlsRemoval | null) => r ? html`<label class="check"><input type="checkbox" name="removeTls.${r.path}" data-tls-remove="${r.path}" />${r.label}</label>` : raw('')

export function renderCertificateVerification(s: TlsSection): RawHtml {
  const { saved, certificate: cert, pin } = s
  return html`<fieldset class="stack gap-3"><legend>${s.legend}</legend><p class="supporting">${s.intro}</p>
    ${s.connection.map(e => 'field' in e ? renderTlsInput(e.field) : html`<p class="supporting"><strong>${e.label}</strong>: ${e.unsupported}</p>`)}
    <details><summary>${saved.certificateLabel}</summary><pre>${saved.certificate}</pre></details>
    <p class="supporting">${saved.fingerprintLabel}</p><pre>${saved.fingerprint}</pre>
    ${cert ? html`<details${cert.open ? raw(' open') : ''}><summary>${cert.summary}</summary><div class="stack gap-3">${cert.note ? html`<p class="supporting">${cert.note}</p>` : ''}${cert.fields.map(renderTlsInput)}</div></details>` : ''}
    ${renderTlsRemove(s.certificateRemoval)}
    ${pin ? html`<details><summary>${pin.summary}</summary><div class="stack gap-3">${renderTlsInput(pin.fingerprint)}${fieldWrap({
      label: pin.hostname.label, inputId: pin.hostname.id, description: pin.hostname.help, descriptionId: `${pin.hostname.id}-hint`,
      children: html`<select id="${pin.hostname.id}" name="profile.${pin.hostname.path}" data-profile-field="${pin.hostname.path}" data-profile-type="json" data-tls-input="" aria-describedby="${pin.hostname.id}-hint" class="select"><option value="">${pin.hostname.emptyLabel}</option><option value="true">Yes</option><option value="false">No</option></select>`,
    })}</div></details>` : ''}
    ${renderTlsRemove(s.pinRemoval)}${s.note ? html`<p class="supporting">${s.note}</p>` : ''}
  </fieldset>`
}

export interface CredentialControl {
  name: string, id: string, label: string, help: string, secret: boolean, ephemeral: boolean, required: boolean, stored: boolean
  kind: 'select' | 'list' | 'textarea' | 'input', dataType: 'json' | 'list' | 'string', value: string, clearable?: boolean
  emptyLabel?: string, options?: { value: string, label: string, selected: boolean }[], numeric?: 'decimal' | 'integer'
}
export interface CredentialEditorProps { intro: string, schema: Record<string, unknown>, identity: Record<string, unknown>, configured: boolean, controls: CredentialControl[], tls: TlsSection | null }

const parseVal = (v: string, dt?: string) => !v ? null : dt !== 'json' ? v : (() => { try { return JSON.parse(v) } catch { return null } })()

function renderControl(c: CredentialControl, required: boolean, disabled: boolean): RawHtml {
  const { name, id, label, help, dataType } = c, hint = `${id}-hint`
  const pa = { 'data-profile-field': name, 'data-profile-type': dataType, 'data-profile-clearable': c.clearable ? '' : undefined }
  const base = { ...pa, id, name: `profile.${name}`, 'aria-describedby': hint, autocomplete: 'off', required: required || undefined, disabled: disabled || undefined }
  if (c.secret) return fieldWrap({ label, inputId: id, description: help, descriptionId: hint, children: html`<textarea${attrs({ ...base, spellcheck: 'false', rows: 6, class: 'input mono' })}></textarea>` })
  if (c.kind === 'select') return fieldWrap({ label, inputId: id, description: help, descriptionId: hint, children: html`<select${attrs({ ...base, class: 'select' })}><option value="">${c.emptyLabel ?? ''}</option>${(c.options ?? []).map(o => html`<option value="${o.value}"${o.selected ? raw(' selected') : ''}>${o.label}</option>`)}</select>` })
  if (c.numeric) return fieldWrap({ label, inputId: id, description: help, descriptionId: hint, children: html`<input${attrs({ ...base, type: 'number', class: 'input', step: c.numeric === 'decimal' ? 'any' : undefined, value: c.value })} />` })
  const da = { ...pa, 'data-credential-draft': '' }
  if (c.kind === 'input') return textInput({ label, description: help, id, name: `profile.${name}`, value: c.value, autoComplete: 'off', required, disabled, attrs: { ...da, 'data-saved': c.value } })
  return textArea({ label, description: c.kind === 'list' ? `${help} One value per line.` : help, id, name: `profile.${name}`, value: c.value, rows: c.kind === 'list' ? 3 : 6, autoComplete: 'off', spellCheck: c.kind === 'list', required, disabled, attrs: da })
}

export function renderCredentialEditor({ intro, schema, identity, configured, controls, tls }: CredentialEditorProps): RawHtml {
  const init = Object.fromEntries(controls.map(c => [c.name, c.secret ? null : parseVal(c.kind === 'select' ? c.options!.find(o => o.selected)?.value ?? '' : c.value, c.dataType)]))
  const { required, forbidden, sameIdentity } = evaluateCredentialSchema(schema, identity, configured, init)
  const certHidden = forbidden.has('auth') || init.auth !== 'certificate' || !controls.some(c => ['thumbprint', 'thumbprintSha256'].includes(c.name))
  return html`<div class="stack gap-3" data-credential-editor=""><script type="application/json" data-credential-meta="">${raw(JSON.stringify({ schema, identity, configured }).replace(/</g, '\\u003c'))}</script><p class="supporting">${intro}</p>
    ${controls.map(c => {
      const hidden = forbidden.has(c.name), needed = !hidden && required.has(c.name) && !(c.secret && !c.ephemeral && sameIdentity)
      return html`<div${attrs({ 'data-credential-field': c.name, 'data-secret': c.secret ? '' : undefined, 'data-ephemeral': c.ephemeral ? '' : undefined, hidden: hidden || undefined })}><div class="stack gap-1">${renderControl(c, needed, hidden)}${c.stored ? html`<p class="supporting" data-stored-secret="">${sameIdentity ? 'Stored when configured. Leave blank to keep; enter a value to replace.' : 'Identity changed. Enter a new secret before saving.'}</p>` : ''}</div></div>`
    })}
    ${tls ? renderCertificateVerification(tls) : ''}
    <div class="stack gap-3" data-certificate=""${certHidden ? raw(' hidden') : ''}>
      ${fieldWrap({ label: 'Certificate and private key (one PEM file)', inputId: 'credential-certificate-file', children: html`<input id="credential-certificate-file" type="file" name="${pemPrefix}certificatePem" data-certificate-file="" data-pem-target="certificatePem" accept=".pem" />` })}
      ${fieldWrap({ label: 'Or paste certificate and private key', inputId: 'credential-certificate-pem', description: 'Include one certificate and its matching unencrypted private key. The server calculates the fingerprint. Leave blank to keep the stored key and fingerprint, or use the separate fields above.', children: html`<textarea id="credential-certificate-pem" name="certificatePem" data-certificate-pem=""${certHidden ? raw(' disabled') : ''} rows="8" autocomplete="off" spellcheck="false" class="input mono"></textarea>` })}
    </div>
    <details><summary>Advanced: profile schema and requirements</summary><pre>${JSON.stringify(schema, null, 2)}</pre></details>
  </div>`
}

export type GithubDeviceStart = z.infer<typeof githubDeviceRoutes.start.response>
export interface GithubConnectionProps { action: string, toolRevision: number, origin: string, instance: { id: string, name: string, revision: number } | null, connected: { login: string, expiresAt: string | null } | null, expired: boolean }

export function renderGithubConnection({ csrf, action, toolRevision, origin, instance, connected, expired }: GithubConnectionProps & { csrf: string }): RawHtml {
  return panel({
    title: `${connected ? 'Reconnect' : instance ? 'Connect' : 'Add an instance'} with GitHub`, description: `A machine identity for ${instance ? 'this instance' : 'a new instance'}.`,
    children: html`<div class="stack gap-3" data-github-panel="" data-github-action="${action}" data-github-csrf="${csrf}">
      <p>Use a dedicated machine account. This reuses the GitHub CLI OAuth client ID and requests repo, read:org, gist, workflow and project. These broad scopes permit writes outside Artium even while Artium writes are off.</p>
      <p>The non-expiring OAuth token appears as GitHub CLI in GitHub Settings, Applications, Authorized OAuth Apps. Revoke it there. Store and rotate it like every other secret. No automatic refresh is performed. Connecting ${instance ? 'replaces this instance’s credential' : 'saves the new instance'} only after approval.</p>
      ${connected ? html`<p>Connected account: <strong>${connected.login}</strong>. ${connected.expiresAt ? html`Provider expiry: ${timeEl(connected.expiresAt)}` : 'No scheduled expiry.'}</p>` : ''}
      ${expired ? banner({ status: 'error', title: 'The credential expired or was revoked', description: 'Reconnect below.', role: 'alert' }) : ''}
      ${actionForm({
        action, method: 'POST', csrf, attributes: { 'data-connect-github': '' },
        confirmation: { title: `Connect a GitHub account to ${instance ? 'this instance' : 'a new instance'}?`, action: connected ? 'Reconnect' : 'Connect', consequence: `It gets the repo, read:org, gist, workflow and project scopes. ${instance ? 'This replaces its credential' : 'The instance is created'} after authorization.` },
        children: html`<div class="stack gap-3">${instance ? html`${hid('expectedId', instance.id)}${revisionInput(instance.revision)}${hid('instance', instance.name)}` : html`${revisionInput(0)}${textInput({ label: 'Instance name', name: 'instance', autoComplete: 'off', spellCheck: false, required: true, maxLength: 32, pattern: '[a-z0-9][a-z0-9\\-]*' })}`}${hid('expectedToolRevision', toolRevision, 'number')}${textInput({ label: 'GitHub HTTPS origin', name: 'origin', type: 'url', value: origin, required: true })}<div>${btn({ type: 'submit', label: `${connected ? 'Reconnect' : 'Connect'} with GitHub`, variant: 'secondary', icon: 'link' })}</div></div>`,
      })}
      <div data-github-authorization="" hidden><div class="stack gap-2"><p>Open <a class="link" data-github-link="" target="_blank" rel="noopener noreferrer"></a> and enter:</p><p class="github-code"><span data-github-code=""></span></p><p><span data-github-status="" role="status"></span></p><div>${btn({ type: 'button', label: 'Cancel connection', variant: 'ghost', size: 'sm', ariaDisabled: true, attrs: { 'data-cancel-github': '' } })}</div></div></div>
      ${instance ? html`<p class="supporting">Alternatively, choose token or github-app below to replace the credential using another method.</p>` : ''}
    </div>`,
  })
}

export type CertificateInspection = z.infer<typeof certificateInspectionSchema>
export interface TrustOptions { fills: boolean, caOption: string }

export const renderCertificateInspectionDialog = ({ csrf, path, name, trust }: { csrf: string, path: string, name: string, trust: TrustOptions }) =>
  modal('certificate-inspection', `Inspect certificate for ${name}`,
    html`${banner({ status: 'warning', role: 'alert', title: 'Compare the fingerprint before trusting', description: 'Trust is only as safe as the network path when this certificate was fetched. A certificate presented during interception would be trusted too. Compare the full SHA-256 fingerprint with the one shown by the appliance.' })}<div data-inspection-body=""></div>`,
    btn({ type: 'button', label: 'Close', variant: 'ghost', attrs: { 'data-close-certificate': '' } }),
    { cls: 'modal-wide', extra: { 'data-csrf': csrf, 'data-path': path, 'data-trust-fills': String(trust.fills), 'data-trust-ca-option': trust.caOption } })
