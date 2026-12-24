import { readSuccessfulTestHealth, readTestResponse, structuredDiagnostic } from '../shared/diagnostic.js'
import { errors } from '../shared/errors.js'
import type { CertificateInspection, GithubDeviceStart } from './credentials.js'
import { completePemFields } from './pem.js'
import { requestReauth } from './reauth.js'
import type { AccessEffectShape } from './role-access-changes.js'
import { changedControls, validateSelections, type ConfirmDiscardOthers } from './tracked-form.js'
import type { Confirmation } from './ui.js'

export const confirmationEvent = 'artium-confirm', claimLinkEvent = 'artium-claim-link', toastEvent = 'artium-toast', successKey = 'artium-toast'
export const testOutcomeKey = () => 'credential-test:' + location.pathname

/**
 * `access` is the access change's preview: the dialog shows it once it arrives and only then lets the person confirm. It resolves to null when the preview failed, which closes the dialog.
 * `stale` says the effect changed since the person last confirmed it.
 */
export interface ConfirmationRequest { title: string, consequence: string, action: string, typedName: string, resolve: (typedName: string | null) => void, access?: { effect: Promise<AccessEffectShape | null>, stale: boolean } }
export interface TestHealth { status: string, checkedAt: number | null, errorCode: string | null, diagnostic?: unknown }
export interface TestOutcome { message: string, detail?: string, health?: TestHealth, summary?: string }
export type Report = (text: string, reload?: boolean, code?: string) => void
type Control = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
type Body = Record<string, unknown>
export interface SubmitRequest {
  form: HTMLFormElement, submitter: HTMLButtonElement | null, action: string, method: string, confirmation?: Confirmation, token?: string
  successUrl?: string, successMessage?: string, claimLink?: boolean, onSuccess?: (r: Response) => Promise<void>, bodyFrom?: (f: FormData) => Body
  saveTool?: string, retestUrl?: string, showTest?: (o: TestOutcome) => void, showInspection?: (i: CertificateInspection) => void
  showDevice?: (c: GithubDeviceStart, report: Report) => Promise<void>, report: Report, confirmDiscardOthers?: ConfirmDiscardOthers
}

export const storeTestOutcome = (o: TestOutcome) => sessionStorage.setItem(testOutcomeKey(), JSON.stringify({ diagnosticVersion: 1, ...o }))
const jsonHeaders = { 'Content-Type': 'application/json', Accept: 'application/json' }

const wasEdited = (i: HTMLInputElement) => { const c = i.cloneNode() as HTMLInputElement; c.defaultValue = `${c.value} `; return c.value !== c.defaultValue }

function applyProfile(form: HTMLFormElement, fields: FormData, edited: Set<string>, body: Body): string | null {
  const inputs = Array.from(form.querySelectorAll<Control>('[data-profile-field]')); if (!inputs.length) return null
  const endpointChanged = Array.from(form.querySelectorAll<HTMLInputElement>('[data-profile-field="origin"], [data-profile-field="url"]'))
    .some(ep => fields.has(ep.name) && fields.get(ep.name) !== (ep.dataset.saved ?? ep.defaultValue))
  const value: Record<string, any> = Object.create(null)
  for (const i of inputs) {
    delete body[i.name]
    const raw = fields.get(i.name) as string | null, clearable = i.hasAttribute('data-profile-clearable')
    if (raw === null || raw === '' && !clearable || i instanceof HTMLInputElement && clearable && endpointChanged && !edited.has(i.name)) continue
    const path = i.hasAttribute('data-tls-input') ? i.dataset.profileField!.split('.') : [i.dataset.profileField!]
    const key = path.pop()!, parent = path.reduce((n, k) => n[k] ??= Object.create(null), value)
    try { parent[key] = raw === '' ? null : i.dataset.profileType === 'list' ? raw.split(/\r?\n/).map(l => l.trim()).filter(Boolean) : i.dataset.profileType === 'json' ? JSON.parse(raw) : raw }
    catch { return `Enter valid JSON in ${i.dataset.profileField}.` }
  }
  for (const r of form.querySelectorAll<HTMLInputElement>('[data-tls-remove]')) { delete body[r.name]; if (fields.has(r.name)) value[r.dataset.tlsRemove!] = null }
  delete body.certificatePem; const cert = fields.get('certificatePem'); if (cert) value.certificatePem = cert
  body.value = value; return null
}

async function retestConnection(url: string, csrf: unknown): Promise<TestOutcome | { redirect: string }> {
  let res: Response
  try { res = await fetch(url, { method: 'POST', headers: { ...jsonHeaders, 'X-Artium-Retest': '1' }, body: JSON.stringify({ _csrf: csrf }) }) }
  catch { return { message: 'Connection test: Could not reach the artium admin server. Run Test connection again.' } }
  if (res.redirected) return { redirect: res.url }
  const st = ` HTTP ${res.status}.`; let result
  try { result = await res.json() } catch (e) {
    return { message: e instanceof SyntaxError ? `Connection test: response was not valid JSON.${st} Check the server or proxy response format. Run Test connection again.`
      : `Connection test: response body could not be read.${st} Check the connection for an interrupted response. Run Test connection again.` }
  }
  if (res.ok) { const health = readSuccessfulTestHealth(result); return health ? { message: 'Connected', health } : { message: `Connection test: response did not match the connection-test format.${st} Check server and client version compatibility. Run Test connection again.` } }
  const raw = result?.error?.code, code = typeof raw === 'string' && Object.hasOwn(errors, raw) ? raw as keyof typeof errors : undefined, d = structuredDiagnostic(result?.error?.diagnostic, 'structured')
  const detail = [code && `Error code: ${code}.`, d?.toolCode && `Code: ${d.toolCode}.`, d?.transportCode && `Transport: ${d.transportCode}.`, d?.providerCode && `Provider: ${d.providerCode}.`].filter(Boolean).join(' ')
  return { message: `Connection test:${st}` + (code ? ` ${errors[code].message}` : ' Server error code unavailable.') + (d?.stage ? ` Failed step: ${d.stage}.` : '') + (d?.upstreamStatus === undefined ? '' : ` Upstream HTTP ${d.upstreamStatus}.`) + (d?.trust ? ` Certificate trust: ${d.trust}.` : '') + ' Run Test connection again.', detail: detail || undefined }
}

async function deliver(action: string, method: string, body: Body, signal?: AbortSignal): Promise<Response | null> {
  const go = () => fetch(action, { method, headers: jsonHeaders, body: JSON.stringify(body), signal })
  let response = await go()
  if (response.status === 428 && response.headers.get('x-artium-confirmation')) { body._confirm = response.headers.get('x-artium-confirmation'); response = await go() }
  if (response.status === 401 && !response.redirected && (await response.clone().json() as { error: { code: string } }).error.code === 'REAUTH_REQUIRED') {
    if (signal?.aborted || !await requestReauth(body._csrf)) return null
    response = await go()
  }
  return response
}

type Preview = { effect: AccessEffectShape } | { failure: Response } | { redirect: string } | null
const confirmFields = ['_confirm', '_confirmName', '_confirmTitle', '_confirmAction', '_confirmText']
// The twin takes the save's own input. It is not a confirmation route and its input is strict, so the confirmation fields stay out.
// Cancelling the confirmation aborts the preview, which then answers null and shows nothing.
async function previewAccess(url: string, body: Body, signal: AbortSignal): Promise<Preview> {
  try {
    const response = await deliver(url, 'POST', Object.fromEntries(Object.entries(body).filter(([k]) => !confirmFields.includes(k))), signal)
    if (!response || signal.aborted) return null
    if (response.redirected) return { redirect: response.url }
    // A refused preview closes the confirmation, which aborts the request, so the refusal is read before that can cut it off.
    return response.ok ? { effect: await response.json() as AccessEffectShape } : { failure: new Response(await response.arrayBuffer(), { status: response.status, headers: response.headers }) }
  } catch (e) { if (signal.aborted) return null; throw e }
}
const staleEffect = async (response: Response) => response.status === 409 ? (await response.clone().json() as { error: { code: string, accessEffect?: AccessEffectShape } }).error : undefined

function askConfirmation(confirmation: Confirmation, access?: ConfirmationRequest['access']) {
  return new Promise<string | null>(resolve => document.dispatchEvent(new CustomEvent(confirmationEvent, { cancelable: true, detail: { action: confirmation.action, title: confirmation.title, consequence: confirmation.consequence, typedName: confirmation.typedName ?? '', resolve, access } satisfies ConfirmationRequest })))
}

const listed = (names: string[]) => `${names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names[0]} ${names.length > 1 ? 'were' : 'was'}`
const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)

async function reportFailure(response: Response, report: Report, prefix = '') {
  const { error } = await response.json() as { error: { message: string, next: string, code: string } }
  report(`${prefix}${error.message} ${error.next}`, Boolean(prefix) || error.code === 'REVISION_CONFLICT', error.code)
}

const partValue = (el: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement) =>
  el.dataset.type === 'boolean' && el instanceof HTMLInputElement ? el.checked : el.dataset.type === 'number' ? Number(el.value) : el.value

// Each changed part is saved through its own route before the form's own route, threading the record revision between calls.
// A part tied to a tool the same save removes is skipped, because removing the grant also drops that access.
async function submitParts(form: HTMLFormElement, parts: HTMLFieldSetElement[], main: { action: string, method: string, body: Body }, report: Report, leave: () => void) {
  const changed = changedControls(form)
  const removed = (p: HTMLFieldSetElement) => p.dataset.tool !== undefined && form.querySelector<HTMLInputElement>(`input[name=tools][value="${CSS.escape(p.dataset.tool)}"]`)?.checked === false
  const steps = parts.filter(p => changed.some(c => p.contains(c)) && !removed(p)).map(p => ({
    name: p.dataset.part!, action: p.dataset.action!, method: p.dataset.method!,
    body: { ...Object.fromEntries(Array.from(p.querySelectorAll<Control>('[name]'), el => [el.name, partValue(el)])), _confirm: p.dataset.confirmToken } as Body,
  }))
  if (changed.some(c => !parts.some(p => p.contains(c)))) steps.push({ name: form.dataset.part!, ...main })
  let revision = main.body.expectedRevision
  for (const [i, step] of steps.entries()) {
    const body = { ...step.body, _csrf: main.body._csrf, expectedRevision: revision }
    const saved = i ? `${sentence(listed(steps.slice(0, i).map(s => s.name)))} saved. ` : '', unsaved = sentence(listed(steps.slice(i).map(s => s.name)))
    try {
      const response = await deliver(step.action, step.method, body)
      if (!response) return saved ? report(`${saved}${unsaved} not saved because the confirmation was cancelled. Reload latest to see what was saved.`, true) : undefined
      if (response.redirected) return saved ? report(`${saved}${unsaved} not saved. Reload latest to see what was saved.`, true) : location.assign(response.url)
      if (!response.ok) return await reportFailure(response, report, saved && `${saved}${unsaved} not saved. `)
      revision = (await response.json() as { revision?: number }).revision ?? revision
    } catch (e) {
      if (!saved) throw e
      const later = steps.slice(i + 1).map(s => s.name)
      return report(`${saved}${sentence(step.name)} could not be confirmed.${later.length ? ` ${sentence(listed(later))} not saved.` : ''} Reload latest to see what was saved.`, true)
    }
  }
  sessionStorage.setItem(successKey, 'Changes saved.')
  leave(); location.reload()
}

export async function submitForm(req: SubmitRequest) {
  const { form, submitter, action, method, confirmation, token, successUrl, successMessage, claimLink, onSuccess, bodyFrom, saveTool, retestUrl, showTest, showInspection, showDevice, report, confirmDiscardOthers } = req
  const button = submitter ?? form.querySelector<HTMLButtonElement>('button:not([form]):not([type=button]):not([type=reset])')!
  if (document.querySelector('form[data-submit-pending]') || button.disabled) return
  form.setAttribute('data-submit-pending', ''); button.disabled = true
  const reloads = !showTest && !showInspection && !showDevice && !claimLink && !onSuccess
  try {
    const fields = new FormData(form)
    const edited = new Set(Array.from(form.querySelectorAll<HTMLInputElement>('input[data-profile-clearable]')).filter(wasEdited).map(i => i.name))
    const typed = Array.from(form.querySelectorAll<Control>('[data-type]'), i => ({ el: i, name: i.name, value: i.value, type: i.dataset.type, checked: i instanceof HTMLInputElement && i.type === 'checkbox' ? i.checked : undefined }))
    const invalidPem = form.querySelector('[data-credential-editor]') ? await completePemFields(fields) : undefined
    const body: Body = bodyFrom ? { _csrf: fields.get('_csrf'), ...bodyFrom(fields) } : Object.fromEntries(fields)
    const invalidProfile = applyProfile(form, fields, edited, body)
    const testUrl = saveTool && fields.has('testAfterSave') ? `/v1/admin/tools/${saveTool}/instances/${form.dataset.saveInstance || body.name}/test` : undefined
    if (saveTool) delete body.testAfterSave
    if (invalidPem) return report(invalidPem)
    report(''); showTest?.({ message: '' })
    if (!validateSelections(form)) return
    let invalid = invalidProfile
    const parts = Array.from(form.querySelectorAll<HTMLFieldSetElement>('fieldset[data-subrequest]')), inPart = (el: Element) => parts.some(p => p.contains(el))
    for (const { name, value, type, checked } of typed.filter(t => !inPart(t.el))) {
      if (invalid) break
      if (type === 'boolean') body[name] = checked ?? (value === 'true')
      else if (type === 'number') body[name] = Number(value)
      else if (type === 'array') body[name] = fields.getAll(name)
      else if (type === 'lines') body[name] = value.split(/\r?\n/).map(l => l.trim()).filter(Boolean)
      else if (type === 'json') { try { body[name] = JSON.parse(value) } catch { invalid = `Enter valid JSON in ${name}.` } }
    }
    if (invalid) return report(invalid)
    let leave = () => {}
    if (reloads && confirmDiscardOthers) {
      const confirmed = await confirmDiscardOthers(form, button)
      if (!confirmed) { button.disabled = false; button.focus(); return }
      leave = confirmed
    }
    for (const el of parts.flatMap(p => Array.from(p.querySelectorAll<Control>('[name]')))) delete body[el.name]
    const previewing = new AbortController(), previewUrl = form.dataset.accessPreview, preview = previewUrl ? previewAccess(previewUrl, body, previewing.signal) : undefined
    const cancelled = async () => {
      const dlg = document.getElementById('confirmation') as HTMLDialogElement
      if (dlg.open) await new Promise(r => dlg.addEventListener('close', r, { once: true }))
      button.disabled = false; button.focus()
    }
    if (confirmation) {
      const typedName = await askConfirmation(confirmation, preview && { effect: preview.then(p => p && 'effect' in p ? p.effect : null, () => null), stale: false })
      if (typedName === null) previewing.abort()
      const previewed = await preview
      if (previewed && 'redirect' in previewed) return location.assign(previewed.redirect)
      if (previewed && 'failure' in previewed) { await cancelled(); return await reportFailure(previewed.failure, report) }
      if (typedName === null || previewed === null) return await cancelled()
      body._confirm = token; if (confirmation.typedName) body._confirmName = typedName
      for (const n of ['_confirmTitle', '_confirmAction', '_confirmText']) delete body[n]
      if (previewed) body.accessFingerprint = previewed.effect.fingerprint
    }
    if (parts.length) return await submitParts(form, parts, { action, method, body }, report, leave)
    let response = await deliver(action, method, body)
    // The effect changed between the preview and the save, so nothing was saved: the same dialog shows the new effect and the save goes again only once it is confirmed.
    for (let error = preview && response && await staleEffect(response); confirmation && error?.code === 'ACCESS_PREVIEW_STALE' && error.accessEffect; error = response && await staleEffect(response)) {
      const fresh = error.accessEffect, typedName = await askConfirmation(confirmation, { effect: Promise.resolve(fresh), stale: true })
      if (typedName === null) return await cancelled()
      body.accessFingerprint = fresh.fingerprint; if (confirmation.typedName) body._confirmName = typedName
      response = await deliver(action, method, body)
    }
    if (!response) return
    if (response.redirected) return location.assign(response.url)
    if (showTest) {
      const { error, health } = await readTestResponse(response)
      showTest({ message: response.ok ? 'Test passed.' : 'Test failed.', health, summary: error ? `${error.message} ${error.next}` : '' })
      if (error) report(`${error.message} ${error.next}`, error.code === 'REVISION_CONFLICT', error.code)
      return
    }
    if (!response.ok) {
      const { error } = await response.clone().json() as { error: { code: string } }
      // A form saved with a preview fingerprint names the page that shows its preview again with the new effect.
      if (error.code === 'ACCESS_PREVIEW_STALE' && form.dataset.staleUrl) return location.assign(form.dataset.staleUrl)
      return await reportFailure(response, report)
    }
    if (showDevice) return await showDevice(await response.json() as GithubDeviceStart, report)
    if (showInspection) return showInspection(await response.json() as CertificateInspection)
    if (retestUrl) {
      report('Certificate trusted. Testing connection…')
      const outcome = await retestConnection(retestUrl, body._csrf)
      if ('redirect' in outcome) location.assign(outcome.redirect); else { storeTestOutcome(outcome); leave(); location.reload() }
      return
    }
    if (saveTool) {
      const { normalizations = [] } = await response.json() as { normalizations?: { field: string, reason: string }[] }
      const tested = testUrl ? await fetch(testUrl, { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ _csrf: body._csrf }) }).catch(() => undefined) : undefined
      if (tested?.redirected) return location.assign(tested.url)
      const res = tested ? await readTestResponse(tested).catch(() => undefined) : undefined
      let message = !testUrl ? 'Saved.' : !res ? 'Saved. Test could not complete. Run Test connection again.' : res.error ? `Saved. Test failed. ${res.error.message} ${res.error.next}` : 'Saved. Test passed.'
      for (const { field, reason } of normalizations) message += ` ${field}: ${reason}.`
      storeTestOutcome({ message, detail: res?.error && `Error code: ${res.error.code}.`, health: res?.health, summary: res?.error ? `${res.error.message} ${res.error.next}` : '' })
      leave(); return location.reload()
    }
    if (claimLink) {
      const { claimPath } = await response.json() as { claimPath: string }
      form.closest('dialog')!.close(); document.dispatchEvent(new CustomEvent(claimLinkEvent, { detail: new URL(claimPath, location.origin).href })); return
    }
    if (onSuccess) return await onSuccess(response)
    const destination = successUrl?.includes('{id}') ? successUrl.replace('{id}', encodeURIComponent((await response.json() as { id: string }).id)) : successUrl
    sessionStorage.setItem(successKey, successMessage || 'Change saved.'); leave()
    if (destination) location.assign(destination); else location.reload()
  } catch { report('Request could not complete. Reload the page to check the current state before trying again.') }
  finally { button.disabled = false; form.removeAttribute('data-submit-pending') }
}
