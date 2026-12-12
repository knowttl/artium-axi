import type { CertificateInspection, GithubDeviceStart } from './credentials.js'
import { completePemFields } from './pem.js'
import { requestReauth } from './reauth.js'
import type { Confirmation } from './ui.js'

const stages = new Set(['configuration', 'token acquisition', 'DNS', 'TCP', 'TLS', 'authentication', 'response', 'tool run'])
const cachePreserving = new Set(['TOO_MANY_CALLS', 'RUNNER_CLOSED', 'TOKEN_INVALID', 'TOKEN_EXPIRED', 'USER_DISABLED', 'ADMIN_REQUIRED', 'REAUTH_REQUIRED'])
export const leavesCachedHealth = (code: string | null | undefined) => cachePreserving.has(code ?? '')
export const confirmationEvent = 'artium-confirm', claimLinkEvent = 'artium-claim-link', toastEvent = 'artium-toast', successKey = 'artium-toast'
export const testOutcomeKey = () => 'credential-test:' + location.pathname

export interface ConfirmationRequest { title: string, consequence: string, action: string, typedName: string, resolve: (typedName: string | null) => void }
export interface TestHealth { status: string, checkedAt: number | null, errorCode: string | null, diagnostic?: unknown }
export interface TestOutcome { message: string, health?: TestHealth, summary?: string }
export type Report = (text: string, reload?: boolean) => void
type Control = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
type Body = Record<string, unknown>
export interface SubmitRequest {
  form: HTMLFormElement, submitter: HTMLButtonElement | null, action: string, method: string, confirmation?: Confirmation, token?: string
  successUrl?: string, successMessage?: string, claimLink?: boolean, onSuccess?: (r: Response) => Promise<void>, bodyFrom?: (f: FormData) => Body
  saveTool?: string, retestUrl?: string, showTest?: (o: TestOutcome) => void, showInspection?: (i: CertificateInspection) => void
  showDevice?: (c: GithubDeviceStart, report: Report) => Promise<void>, report: Report
}

export function structuredDiagnostic(input: unknown) {
  if (!input || typeof input !== 'object') return undefined
  const d = input as Record<string, unknown>
  if (typeof d.stage !== 'string' || !stages.has(d.stage)) return undefined
  return {
    stage: d.stage, toolCode: typeof d.toolCode === 'string' ? d.toolCode : undefined, providerCode: typeof d.providerCode === 'string' ? d.providerCode : undefined,
    transportCode: typeof d.transportCode === 'string' ? d.transportCode : undefined, upstreamStatus: typeof d.upstreamStatus === 'number' ? d.upstreamStatus : undefined,
    trust: d.trust === 'self-signed' || d.trust === 'untrusted' ? d.trust : undefined,
    checkedAt: typeof d.checkedAt === 'number' && Number.isSafeInteger(d.checkedAt) ? d.checkedAt : undefined,
  }
}

export const diagnosticText = (detail: unknown) => {
  const s = structuredDiagnostic(detail)
  return s ? [s.stage, s.toolCode, s.transportCode, s.providerCode, s.upstreamStatus, s.trust].filter(v => v !== undefined).join('\n') : 'Details unavailable.'
}
export const storeTestOutcome = (o: TestOutcome) => sessionStorage.setItem(testOutcomeKey(), JSON.stringify({ diagnosticVersion: 1, ...o }))
const jsonHeaders = { 'Content-Type': 'application/json', Accept: 'application/json' }
const okHealth = (r: { status?: unknown, checkedAt?: unknown, credentialRevision?: unknown, errorCode?: unknown } | null) =>
  r?.status === 'ok' && typeof r.checkedAt === 'number' && Number.isSafeInteger(r.checkedAt) && typeof r.credentialRevision === 'number' && Number.isSafeInteger(r.credentialRevision) && r.errorCode === null
    ? { status: 'ok', checkedAt: r.checkedAt, credentialRevision: r.credentialRevision, errorCode: null } : undefined

async function readTestResponse(response: Response) {
  const r = await response.json() as { status?: unknown, checkedAt?: unknown, credentialRevision?: unknown, errorCode?: unknown, error?: { code?: string, message?: string, next?: string, diagnostic?: unknown } }
  if (!response.ok) {
    const code = typeof r?.error?.code === 'string' ? r.error.code : 'INTERNAL_ERROR'
    const error = { code, message: r?.error?.message || 'Request failed.', next: r?.error?.next || 'Try again.' }
    if (code === 'CSRF_INVALID') return { error }
    const diagnostic = structuredDiagnostic(r?.error?.diagnostic)
    return { error, health: { status: 'error', checkedAt: diagnostic?.checkedAt ?? null, errorCode: code, diagnostic } }
  }
  const health = okHealth(r); if (!health) throw new Error(); return { health }
}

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
  if (res.ok) { const health = okHealth(result); return health ? { message: 'Connected', health } : { message: `Connection test: response did not match the connection-test format.${st} Check server and client version compatibility. Run Test connection again.` } }
  const code = typeof result?.error?.code === 'string' ? result.error.code : undefined, errMsg = typeof result?.error?.message === 'string' ? result.error.message : undefined, d = structuredDiagnostic(result?.error?.diagnostic)
  return { message: `Connection test:${st}` + (code && errMsg ? ` ${errMsg} (${code}).` : ' Server error code unavailable.') + (d?.stage ? ` Failed step: ${d.stage}.` : '') + (d?.toolCode ? ` Code: ${d.toolCode}.` : '') + (d?.transportCode ? ` Transport: ${d.transportCode}.` : '') + (d?.providerCode ? ` Provider: ${d.providerCode}.` : '') + (d?.upstreamStatus === undefined ? '' : ` Upstream HTTP ${d.upstreamStatus}.`) + (d?.trust ? ` Certificate trust: ${d.trust}.` : '') + ' Run Test connection again.' }
}

export async function submitForm(req: SubmitRequest) {
  const { form, submitter, action, method, confirmation, token, successUrl, successMessage, claimLink, onSuccess, bodyFrom, saveTool, retestUrl, showTest, showInspection, showDevice, report } = req
  const button = submitter ?? form.querySelector<HTMLButtonElement>('button:not([form]):not([type=button]):not([type=reset])')!
  const page = document.documentElement; if (page.hasAttribute('data-submit-pending') || button.disabled) return
  page.setAttribute('data-submit-pending', ''); button.disabled = true
  try {
    const fields = new FormData(form)
    const edited = new Set(Array.from(form.querySelectorAll<HTMLInputElement>('input[data-profile-clearable]')).filter(wasEdited).map(i => i.name))
    const typed = Array.from(form.querySelectorAll<Control>('[data-type]'), i => ({ name: i.name, value: i.value, type: i.dataset.type, checked: i instanceof HTMLInputElement && i.type === 'checkbox' ? i.checked : undefined }))
    const invalidPem = form.querySelector('[data-credential-editor]') ? await completePemFields(fields) : undefined
    const body: Body = bodyFrom ? { _csrf: fields.get('_csrf'), ...bodyFrom(fields) } : Object.fromEntries(fields)
    const invalidProfile = applyProfile(form, fields, edited, body)
    const testUrl = saveTool && fields.has('testAfterSave') ? `/v1/admin/tools/${saveTool}/instances/${form.dataset.saveInstance || body.name}/test` : undefined
    if (saveTool) delete body.testAfterSave
    if (invalidPem) return report(invalidPem)
    report(''); showTest?.({ message: '' })
    if (confirmation) {
      const confirmAction = confirmation.action || button.textContent!.trim()
      const typedName = await new Promise<string | null>(resolve => document.dispatchEvent(new CustomEvent(confirmationEvent, { cancelable: true, detail: { action: confirmAction, title: confirmation.title || `${confirmAction}?`, consequence: confirmation.consequence, typedName: confirmation.typedName ?? '', resolve } satisfies ConfirmationRequest })))
      if (typedName === null) {
        const dlg = document.getElementById('confirmation') as HTMLDialogElement
        if (dlg.open) await new Promise(r => dlg.addEventListener('close', r, { once: true }))
        button.disabled = false; button.focus(); return
      }
      body._confirm = token; if (confirmation.typedName) body._confirmName = typedName
      for (const n of ['_confirmTitle', '_confirmAction', '_confirmText']) delete body[n]
    }
    let invalid = invalidProfile
    for (const { name, value, type, checked } of typed) {
      if (invalid) break
      if (type === 'boolean') body[name] = checked ?? (value === 'true')
      else if (type === 'number') body[name] = Number(value)
      else if (type === 'array') body[name] = fields.getAll(name)
      else if (type === 'lines') body[name] = value.split(/\r?\n/).map(l => l.trim()).filter(Boolean)
      else if (type === 'json') { try { body[name] = JSON.parse(value) } catch { invalid = `Enter valid JSON in ${name}.` } }
    }
    if (invalid) return report(invalid)
    let retried = false
    const send = async () => {
      const go = () => fetch(action, { method, headers: jsonHeaders, body: JSON.stringify(body) })
      let r = await go()
      if (!retried && r.status === 428 && r.headers.get('x-artium-confirmation')) { retried = true; body._confirm = r.headers.get('x-artium-confirmation'); r = await go() }
      return r
    }
    let response = await send()
    if (response.status === 401 && !response.redirected && (await response.clone().json() as { error: { code: string } }).error.code === 'REAUTH_REQUIRED') {
      if (!await requestReauth(body._csrf)) return; response = await send()
    }
    if (response.redirected) return location.assign(response.url)
    if (showTest) {
      const { error, health } = await readTestResponse(response)
      showTest({ message: response.ok ? 'Test passed.' : 'Test failed.', health, summary: error ? `${error.message} ${error.next}` : '' })
      if (error) report(`${error.message} ${error.next} (${error.code})`, error.code === 'REVISION_CONFLICT')
      return
    }
    if (!response.ok) { const { error } = await response.json() as { error: { message: string, next: string, code: string } }; return report(`${error.message} ${error.next} (${error.code})`, error.code === 'REVISION_CONFLICT') }
    if (showDevice) return await showDevice(await response.json() as GithubDeviceStart, report)
    if (showInspection) return showInspection(await response.json() as CertificateInspection)
    if (retestUrl) {
      report('Certificate trusted. Testing connection…')
      const outcome = await retestConnection(retestUrl, body._csrf)
      if ('redirect' in outcome) location.assign(outcome.redirect); else { storeTestOutcome(outcome); location.reload() }
      return
    }
    if (saveTool) {
      const { normalizations = [] } = await response.json() as { normalizations?: { field: string, reason: string }[] }
      const tested = testUrl ? await fetch(testUrl, { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ _csrf: body._csrf }) }).catch(() => undefined) : undefined
      if (tested?.redirected) return location.assign(tested.url)
      const res = tested ? await readTestResponse(tested).catch(() => undefined) : undefined
      let message = !testUrl ? 'Saved.' : !res ? 'Saved. Test could not complete. Run Test connection again.' : res.error ? `Saved. Test failed. ${res.error.message} ${res.error.next} (${res.error.code})` : 'Saved. Test passed.'
      for (const { field, reason } of normalizations) message += ` ${field}: ${reason}.`
      storeTestOutcome({ message, health: res?.health, summary: res?.error ? `${res.error.message} ${res.error.next}` : '' })
      return location.reload()
    }
    if (claimLink) {
      const { claimPath } = await response.json() as { claimPath: string }
      form.closest('dialog')!.close(); document.dispatchEvent(new CustomEvent(claimLinkEvent, { detail: new URL(claimPath, location.origin).href })); return
    }
    if (onSuccess) return await onSuccess(response)
    sessionStorage.setItem(successKey, successMessage || 'Change saved.')
    if (successUrl?.includes('{id}')) location.assign(successUrl.replace('{id}', encodeURIComponent((await response.json() as { id: string }).id)))
    else if (successUrl) location.assign(successUrl); else location.reload()
  } catch { report('Request could not complete. Reload the page to check the current state before trying again.') }
  finally { button.disabled = false; page.removeAttribute('data-submit-pending') }
}
