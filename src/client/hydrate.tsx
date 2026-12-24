import { evaluateCredentialSchema } from '../views/credential-schema.js'
import type { CertificateInspection, GithubDeviceStart } from '../views/credentials.js'
import { esc } from '../views/html.js'
import { readPem } from '../views/pem.js'
import { confirmationEffectHtml } from '../views/role-access-changes.js'
import { initRoleEditor } from '../views/role-editor-client.js'
import { announceReauth, reauthCompleteMessage, reauthEvent, reauthRequestEvent, requestReauth } from '../views/reauth.js'
import { diagnosticText, leavesCachedHealth } from '../shared/diagnostic.js'
import { toolProducts } from '../shared/tool-products.js'
import { claimLinkEvent, confirmationEvent, submitForm, successKey, testOutcomeKey, toastEvent, type ConfirmationRequest, type Report, type TestOutcome } from '../views/submit.js'
import { initMenus } from '../views/menu-client.js'
import { initLeavePrompt, initTrackedForms } from '../views/tracked-form.js'
import type { Status } from '../views/ui.js'

const badgeVariants = { ok: 'success', warn: 'warning', err: 'error', info: 'info', off: 'neutral', neutral: 'neutral', solid: 'neutral' } as const
type NativeField = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement
const $ = <T extends Element = HTMLElement>(r: ParentNode, s: string) => r.querySelector<T>(s)
const $$ = <T extends Element = HTMLElement>(r: ParentNode, s: string) => Array.from(r.querySelectorAll<T>(s))
const fmtTime = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
const span = (attr: string, text: string) => { const el = Object.assign(document.createElement('span'), { textContent: text }); el.setAttribute(attr, ''); return el }
const detailLine = (text: string) => Object.assign(span('data-message-detail', text), { className: 'message-detail' })
const errorDetail = (code: string) => detailLine(`Error code: ${code}`)
const mkBtn = (cls: string, text: string, fn: () => void, aria?: string) => {
  const b = Object.assign(document.createElement('button'), { type: 'button', className: cls, textContent: text })
  if (aria) b.setAttribute('aria-label', aria)
  b.addEventListener('click', fn)
  return b
}

const root = $(document, '[data-astryx-root]')
if (root) init(root)

function init(rootEl: HTMLElement) {
  const declared = document.documentElement.getAttribute('data-theme')
  document.documentElement.setAttribute('data-astryx-theme', declared === 'light' || declared === 'dark' ? declared : matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
  for (const g of $$<HTMLFieldSetElement>(rootEl, 'fieldset[data-hydration-gate]')) g.disabled = false
  for (const el of $$(rootEl, '[data-hide-on-hydrate]')) el.hidden = true
  if (history.length > 1) for (const b of $$<HTMLButtonElement>(rootEl, '[data-history-back]')) { b.hidden = false; b.addEventListener('click', () => history.back()) }
  for (const t of $$<HTMLTimeElement>(rootEl, 'time[data-local-time]')) { const iso = t.getAttribute('datetime'); if (iso) t.textContent = fmtTime(iso) }

  // Toasts
  const toastRegion = $(rootEl, '[data-toast-region]')
  let errorToast: HTMLElement | null = null
  const showToast = (text: string, type: 'info' | 'error' = 'info', reload = false, code?: string) => {
    if (!toastRegion) return
    if (type === 'error') { errorToast?.remove(); errorToast = null }
    if (!text) return
    const el = Object.assign(document.createElement('div'), { className: `toast toast-${type}` })
    el.setAttribute('role', type === 'error' ? 'alert' : 'status')
    const body = Object.assign(document.createElement('span'), { className: 'toast-text' }); body.append(span('data-message-text', text)); if (code) body.append(errorDetail(code))
    el.append(body)
    if (reload) el.append(mkBtn('btn btn-secondary btn-sm', 'Reload latest', () => location.reload()))
    el.append(mkBtn('btn btn-ghost btn-sm', '×', () => el.remove(), 'Dismiss'))
    toastRegion.append(el)
    if (type === 'error') errorToast = el; else setTimeout(() => el.remove(), 6000)
  }
  const savedToast = sessionStorage.getItem(successKey)
  if (savedToast) { sessionStorage.removeItem(successKey); showToast(savedToast, 'info') }
  document.addEventListener(toastEvent, e => { const { text, reload, code } = (e as CustomEvent<{ text: string, reload?: boolean, code?: string }>).detail; showToast(text, 'error', reload, code) })

  // Reauth pill countdown
  const pills = $$(rootEl, '[data-reauth-pill]')
  if (pills.length) {
    const rs = (performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined)?.responseStart ?? 0
    let sample = { remainingMs: Number(pills[0]!.dataset.reauthMs || 0), wallTime: performance.timeOrigin + rs, monotonicTime: rs }
    const renderPills = () => {
      const wt = Date.now(), mt = performance.now()
      sample = { remainingMs: Math.max(0, sample.remainingMs - Math.max(0, wt - sample.wallTime, mt - sample.monotonicTime)), wallTime: wt, monotonicTime: mt }
      const mins = Math.ceil(sample.remainingMs / 60_000)
      for (const p of pills) { p.className = `unlock ${mins ? 'on' : 'off'}`; const t = $(p, '[data-reauth-text]'); if (t) t.textContent = mins ? `Changes unlocked · ${mins} min` : 'Changes locked' }
    }
    renderPills(); setInterval(renderPills, 30_000)
    document.addEventListener(reauthEvent, e => { sample = (e as CustomEvent<typeof sample>).detail; renderPills() })
  }

  initConfirmation(rootEl); initReauthDialog(rootEl); initClaimLinkDialog(rootEl)
  const showCreatedToken = initCreatedTokenDialog(rootEl)
  initSheets(rootEl); initMenus(rootEl)

  // Copy buttons
  rootEl.addEventListener('click', async e => {
    const scope = (e.target as Element | null)?.closest('[data-copy]')?.closest('[data-copy-scope]')
    const src = scope && $(scope, '[data-copy-source]'), st = scope && $(scope, '[data-copy-status]')
    if (!src) return
    try { await navigator.clipboard.writeText(src instanceof HTMLInputElement ? src.value : src.textContent || ''); if (st) st.textContent = 'Copied.' }
    catch {
      if (src instanceof HTMLInputElement) { src.focus(); src.select() } else getSelection()?.selectAllChildren(src)
      if (st) st.textContent = 'Copy unavailable. Copy the selected text manually.'
    }
  })

  // Host tabs, filter forms, tracked forms
  for (const h of $$(rootEl, '[data-host-tabs]')) h.addEventListener('change', e => {
    const t = e.target; if (t instanceof HTMLInputElement && t.name === 'host') for (const p of $$(h, '[data-host-panel]')) p.hidden = p.dataset.hostPanel !== t.value
  })
  for (const f of $$<HTMLFormElement>(rootEl, 'form[data-filter-form]')) {
    f.addEventListener('change', e => { if (e.target instanceof HTMLSelectElement) f.requestSubmit() })
    f.addEventListener('submit', e => { e.preventDefault(); const q = new URLSearchParams(); for (const [k, v] of new FormData(f)) if (v !== '') q.set(k, String(v)); location.assign(`${f.action}?${q}`) })
  }
  const drafts = initTrackedForms(rootEl), leave = $<HTMLDialogElement>(rootEl, '#leave')
  const confirmDiscardOthers = leave ? initLeavePrompt(leave, drafts) : undefined
  // A required field inside a collapsed group, such as Connection details, opens its group so the browser can show what is missing.
  rootEl.addEventListener('invalid', e => { for (let d = (e.target as Element).closest('details'); d; d = d.parentElement?.closest('details') ?? null) d.open = true }, true)

  for (const ed of $$(rootEl, '[data-credential-editor]')) initCredentialEditor(ed)
  for (const sc of $$(rootEl, '[data-ssh-credentials]')) window.addEventListener('pagehide', () => { for (const el of $$<HTMLInputElement | HTMLTextAreaElement>(sc, 'textarea[name=privateKey], input[name=passphrase], input[name=password]')) el.value = '' })
  const writeAccess = $(rootEl, '[data-write-access]'); if (writeAccess) initOperationPicker(writeAccess)
  // A role change previewed for one role cannot be saved for another: choosing a different role asks for its preview first.
  for (const f of $$<HTMLFormElement>(rootEl, 'form[data-preview-match]')) {
    const save = f.closest('dialog') && $<HTMLButtonElement>(f.closest('dialog')!, '[data-preview-save]'), show = $(f, '[data-preview-again] span'), label = show?.textContent ?? ''
    const sync = () => { const match = $<HTMLInputElement>(f, 'input[name=role]:checked')?.value === f.dataset.previewMatch; if (save) save.disabled = !match; if (show) show.textContent = match ? label : f.querySelector<HTMLElement>('[data-preview-again]')!.dataset.previewAgain! }
    f.addEventListener('change', sync)
  }
  for (const area of $$<HTMLTextAreaElement>(rootEl, '[data-json-check]')) {
    const st = area.closest('form') && $(area.closest('form')!, '[data-json-status]')
    if (st) area.addEventListener('input', () => {
      try { const v: unknown = JSON.parse(area.value), ok = v !== null && typeof v === 'object' && !Array.isArray(v); st.dataset.valid = String(ok); st.textContent = ok ? 'Valid JSON object.' : 'Enter a JSON object, such as {}.' }
      catch (err) { st.dataset.valid = 'false'; st.textContent = `Not valid JSON: ${(err as Error).message}` }
    })
  }

  initRoleEditor(rootEl, confirmDiscardOthers)
  const showTest = initTestOutcomes(rootEl), showInspection = initCertificateInspection(rootEl)
  const githubPanels = new Map<HTMLFormElement, (c: GithubDeviceStart, r: Report) => Promise<void>>()
  for (const panel of $$(rootEl, '[data-github-panel]')) { const form = $<HTMLFormElement>(panel, 'form[data-connect-github]'); if (form) githubPanels.set(form, createGithubController(panel)) }

  // Delegated ActionForm submit
  rootEl.addEventListener('submit', e => {
    const form = e.target; if (!(form instanceof HTMLFormElement) || !form.hasAttribute('data-api')) return
    e.preventDefault(); e.stopPropagation()
    const d = form.dataset, msgArea = $(form, '[data-sheet-message]')
    const report: Report = (text, reload = false, code) => {
      if (msgArea) {
        msgArea.replaceChildren(); if (!text) return
        msgArea.append(span('data-message-text', text)); if (code) msgArea.append(errorDetail(code))
        if (reload) msgArea.append(mkBtn('btn btn-secondary btn-sm', 'Reload latest', () => location.reload()))
        msgArea.focus()
      } else document.dispatchEvent(new CustomEvent(toastEvent, { detail: { text, reload, code } }))
    }
    let bodyFrom: ((fields: FormData) => Record<string, unknown>) | undefined
    if (d.bodyMode === 'token-settings') bodyFrom = f => ({ maxLifetimeMs: Math.floor(Number(f.get('maxLifetimeHours')) * 3600000), ssoWindowMs: Math.round(Number(f.get('ssoWindowDays')) * 86400000) })
    else if (d.bodyMode === 'create-token') {
      const names = (d.tokenTools || '').split(',').filter(Boolean)
      bodyFrom = f => ({
        label: f.get('label'),
        scope: { tools: names.flatMap(tool => { const cmds = f.getAll(`command:${tool}`), insts = f.getAll(`instance:${tool}`), sc = insts.length ? { instances: insts } : {}; return [...f.has(`tool:${tool}`) ? [{ tool, ...sc }] : [], ...cmds.length ? [{ tool, commands: cmds, ...sc }] : []] }) },
        expiresAt: f.get('expiryType') === 'date' ? new Date(String(f.get('expiryDate'))).getTime() : Date.now() + Math.floor(Number(f.get('duration')) * 3600000),
      })
    }
    void submitForm({
      form, submitter: (e as SubmitEvent).submitter as HTMLButtonElement | null, action: form.getAttribute('action') || '', method: d.method || 'POST',
      confirmation: d.confirm ? { consequence: d.confirm, title: (d.confirmTitle ?? '') as `${string}?`, action: d.confirmAction ?? '', typedName: d.confirmName } : undefined,
      token: d.confirmToken, successUrl: d.successUrl, successMessage: d.successMessage, claimLink: form.hasAttribute('data-claim-link'),
      onSuccess: form.hasAttribute('data-created-token') ? async res => { showCreatedToken?.((await res.json() as { token: string }).token) } : undefined,
      bodyFrom, saveTool: d.saveTool, retestUrl: d.retestUrl, showTest: form.hasAttribute('data-test-tool') ? showTest : undefined,
      showInspection: form.hasAttribute('data-inspect-certificate') ? showInspection : undefined, showDevice: githubPanels.get(form), report, confirmDiscardOthers,
    })
  })
  document.dispatchEvent(new Event('astryx-hydrated'))
}

function initConfirmation(rootEl: HTMLElement) {
  const dlg = $<HTMLDialogElement>(rootEl, '#confirmation'); if (!dlg) return
  const titleEl = $(dlg, '[data-confirm-title-el]')!, consEl = $(dlg, '[data-consequence]')!, wrap = $(dlg, '[data-confirm-name-wrap]')!
  const label = $(dlg, '[data-confirm-name-label]')!, input = $<HTMLInputElement>(dlg, '[data-confirm-name-input]')!
  const cancelBtn = $<HTMLButtonElement>(dlg, '[data-confirm-cancel]')!, okBtn = $<HTMLButtonElement>(dlg, '[data-confirm-button]')!
  const effectEl = $(dlg, '[data-access-effect]')!, staleEl = $(dlg, '[data-access-stale]')!, toolNames = Object.fromEntries(Object.entries(toolProducts).map(([tool, p]) => [tool, p.name]))
  let active: ConfirmationRequest | null = null, previewing = false
  const finish = (ok: boolean) => { const req = active; if (!req) return; active = null; const v = ok ? input.value : null; if (dlg.open) dlg.close(); req.resolve(v) }
  const confirmable = () => Boolean(active) && !previewing && (!active!.typedName || input.value === active!.typedName)
  input.addEventListener('input', () => { okBtn.disabled = !confirmable() })
  cancelBtn.addEventListener('click', () => finish(false))
  okBtn.addEventListener('click', () => { if (confirmable()) finish(true) })
  dlg.addEventListener('cancel', e => { e.preventDefault(); finish(false) }); dlg.addEventListener('close', () => { if (active) finish(false) })
  document.addEventListener(confirmationEvent, e => {
    e.preventDefault(); if (active) finish(false)
    const req = active = (e as CustomEvent<ConfirmationRequest>).detail
    titleEl.textContent = req.title; consEl.textContent = req.consequence; input.value = ''; wrap.hidden = !req.typedName
    if (req.typedName) label.textContent = `Type ${req.typedName} to confirm`
    okBtn.className = req.typedName ? 'btn btn-destructive' : 'btn btn-primary'
    // Confirm waits for the access preview. Focus stays on Cancel or the typed name while it loads, and the effect replaces only the text around them.
    previewing = Boolean(req.access); staleEl.hidden = !req.access?.stale; effectEl.hidden = !req.access
    effectEl.innerHTML = req.access ? '<p class="supporting" data-access-checking="">Checking whose access this changes…</p>' : ''
    void req.access?.effect.then(effect => {
      if (active !== req) return
      if (!effect) return finish(false)
      previewing = false; effectEl.innerHTML = confirmationEffectHtml(effect, toolNames); okBtn.disabled = !confirmable()
    })
    okBtn.disabled = !confirmable(); okBtn.textContent = req.action || 'Confirm'; if (!dlg.open) dlg.showModal(); (req.typedName ? input : cancelBtn).focus()
  })
}

function initReauthDialog(rootEl: HTMLElement) {
  const dlg = $<HTMLDialogElement>(rootEl, '#reauth-dialog'); if (!dlg) return
  const sso = dlg.dataset.reauthSso === 'true', form = $<HTMLFormElement>(dlg, '[data-reauth-form]')!, pw = $<HTMLInputElement>(dlg, '[name=password]')
  const errWrap = $(dlg, '[data-reauth-error]')!, errText = $(dlg, '[data-reauth-error-text]')!, errCode = $(dlg, '[data-reauth-error-detail]')!, subBtn = $<HTMLButtonElement>(dlg, '[data-reauth-submit]')!
  let active: { csrf: string, resolve: (ok: boolean) => void } | null = null, ctrl: AbortController | null = null, popup: Window | null = null, watch: ReturnType<typeof setInterval> | undefined
  const setErr = (m: string, code = '') => { errText.textContent = m; errCode.textContent = code && `Error code: ${code}`; errWrap.hidden = !m }
  const finish = (ok: boolean) => { const req = active; active = null; if (pw) pw.value = ''; ctrl?.abort(); ctrl = null; clearInterval(watch); watch = undefined; popup?.close(); popup = null; subBtn.disabled = false; if (dlg.open) dlg.close(); req?.resolve(ok) }
  window.addEventListener('message', async e => {
    if (!active || !ctrl || e.origin !== location.origin || e.source !== popup || e.data !== reauthCompleteMessage || ctrl.signal.aborted) return
    clearInterval(watch); setErr(''); const { signal } = ctrl
    try {
      const res = await fetch('/reauth?status=1', { headers: { Accept: 'application/json' }, signal })
      if (!res.ok || res.redirected) throw new Error()
      const st = await res.json() as { sessionId: string, remainingMs: number }
      if (st.sessionId !== document.body.dataset.sessionId || !(st.remainingMs > 0)) throw new Error()
      if (!signal.aborted) { announceReauth(st.remainingMs); finish(true) }
    } catch { if (!signal.aborted) { subBtn.disabled = false; setErr('Identity confirmation did not complete for this session. Try again or cancel to keep your draft.') } }
  })
  $(dlg, '[data-reauth-cancel]')!.addEventListener('click', () => finish(false))
  dlg.addEventListener('cancel', e => { e.preventDefault(); finish(false) }); dlg.addEventListener('close', () => { if (active) finish(false) })
  form.addEventListener('submit', async e => {
    e.preventDefault(); if (!active || !ctrl || ctrl.signal.aborted || subBtn.disabled) return
    const { signal } = ctrl; subBtn.disabled = true; setErr('')
    if (sso) {
      popup = window.open('/reauth', 'artium-reauth', 'popup,width=600,height=760')
      if (!popup) { setErr('Allow a popup for artium, then try again. Your draft stays here.'); subBtn.disabled = false; return }
      const win = popup
      watch = setInterval(() => { if (win.closed) { clearInterval(watch); subBtn.disabled = false; setErr('Confirmation window closed. Try again or cancel to keep your draft.') } }, 500)
      return
    }
    try {
      const res = await fetch('/v1/auth/reauth', { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ _csrf: active.csrf, password: new FormData(form).get('password') }), signal })
      if (signal.aborted) return; if (pw) pw.value = ''
      if (res.redirected) { location.assign(res.url); finish(false); return }
      if (!res.ok) { const { error: f } = await res.json() as { error: { message: string, next: string, code: string } }; if (!signal.aborted) { setErr(`${f.message} ${f.next}`, f.code); pw?.focus() }; return }
      announceReauth(Number(res.headers.get('x-artium-reauth-remaining-ms'))); finish(true)
    } catch { if (!signal.aborted) setErr('Password confirmation could not complete. Try again or cancel to keep your draft.') }
    finally { if (!signal.aborted) subBtn.disabled = false }
  })
  document.addEventListener(reauthRequestEvent, e => {
    e.preventDefault(); if (active) finish(false)
    active = (e as CustomEvent<{ csrf: string, resolve: (ok: boolean) => void }>).detail; ctrl = new AbortController()
    if (pw) pw.value = ''; setErr(''); subBtn.disabled = false; if (!dlg.open) dlg.showModal(); (pw ?? subBtn).focus()
  })
}

function initClaimLinkDialog(rootEl: HTMLElement) {
  const dlg = $<HTMLDialogElement>(rootEl, '#invitation-link'); if (!dlg) return
  const input = $<HTMLInputElement>(dlg, '[data-claim-link-input]')!, done = () => { if (dlg.open) dlg.close(); location.reload() }
  input.addEventListener('focus', () => input.select()); $(dlg, '[data-claim-link-done]')!.addEventListener('click', done)
  dlg.addEventListener('cancel', e => { e.preventDefault(); done() })
  document.addEventListener(claimLinkEvent, e => { input.value = (e as CustomEvent<string>).detail; if (!dlg.open) dlg.showModal(); input.focus() })
}

function initCreatedTokenDialog(rootEl: HTMLElement) {
  const dlg = $<HTMLDialogElement>(rootEl, '#created-token'); if (!dlg) return undefined
  const field = $<HTMLInputElement>(dlg, '[data-created-token-input]')!, clear = () => { field.value = '' }
  window.addEventListener('pagehide', clear); window.addEventListener('beforeunload', clear); field.addEventListener('focus', () => field.select())
  const done = () => { clear(); if (dlg.open) dlg.close(); location.reload() }
  $(dlg, '[data-created-token-done]')!.addEventListener('click', done); dlg.addEventListener('cancel', e => { e.preventDefault(); done() })
  return (token: string) => { field.value = token; if (!dlg.open) dlg.showModal(); field.focus() }
}

/** The control a sheet starts on. A radio group starts on its chosen option, because an arrow key on any other one would change the choice. */
function firstControl(d: HTMLElement) {
  const first = $(d, 'input:not([type=hidden]), select, textarea, button')
  return first instanceof HTMLInputElement && first.type === 'radio' ? $(d, `input[type=radio][name="${CSS.escape(first.name)}"]:checked`) ?? first : first
}

function initSheets(rootEl: HTMLElement) {
  const openers = new WeakMap<HTMLDialogElement, HTMLElement>()
  const show = (d: HTMLDialogElement) => { if (d.open && !d.matches(':modal')) d.removeAttribute('open'); d.showModal(); firstControl(d)?.focus() }
  for (const d of $$<HTMLDialogElement>(rootEl, 'dialog.sheet')) {
    d.addEventListener('close', () => {
      const op = openers.get(d) ?? (d.dataset.returnFocus ? document.getElementById(d.dataset.returnFocus) : $(document, `[data-sheet="${CSS.escape(d.id)}"]`))
      openers.delete(d); (op?.closest('details')?.querySelector<HTMLElement>(':scope > summary') ?? (op as HTMLElement | null))?.focus()
    })
    for (const c of $$(d, '[data-sheet-close]')) c.addEventListener('click', e => { e.preventDefault(); d.close() })
    if (d.hasAttribute('open')) {
      const url = new URL(location.href); for (const p of (d.dataset.sheetQuery || 'sheet').split(',').filter(Boolean)) url.searchParams.delete(p)
      history.replaceState(null, '', url); if (d.previousElementSibling?.matches('[data-sheet-scrim]')) (d.previousElementSibling as HTMLElement).hidden = true; show(d)
    }
  }
  rootEl.addEventListener('click', e => {
    const tr = (e.target as Element | null)?.closest<HTMLElement>('[data-sheet]'), d = tr && document.getElementById(tr.dataset.sheet!)
    if (!tr || !(d instanceof HTMLDialogElement)) return
    e.preventDefault(); openers.set(d, tr); tr.closest('details')?.removeAttribute('open'); show(d)
  })
}

function initCredentialEditor(editor: HTMLElement) {
  const meta = $<HTMLScriptElement>(editor, '[data-credential-meta]'); if (!meta?.textContent) return
  const { schema, identity, configured } = JSON.parse(meta.textContent) as { schema: Record<string, unknown>, identity: Record<string, unknown>, configured: boolean }
  const certIds = ['privateKey', 'thumbprint', 'thumbprintSha256'], hasThumb = Boolean($(editor, '[data-credential-field="thumbprint"], [data-credential-field="thumbprintSha256"]'))
  const parse = (v: string, t?: string) => !v ? null : t !== 'json' ? v : (() => { try { return JSON.parse(v) } catch { return null } })()
  const refresh = () => {
    const values = Object.fromEntries($$<NativeField>(editor, '[data-profile-field]:not([data-tls-input])').map(f => [f.dataset.profileField!, f.closest('[data-secret]') ? (f.value ? true : null) : parse(f.value, f.dataset.profileType)]))
    const certPem = $<HTMLTextAreaElement>(editor, '[data-certificate-pem]'), certFile = $<HTMLInputElement>(editor, '[data-certificate-file]')
    const { required, forbidden, sameIdentity } = evaluateCredentialSchema(schema, identity, configured, values)
    const certHidden = forbidden.has('auth') || values.auth !== 'certificate' || !hasThumb, combined = !certHidden && (Boolean(certPem?.value) || Boolean(certFile?.files?.length))
    for (const w of $$(editor, '[data-credential-field]')) {
      if ($(w, '[data-tls-input]')) continue
      const name = w.dataset.credentialField!, hidden = forbidden.has(name), needed = !hidden && required.has(name) && !(w.hasAttribute('data-secret') && !w.hasAttribute('data-ephemeral') && sameIdentity) && !(combined && certIds.includes(name))
      w.hidden = hidden; for (const c of $$<NativeField>(w, '[data-profile-field]')) { c.disabled = hidden; c.required = needed }
      const hint = $(w, '[data-stored-secret]'); if (hint) hint.textContent = sameIdentity ? 'Stored when configured. Leave blank to keep; enter a value to replace.' : 'Identity changed. Enter a new secret before saving.'
    }
    const cw = $(editor, '[data-certificate]'); if (cw) cw.hidden = certHidden; if (certPem) certPem.disabled = certHidden
  }
  const loadPem = async (up: HTMLInputElement) => {
    const file = up.files?.[0], target = up.dataset.pemTarget && $<HTMLTextAreaElement>(editor, `textarea[name="${CSS.escape(up.dataset.pemTarget)}"]`)
    if (!file || !target) return
    const content = await readPem(file).catch(() => null)
    if (content === null || up.files?.[0] !== file) return
    target.value = content; up.value = ''; target.dispatchEvent(new Event('input', { bubbles: true }))
  }
  for (const up of $$<HTMLInputElement>(editor, 'input[type=file][data-pem-target]')) { if (up.files?.length) void loadPem(up); up.addEventListener('change', () => { refresh(); void loadPem(up) }) }
  editor.addEventListener('input', refresh); editor.addEventListener('change', refresh); refresh()
  const clear = () => { for (const el of $$<HTMLInputElement | HTMLTextAreaElement>(editor, '[data-secret] textarea, [data-certificate-pem], [data-certificate-file], [data-tls-file], textarea[data-tls-input]')) el.value = ''; refresh() }
  editor.closest('dialog')?.addEventListener('close', clear); window.addEventListener('pagehide', clear)
}

function initOperationPicker(rootEl: HTMLElement) {
  for (const a of $$(rootEl, '.ops-actions')) a.hidden = false
  const search = $<HTMLInputElement>(rootEl, 'input[name=q]'), radios = $$<HTMLInputElement>(rootEl, 'input[name=show]')
  const groups = $$<HTMLDetailsElement>(rootEl, '[data-ops-group]'), totalEl = $(rootEl, '[data-ops-selected]'), emptyEl = $(rootEl, '[data-ops-empty]')
  const apply = (reopen: boolean) => {
    const q = (search?.value || '').trim().toLowerCase(), show = radios.find(r => r.checked)?.value || 'all', filtering = q !== '' || show !== 'all'
    let total = 0, any = false
    for (const g of groups) {
      let gc = 0, gs = 0
      for (const l of $$(g, '[data-op]')) {
        const box = $<HTMLInputElement>(l, 'input[name=operations]')!
        if (box.checked) { gc++; total++ }
        const vis = (l.dataset.opSearch || '').includes(q) && (show === 'all' || (show === 'selected' ? box.checked : l.dataset.opDelete === '1'))
        l.hidden = !vis; if (vis) { gs++; any = true }
      }
      g.hidden = filtering && gs === 0; if (reopen && filtering && gs > 0) g.open = true
      const p = $(g, '[data-ops-picked]'); if (p) p.textContent = gc ? ` · ${gc} selected` : ''
    }
    if (totalEl) totalEl.textContent = String(total); if (emptyEl) emptyEl.hidden = any
  }
  search?.addEventListener('input', () => apply(true))
  for (const r of radios) r.addEventListener('change', () => apply(true))
  document.getElementById('ops-filter')?.addEventListener('submit', e => { e.preventDefault(); apply(true) })
  rootEl.addEventListener('change', e => { if (e.target instanceof HTMLInputElement && e.target.name === 'operations') apply(false) })
  rootEl.addEventListener('click', e => {
    const b = (e.target as Element | null)?.closest<HTMLButtonElement>('[data-ops-select]'); if (!b) return
    const on = b.dataset.opsSelect === 'all'
    const boxes = $$(b.closest('[data-ops-group]') ?? rootEl, '[data-op]:not([hidden]) input[name=operations]').filter((box): box is HTMLInputElement => box instanceof HTMLInputElement && box.checked !== on)
    for (const box of boxes) box.checked = on
    boxes.at(-1)?.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

function createGithubController(panel: HTMLElement) {
  const action = panel.dataset.githubAction || '', csrf = panel.dataset.githubCsrf || ''
  const authBox = $(panel, '[data-github-authorization]')!, linkEl = $<HTMLAnchorElement>(panel, '[data-github-link]')!
  const codeEl = $(panel, '[data-github-code]')!, statusEl = $(panel, '[data-github-status]')!, cancelBtn = $<HTMLButtonElement>(panel, '[data-cancel-github]')!
  const cancelFail = 'Cancellation could not be confirmed. Reload to check the credential.'
  let cancelCurrent = () => {}
  cancelBtn.addEventListener('click', () => { if (cancelBtn.getAttribute('aria-disabled') !== 'true' && !cancelBtn.disabled) cancelCurrent() })
  return async (conn: GithubDeviceStart, report: Report) => {
    let cancelled = false, cancellation: Promise<void> | undefined, release: (() => void) | undefined
    const setStatus = (t: string) => { statusEl.textContent = t }, setCancel = (on: boolean) => { cancelBtn.disabled = !on; cancelBtn.setAttribute('aria-disabled', String(!on)) }
    const send = async (step: 'poll' | 'cancel') => {
      const mayRetry = () => step === 'cancel' || !cancelled
      const go = () => fetch(`${action}/${step}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ connectionId: conn.connectionId, _csrf: csrf }) })
      let r = await go()
      if (!r.redirected && r.status === 401 && (await r.clone().json() as { error?: { code?: string } }).error?.code === 'REAUTH_REQUIRED' && mayRetry() && await requestReauth(csrf) && mayRetry()) r = await go()
      return r
    }
    cancelCurrent = () => {
      if (cancelled) return; cancelled = true
      cancellation = send('cancel').then(async r => setStatus(!r.redirected && r.ok && (await r.json() as { status?: string }).status === 'cancelled' ? 'Connection cancelled. The saved credential is unchanged.' : cancelFail)).catch(() => setStatus(cancelFail))
      release?.()
    }
    const tick = () => { if (!cancelled) { const rem = Math.max(0, Math.ceil((conn.expiresAt - Date.now()) / 1000)); setStatus(rem ? `Waiting for GitHub approval. Code expires in ${rem} seconds.` : 'Checking the result from GitHub.') } }
    linkEl.href = linkEl.textContent = conn.verificationUri; codeEl.textContent = conn.userCode; authBox.hidden = false; setCancel(true); tick()
    const timer = setInterval(tick, 1000)
    try {
      let interval = conn.interval
      while (true) {
        const rem = conn.expiresAt - Date.now(); if (rem <= 0) break
        await new Promise<void>(resolve => { const w = setTimeout(resolve, Math.min(interval * 1000, rem)); release = () => { clearTimeout(w); resolve() } })
        release = undefined; if (cancelled || Date.now() >= conn.expiresAt) break
        const res = await send('poll'); if (cancelled) break; if (res.redirected) { location.assign(res.url); return }
        const result = await res.json() as { status: string, interval: number, error: { message: string, next: string, code: string } }; if (cancelled) break
        if (!res.ok) { setStatus('Connection stopped. Start a new connection after following the error below.'); report(`${result.error.message} ${result.error.next}`, result.error.code === 'REVISION_CONFLICT', result.error.code); return }
        if (result.status === 'connected') { location.reload(); return }
        interval = result.interval
      }
      if (cancelled) await cancellation; else setStatus('Code expired. Start a new connection.')
    } finally { clearInterval(timer); setCancel(false) }
  }
}

function initTestOutcomes(rootEl: HTMLElement) {
  const noteEl = $(rootEl, '[data-test-result]'), outEl = $(rootEl, '[data-instance-outcomes]')
  const outcomes = outEl?.dataset.instanceOutcomes ? JSON.parse(outEl.dataset.instanceOutcomes) as { ok: Status, error: Status } : null
  const apply = (o: TestOutcome) => {
    if (noteEl) { noteEl.replaceChildren(); if (o.message) noteEl.append(span('data-message-text', o.message)); if (o.detail) noteEl.append(detailLine(o.detail)) }
    const h = o.health; if (!h) return
    const ok = h.status === 'ok', code = h.errorCode
    if (outcomes) { const s = outcomes[ok ? 'ok' : 'error'], el = $(rootEl, '[data-tool-state]'); if (el) el.innerHTML = `<span class="badge badge-${badgeVariants[s.tone]}">${esc(s.word)}</span>` }
    const tw = $(rootEl, '[data-check-time]')
    if (tw) { if (h.checkedAt === null) tw.textContent = 'never'; else { const iso = new Date(h.checkedAt).toISOString(); tw.innerHTML = `<time datetime="${esc(iso)}" title="${esc(iso)}">${esc(fmtTime(iso))}</time>` } }
    const fw = $(rootEl, '[data-check-failure]')
    if (fw) {
      fw.hidden = code === null
      const set = (s: string, v: string) => { const el = $(fw, s); if (el) el.textContent = v }
      set('[data-check-summary]', o.summary ?? ''); set('[data-check-error]', code ?? '')
      set('[data-check-cert-hint]', code === 'UPSTREAM_TLS_FAILED' ? '. Review the endpoint under Certificates below.' : '.'); set('[data-check-diagnostic]', diagnosticText(h.diagnostic))
    }
    const step = $(rootEl, '[data-test-checklist]')
    if (step) { step.className = `step ${ok ? 'done' : 'fail'}`; const sw = $(step, '[data-step-state]'), ds = $(step, 'div > span'); if (sw) sw.textContent = ok ? 'Done: ' : 'Failed: '; if (ds) ds.textContent = ok ? 'Passed' : `Failing: ${code ?? 'error'}` }
    if (!leavesCachedHealth(code) && code !== 'REVISION_CONFLICT') {
      const form = $<HTMLFormElement>(rootEl, '[data-inspect-certificate]')
      if (form && !form.dataset.alwaysInspect) {
        const tls = code === 'UPSTREAM_TLS_FAILED'; form.hidden = !tls; const hint = $(rootEl, '[data-inspect-hint]')
        if (hint) hint.textContent = tls ? 'Compare the fingerprint with the one the appliance shows before trusting.' : 'Inspection is offered after a connection test fails with a certificate error.'
      }
    }
  }
  const saved = sessionStorage.getItem(testOutcomeKey())
  if (saved) {
    sessionStorage.removeItem(testOutcomeKey())
    const p = JSON.parse(saved) as { diagnosticVersion?: number, message: string, detail?: string, health?: TestOutcome['health'], summary?: string }
    apply(p.diagnosticVersion === 1 ? { message: p.message, detail: p.detail, health: p.health, summary: p.summary } : { message: 'Details unavailable. Run Test connection again.', health: p.health, summary: p.summary })
  }
  return apply
}

function initCertificateInspection(rootEl: HTMLElement) {
  const dlg = $<HTMLDialogElement>(rootEl, '#certificate-inspection'); if (!dlg) return undefined
  const body = $(dlg, '[data-inspection-body]')!, { csrf = '', path = '', trustFills, trustCaOption = '' } = dlg.dataset, fills = trustFills === 'true'
  $(dlg, '[data-close-certificate]')!.addEventListener('click', () => dlg.close())
  return (ins: CertificateInspection) => {
    const { chain, anchor, nameChange, trustMode, rotation, pinRequired, verificationError } = ins, leaf = chain[0]!
    const hasCA = (rotation && trustMode === 'ca') || (anchor.ca && anchor.fingerprint !== leaf.fingerprint)
    const trustable = pinRequired || (trustMode ? rotation : verificationError !== null)
    const def = pinRequired ? 'pin' : rotation ? trustMode! : hasCA ? 'ca' : leaf.selfSigned ? 'pin' : ''
    const line = (t: string, alert = false) => `<p${alert ? ' role="alert"' : ''}>${esc(t)}</p>`
    body.innerHTML = `<div class="stack gap-3"><div data-certificate-details="" class="stack gap-1">
      ${line(`Hostname: ${ins.hostname}`)}${line(ins.reason)}${nameChange?.refusalReason ? line(nameChange.refusalReason, true) : ''}${line(`Leaf expires: ${leaf.expiresAt}`)}${line(`Trust anchor expires: ${anchor.expiresAt}`)}
      ${ins.warnings.map(w => line(w, true)).join('')}${ins.previousFingerprints.map(fp => line(`Previously trusted endpoint SHA-256: ${fp}`)).join('')}
      ${chain.map(c => `<section class="stack gap-0"><h3>${esc(c.subject)}</h3>${line(`Issuer: ${c.issuer}`)}${line(`Names: ${c.subjectAlternativeNames || 'No subject alternative names'}`)}${line(`Hostname matches: ${c.matchesHostname}`)}${line(`Valid from: ${c.validFrom}; expires: ${c.expiresAt}`)}${line(`Expired: ${c.expired}; not yet valid: ${c.notYetValid}`)}${line(`Key: ${c.keyType} ${c.keyBits ?? 'unknown'} bits; signature: ${c.signatureAlgorithm}`)}${line(`Self-signed: ${c.selfSigned}; CA: ${c.ca}`)}<label class="field"><span>SHA-256 fingerprint (select to copy)</span><input class="input mono" readonly value="${esc(c.fingerprint)}" /></label></section>`).join('')}
      ${verificationError !== null && anchor.fingerprint !== leaf.fingerprint ? line(`Issuing CA to trust: ${anchor.subject}; SHA-256: ${anchor.fingerprint}`) : ''}
      ${rotation ? line('Confirm the new fingerprint to replace saved trust. The existing trust mode is preserved.', true) : ''}
      ${verificationError !== null && !hasCA && !leaf.selfSigned ? line('CA trust is unavailable because no issuing CA was obtained. Choose strict leaf pinning explicitly.', true) : ''}
    </div><p class="message" data-sheet-message="" role="alert" tabindex="-1"></p>
    ${nameChange && !nameChange.refusalReason ? `<form data-api="" data-method="POST" action="${esc(`${path}/certificates/use-name`)}" method="post"><input type="hidden" name="_csrf" value="${esc(csrf)}" /><input type="hidden" name="inspectionId" value="${esc(ins.inspectionId)}" /><button type="submit" class="btn btn-secondary" data-use-certificate-name="">${esc(`Use ${nameChange.certificateName} as the name and keep connecting to ${nameChange.connectAddress}`)}</button></form>` : ''}
    ${trustable ? `<form data-api="" data-method="POST" data-retest-url="${esc(`${path}/test`)}" data-trust-certificate="" action="${esc(`${path}/certificates/trust`)}" method="post"><div class="stack gap-3">
      <input type="hidden" name="_csrf" value="${esc(csrf)}" /><input type="hidden" name="inspectionId" value="${esc(ins.inspectionId)}" /><input type="hidden" name="fillFields" data-type="boolean" value="${String(fills)}" /><input type="hidden" name="replace" data-type="boolean" value="${String(rotation)}" />
      <p class="supporting">${esc(fills ? 'Initial trust fills Certificate verification. Replacement preserves the existing trust mode.' : 'This tool does not support a shared trusted certificate field. Confirmed endpoint trust is available.')}</p>
      <div class="field"><label for="certificate-trust-mode">Trust mode</label><select id="certificate-trust-mode" name="mode" class="select" required>${def === '' ? '<option value="" disabled selected>Choose a trust mode</option>' : ''}<option value="ca"${def === 'ca' ? ' selected' : ''}${pinRequired || !hasCA || (rotation && trustMode !== 'ca') ? ' disabled' : ''}>${esc(trustCaOption)}</option><option value="pin"${def === 'pin' ? ' selected' : ''}${rotation && trustMode !== 'pin' ? ' disabled' : ''}>Strict leaf pinning (re-trust after every rotation)</option></select><p class="hint">Self-signed endpoints keep a leaf pin. Hostname and date verification always apply.</p></div>
      <label class="check"><input type="checkbox" name="confirmedFingerprint" value="${esc(leaf.fingerprint)}" required /> I compared the displayed SHA-256 fingerprint with the appliance through a trusted route.</label>
      <div><button type="submit" class="btn btn-primary">${rotation ? 'Replace trusted certificate' : 'Trust this certificate'}</button></div>
    </div></form>` : ''}</div>`
    for (const fp of $$<HTMLInputElement>(body, 'input[readonly]')) fp.addEventListener('click', () => fp.select())
    if (!dlg.open) dlg.showModal()
  }
}
