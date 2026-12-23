import { esc } from './html.js'
import { requestReauth } from './reauth.js'
import { effectLines, levelWords, roleAccessChanges, type AccessEffectShape, type AccessNames, type Level, type RoleAccess, type RoleAccessChange } from './role-access-changes.js'
import { successKey } from './submit.js'

// The role page's editing in the browser (proposal section 2.2): the draft, the save bar, the one review sheet and the People actions.
// Every change goes through its route's preview twin, and the save sends the fingerprint the review showed.

interface EditorData { roleId: string, roleName: string, revision: number, api: string, csrf: string, confirm: { access: string, members: string }, baseline: RoleAccess | null, names: AccessNames, generated: { name: string, href: string }[] }
interface ApiError { code: string, message: string, next: string, accessEffect?: AccessEffectShape }
type Reply = { ok: true, value: unknown } | { ok: false, error: ApiError } | { ok: false, redirect: string }
const headingFocusKey = 'artium-role-saved'
const $ = <T extends Element = HTMLElement>(r: ParentNode, s: string) => r.querySelector<T>(s)
const $$ = <T extends Element = HTMLElement>(r: ParentNode, s: string) => Array.from(r.querySelectorAll<T>(s))
const unsaved = (n: number) => `${n} unsaved ${n === 1 ? 'change' : 'changes'}`

/** Sends one admin request as the forms do: CSRF in the body, identity confirmation when asked, and a fresh confirmation token when the old one lapsed. */
async function send(method: string, url: string, body: Record<string, unknown>, csrf: string, confirm?: string): Promise<Reply> {
  let token = confirm
  const go = () => fetch(url, { method, headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ ...body, _csrf: csrf, ...(token ? { _confirm: token } : {}) }) })
  let res = await go()
  if (res.status === 428 && res.headers.get('x-artium-confirmation')) { token = res.headers.get('x-artium-confirmation')!; res = await go() }
  if (res.status === 401 && !res.redirected && (await res.clone().json() as { error?: { code?: string } }).error?.code === 'REAUTH_REQUIRED') {
    if (!await requestReauth(csrf)) return { ok: false, error: { code: 'REAUTH_CANCELLED', message: 'Identity confirmation was cancelled. Nothing was saved.', next: 'Confirm it is you to continue.' } }
    res = await go()
  }
  if (res.redirected) return { ok: false, redirect: res.url }
  const value = await res.json() as { error?: ApiError }
  return res.ok ? { ok: true, value } : { ok: false, error: value.error! }
}

export function initRoleEditor(rootEl: HTMLElement): void {
  initToolFilters(rootEl, $$(rootEl, 'section[data-tool]'))
  const dataEl = $(rootEl, '[data-role-editor-data]'); if (!dataEl?.textContent) return
  const data = JSON.parse(dataEl.textContent) as EditorData, review = $<HTMLDialogElement>(rootEl, '#sheet-review')
  if (sessionStorage.getItem(headingFocusKey)) { sessionStorage.removeItem(headingFocusKey); const h1 = $(document, 'h1'); if (h1) { h1.tabIndex = -1; h1.focus() } }
  const sheet = review && reviewSheet(review, data)
  const form = $<HTMLFormElement>(rootEl, 'form[data-role-editor]')
  if (form && data.baseline && sheet) initAccessForm(rootEl, form, data, data.baseline, data.names, sheet)
  if (sheet) for (const b of $$<HTMLButtonElement>(rootEl, '[data-remove-member]')) b.addEventListener('click', () => {
    void sheet.open({ title: `Remove ${b.dataset.memberName} from ${data.roleName}?`, saveLabel: 'Remove from role', opener: b, changes: null,
      preview: { url: `${data.api}/members/preview/put`, body: { add: [], remove: [b.dataset.removeMember], expectedRevision: data.revision } },
      save: { method: 'PUT', url: `${data.api}/members`, confirm: data.confirm.members }, saved: `${b.dataset.memberName} no longer has ${data.roleName}.` })
  })
  const add = $<HTMLFormElement>(rootEl, 'form[data-add-people]'); if (add) initAddPeople(add, data)
}

interface ReviewRequest {
  title: string, saveLabel: string, opener: HTMLElement, changes: RoleAccessChange[] | null
  preview: { url: string, body: Record<string, unknown> }, save: { method: string, url: string, confirm: string }, saved: string, after?: () => void
}

function reviewSheet(dlg: HTMLDialogElement, data: EditorData) {
  const title = $(dlg, 'h2')!, content = $(dlg, '[data-review-content]')!, message = $(dlg, '[data-sheet-message]')!, saveBtn = $<HTMLButtonElement>(dlg, '[data-review-save]')!
  const toolNames = data.names.tools
  let active: (ReviewRequest & { fingerprint: string | null }) | null = null
  const say = (text: string) => { message.textContent = text; if (text) message.focus() }
  dlg.addEventListener('close', () => { const opener = active?.opener; active = null; if (opener?.isConnected) opener.focus() })
  const show = (req: ReviewRequest, effect: AccessEffectShape | null, stale = false) => {
    const lines = effect?.groups.map(g => effectLines(g, toolNames)) ?? [], gainsWrite = lines.flat().some(l => l.kind === 'gain' && l.write)
    const changes = req.changes
    content.innerHTML = [
      stale ? `<div class="banner banner-warning" role="alert"><div class="banner-body"><div class="banner-title">What this change does changed since you opened the review</div><div class="banner-desc">Someone changed the people or access it affects. Nothing was saved. Check the effect below again, then save.</div></div></div>` : '',
      gainsWrite && effect ? `<div class="banner banner-warning"><div class="banner-body"><div class="banner-title">This gives new read/write access</div><div class="banner-desc">${esc(groupCount(effect, lines))} will be able to change things they cannot change today.</div></div></div>` : '',
      changes ? `<section class="stack gap-2"><h3>${changes.length === 1 ? '1 access change' : `${changes.length} access changes`}</h3><ul class="change-list">${changes.map(c => `<li><span>${esc(c.subject)}</span><span class="change-levels"><span class="badge badge-neutral">${esc(c.before)}</span><span aria-hidden="true">→</span><span class="sr-only">to</span><span class="badge ${c.gives ? 'badge-info' : 'badge-neutral'}">${esc(c.after)}</span></span></li>`).join('')}</ul></section>` : '',
      effect ? `<section class="stack gap-2"><h3>${effect.peopleAffected === 1 ? '1 person affected' : `${effect.peopleAffected} people affected`}</h3>${effect.groups.length ? effect.groups.map((g, i) => `<div class="effect-group stack gap-1"><ul class="effect-lines">${lines[i]!.length ? lines[i]!.map(l => `<li class="effect-${l.kind}">${l.kind === 'note' ? '' : `<strong>${l.kind}</strong> `}${esc(l.kind === 'note' ? l.text : l.text.replace(/^(gain|lose) /, ''))}</li>`).join('') : '<li class="effect-note">No tool access changes</li>'}</ul><details${g.count <= 10 ? ' open' : ''}><summary>${g.count === 1 ? '1 person' : `${g.count} people`}</summary><ul class="effect-people">${g.people.map(p => `<li>${esc(p.displayName)} <span class="supporting">${esc(p.username)}</span></li>`).join('')}</ul></details></div>`).join('') : '<p class="supporting">Nobody’s access changes now.</p>'}</section>` : '',
      data.generated.length ? `<p class="supporting">${data.generated.length === 1 ? '1 generated role was' : `${data.generated.length} generated roles were`} built from this role and ${data.generated.length === 1 ? 'does' : 'do'} not follow its changes: ${data.generated.map(g => `<a href="${esc(g.href)}">${esc(g.name)}</a>`).join(', ')}.</p>` : '',
      `<section class="stack gap-1"><h3>When it applies</h3><p class="supporting">On each person’s next call, including calls with existing sessions and tokens. A command that is already running is not stopped. If anyone joins or leaves the role before you save, you will see this review again.</p></section>`,
    ].join('')
  }
  saveBtn.addEventListener('click', async () => {
    const req = active; if (!req?.fingerprint || saveBtn.disabled) return
    saveBtn.disabled = true; say('')
    try {
      const reply = await send(req.save.method, req.save.url, { ...req.preview.body, accessFingerprint: req.fingerprint }, data.csrf, req.save.confirm)
      if (active !== req) return
      if (!reply.ok && 'redirect' in reply) { location.assign(reply.redirect); return }
      if (!reply.ok) {
        if (reply.error.code === 'ACCESS_PREVIEW_STALE' && reply.error.accessEffect) { req.fingerprint = reply.error.accessEffect.fingerprint; show(req, reply.error.accessEffect, true); $(content, '[role=alert]')?.setAttribute('tabindex', '-1'); $<HTMLElement>(content, '[role=alert]')?.focus(); return }
        say(`${reply.error.message} ${reply.error.next}`); return
      }
      sessionStorage.setItem(successKey, req.saved); sessionStorage.setItem(headingFocusKey, '1'); document.documentElement.setAttribute('data-role-saving', ''); req.after?.(); location.reload()
    } catch { say('The request could not complete. Reload the page to check the current state before trying again.') }
    finally { saveBtn.disabled = false }
  })
  return {
    async open(req: ReviewRequest) {
      active = { ...req, fingerprint: null }; title.textContent = req.title; saveBtn.textContent = req.saveLabel; say(''); content.textContent = 'Working out who this affects…'
      saveBtn.disabled = true; if (!dlg.open) dlg.showModal()
      try {
        const reply = await send('POST', req.preview.url, req.preview.body, data.csrf)
        if (active?.preview !== req.preview) return
        if (!reply.ok && 'redirect' in reply) { location.assign(reply.redirect); return }
        if (!reply.ok) { content.textContent = ''; say(`${reply.error.message} ${reply.error.next}`); return }
        const effect = reply.value as AccessEffectShape; active.fingerprint = effect.fingerprint; show(req, effect); saveBtn.disabled = false
      } catch { content.textContent = ''; say('The preview could not complete. Close this and try again.') }
    },
  }
}
const groupCount = (effect: AccessEffectShape, lines: ReturnType<typeof effectLines>[]) => { const n = effect.groups.reduce((sum, g, i) => sum + (lines[i]!.some(l => l.kind === 'gain' && l.write) ? g.count : 0), 0); return n === 1 ? '1 person' : `${n} people` }

function initAccessForm(rootEl: HTMLElement, form: HTMLFormElement, data: EditorData, baseline: RoleAccess, names: AccessNames, sheet: ReturnType<typeof reviewSheet>) {
  const input = (name: string) => form.elements.namedItem(name)
  const radio = (name: string): Level | null => { const r = input(name); return r instanceof RadioNodeList ? (r.value || null) as Level | null : null }
  const setRadio = (name: string, value: Level) => { const r = input(name); if (r instanceof RadioNodeList) for (const el of Array.from(r) as HTMLInputElement[]) el.checked = el.value === value }
  const box = (name: string) => { const b = input(name); return b instanceof HTMLInputElement ? b : null }
  const tools = $$(form, '[data-tool]'), toolOf = (el: HTMLElement) => el.dataset.tool!
  const ids = (tool: string, prefix: string) => $$<HTMLInputElement>(form, `input[type=radio][name^="${prefix}"]`).filter(r => r.closest<HTMLElement>('[data-tool]')?.dataset.tool === tool && r.value === 'none').map(r => r.name.slice(prefix.length))

  const draft = (): RoleAccess => {
    const access: RoleAccess = { tools: {}, sshHosts: {} }
    for (const section of tools) {
      const tool = toolOf(section)
      if (tool === 'ssh-axi') { for (const id of ids(tool, 'host.')) if (radio(`host.${id}`) === 'write') access.sshHosts[id] = { sudo: box(`sudo.${id}`)?.checked ?? false }; continue }
      const raw = box(`raw.${tool}`), old = baseline.tools[tool as keyof RoleAccess['tools']]
      const entry = { laterLevel: radio(`later.${tool}`) ?? 'none', rawApi: raw && !raw.hasAttribute('data-keep') ? raw.checked : old?.rawApi ?? false, instances: {} as Record<string, 'read' | 'write'> }
      for (const id of ids(tool, `level.${tool}.`)) { const l = radio(`level.${tool}.${id}`); if (l === 'read' || l === 'write') entry.instances[id] = l }
      if (old || entry.laterLevel !== 'none' || entry.rawApi || Object.keys(entry.instances).length) access.tools[tool as keyof RoleAccess['tools']] = entry
    }
    return access
  }
  const apply = (access: RoleAccess, only?: string) => {
    for (const section of tools) {
      const tool = toolOf(section); if (only && tool !== only) continue
      if (tool === 'ssh-axi') { for (const id of ids(tool, 'host.')) { setRadio(`host.${id}`, access.sshHosts[id] ? 'write' : 'none'); const s = box(`sudo.${id}`); if (s) s.checked = access.sshHosts[id]?.sudo ?? false } continue }
      const t = access.tools[tool as keyof RoleAccess['tools']]
      setRadio(`later.${tool}`, t?.laterLevel ?? 'none'); const raw = box(`raw.${tool}`); if (raw && !raw.hasAttribute('data-keep')) raw.checked = t?.rawApi ?? false
      for (const id of ids(tool, `level.${tool}.`)) setRadio(`level.${tool}.${id}`, t?.instances[id] ?? 'none')
    }
    sync()
  }

  const bar = $(form, '[data-save-bar]')!, count = $(bar, '[data-save-count]')!
  let changes: RoleAccessChange[] = []
  const sync = () => {
    changes = roleAccessChanges(baseline, draft(), names)
    const appearing = bar.hidden && changes.length > 0, words = changes.length ? `${unsaved(changes.length)} to ${data.roleName}` : ''
    bar.hidden = !changes.length; if (appearing) requestAnimationFrame(() => { count.textContent = words }); else count.textContent = words
    for (const section of tools) {
      const tool = toolOf(section), ssh = tool === 'ssh-axi', levels = ssh ? ids(tool, 'host.').map(id => radio(`host.${id}`)!) : ids(tool, `level.${tool}.`).map(id => radio(`level.${tool}.${id}`)!)
      const common = levels.length && levels.every(l => l === levels[0]) ? levels[0]! : null
      for (const r of $$<HTMLInputElement>(section, `input[name="all.${tool}"]`)) r.checked = r.value === common
      const badge = $(section, '[data-per-instance]'); if (badge) badge.hidden = common !== null
      const undo = $(section, '[data-tool-undo]'); if (undo) undo.hidden = !changes.some(c => c.tool === tool)
      if (ssh) for (const id of ids(tool, 'host.')) { const s = box(`sudo.${id}`); if (s) { const granted = radio(`host.${id}`) === 'write'; if (!granted) s.checked = false; s.disabled = !granted || !s.hasAttribute('data-sudo-account') } }
      else for (const id of ids(tool, `level.${tool}.`)) {
        const was = baseline.tools[tool as keyof RoleAccess['tools']]?.instances[id] ?? 'none', now = radio(`level.${tool}.${id}`)
        const tag = $(section, `input[name="${CSS.escape(`level.${tool}.${id}`)}"]`)?.closest('[data-target]')?.querySelector<HTMLElement>('[data-changed-from]')
        if (tag) { tag.hidden = now === was; tag.textContent = `Changed from ${levelWords[was]}` }
      }
      const summary = $(section, '[data-tool-summary]'); if (summary) summary.textContent = summaryOf(tool, levels, ssh)
    }
  }
  const summaryOf = (tool: string, levels: Level[], ssh: boolean) => {
    const parts = (ssh ? ['write', 'none'] as const : ['write', 'read', 'none'] as const).flatMap(l => { const n = levels.filter(x => x === l).length; return n ? [`${levelWords[l]} on ${n}`] : [] })
    const later = radio(`later.${tool}`); if (later && later !== 'none') parts.push(`Added later: ${levelWords[later]}`)
    if (box(`raw.${tool}`)?.checked) parts.push('Raw API')
    return parts.join(' · ') || (ssh ? 'No hosts yet' : 'No instances yet')
  }

  form.addEventListener('change', e => {
    const t = e.target; if (!(t instanceof HTMLInputElement)) return
    if (t.name.startsWith('all.')) { const tool = t.name.slice(4), prefix = tool === 'ssh-axi' ? 'host.' : `level.${tool}.`; for (const id of ids(tool, prefix)) setRadio(`${prefix}${id}`, t.value as Level) }
    sync()
  })
  form.addEventListener('submit', e => e.preventDefault())
  for (const section of tools) {
    const toggle = $<HTMLButtonElement>(section, '[data-tool-toggle]'), body = $(section, '.tool-body'), undo = $<HTMLButtonElement>(section, '[data-tool-undo]')
    undo?.addEventListener('click', () => { apply(baseline, toolOf(section)); $<HTMLInputElement>(section, 'input:checked:not([data-untracked])')?.focus() })
    if (!toggle || !body) continue
    const product = $(section, 'h3')?.textContent ?? '', setOpen = (open: boolean) => { body.hidden = !open; toggle.setAttribute('aria-expanded', String(open)); toggle.setAttribute('aria-label', `${open ? 'Hide' : 'Show'} ${product} details`); toggle.classList.toggle('open', open) }
    toggle.hidden = false; toggle.addEventListener('click', () => setOpen(body.hidden))
    setOpen(!$(section, '[data-per-instance]') || !$(section, '[data-per-instance]')!.hidden)
  }
  $(form, '[data-discard]')!.addEventListener('click', () => { apply(baseline); for (const el of $$(rootEl, '[data-restore-banner], [data-role-restore]')) el.remove(); if (new URL(location.href).searchParams.has('restore')) { const url = new URL(location.href); url.searchParams.delete('restore'); history.replaceState(null, '', url) } })
  $(form, '[data-review]')!.addEventListener('click', e => {
    const opener = e.currentTarget as HTMLElement, access = draft()
    if (!roleAccessChanges(baseline, access, names).length) return
    void sheet.open({ title: `Review changes to ${data.roleName}`, saveLabel: 'Save role', opener, changes: roleAccessChanges(baseline, access, names),
      preview: { url: `${data.api}/access/preview/put`, body: { access, expectedRevision: data.revision } },
      save: { method: 'PUT', url: `${data.api}/access`, confirm: data.confirm.access }, saved: `${data.roleName} saved. It applies on each person’s next call.`,
      after: () => { const url = new URL(location.href); url.searchParams.delete('restore'); history.replaceState(null, '', url) } })
  })
  window.addEventListener('beforeunload', e => { if (changes.length && !document.documentElement.hasAttribute('data-role-saving')) { e.preventDefault(); e.returnValue = '' } })
  const restore = $(rootEl, '[data-role-restore]'); if (restore?.textContent) apply(JSON.parse(restore.textContent) as RoleAccess); else sync()
}

function initToolFilters(rootEl: HTMLElement, tools: HTMLElement[]) {
  const f = $<HTMLFormElement>(rootEl, 'form[data-role-filter]'); if (!f) return
  const search = $<HTMLInputElement>(f, '[data-tool-filter]'), limited = $<HTMLInputElement>(f, '[data-limited-filter]'), showInput = $<HTMLInputElement>(f, '[data-show-input]'), shown = $(f, '[data-tools-shown]'), empty = $(rootEl, '[data-tools-empty]')
  let show = showInput && !showInput.disabled ? 'all' : 'with-access'
  const applyFilters = () => {
    const q = (search?.value ?? '').trim().toLowerCase(); let visible = 0
    for (const t of tools) { const on = (show === 'all' || t.hasAttribute('data-has-access')) && (!limited?.checked || t.hasAttribute('data-limited')) && (t.dataset.toolSearch ?? '').includes(q); t.hidden = !on; if (on) visible++ }
    if (shown) shown.textContent = `${visible} of ${tools.length} tools shown`; if (empty) empty.hidden = visible > 0
    for (const a of $$<HTMLAnchorElement>(rootEl, 'a[data-show]')) { const current = a.dataset.show === show && a.closest('form') === f; if (a.closest('form') !== f) continue; a.className = `btn btn-${current ? 'secondary' : 'ghost'} btn-sm`; current ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current') }
    const url = new URL(location.href); for (const [k, v] of [['q', q], ['show', show === 'all' ? 'all' : ''], ['limited', limited?.checked ? '1' : '']] as const) { if (v) url.searchParams.set(k, v); else url.searchParams.delete(k) }
    history.replaceState(null, '', url)
  }
  search?.addEventListener('input', applyFilters); limited?.addEventListener('change', applyFilters)
  f.addEventListener('submit', e => { e.preventDefault(); applyFilters() })
  rootEl.addEventListener('click', e => { const a = (e.target as Element | null)?.closest<HTMLAnchorElement>('a[data-show]'); if (!a) return; e.preventDefault(); show = a.dataset.show!; applyFilters() })
}

function initAddPeople(form: HTMLFormElement, data: EditorData) {
  const message = $(form, '[data-sheet-message]')!, submit = $<HTMLButtonElement>(form, '[data-add-submit]')!, search = $<HTMLInputElement>(form, '[data-candidate-filter]'), candidates = $$(form, '[data-candidate]'), empty = $(form, '[data-candidates-empty]')
  const toolNames = data.names.tools
  let fingerprint: string | null = null, pending = 0, timer: ReturnType<typeof setTimeout> | undefined
  const say = (text: string) => { message.textContent = text; if (text) message.focus() }
  const chosen = () => $$<HTMLInputElement>(form, 'input[name=add]:checked').map(b => b.value)
  const body = (add: string[]) => ({ add, remove: [], expectedRevision: data.revision })
  const ready = (on: boolean) => on ? submit.removeAttribute('aria-disabled') : submit.setAttribute('aria-disabled', 'true')
  const show = (effect: AccessEffectShape) => {
    const byPerson = new Map(effect.groups.flatMap(g => g.people.map(p => [p.id, g] as const)))
    for (const c of candidates) {
      const out = $(c, '[data-candidate-effect]')!, picked = $<HTMLInputElement>(c, 'input[name=add]')!.checked, g = byPerson.get(c.dataset.candidate!)
      out.innerHTML = !picked ? '' : !g ? '<p class="supporting">No tool access changes.</p>' : `<ul class="effect-lines">${effectLines(g, toolNames).map(l => `<li class="effect-${l.kind}">${l.kind === 'note' ? '' : `<strong>${l.kind}</strong> `}${esc(l.kind === 'note' ? l.text : l.text.replace(/^(gain|lose) /, ''))}</li>`).join('') || '<li class="effect-note">No tool access changes</li>'}</ul>`
    }
  }
  const preview = async () => {
    const add = chosen(), mine = ++pending; fingerprint = null; ready(false); say('')
    if (!add.length) { for (const c of candidates) $(c, '[data-candidate-effect]')!.innerHTML = ''; submit.textContent = 'Add people'; return }
    submit.textContent = add.length === 1 ? 'Add 1 person' : `Add ${add.length} people`
    try {
      const reply = await send('POST', `${data.api}/members/preview/put`, body(add), data.csrf)
      if (mine !== pending) return
      if (!reply.ok && 'redirect' in reply) { location.assign(reply.redirect); return }
      if (!reply.ok) { say(`${reply.error.message} ${reply.error.next}`); return }
      const effect = reply.value as AccessEffectShape; fingerprint = effect.fingerprint; show(effect); ready(true)
    } catch { if (mine === pending) say('The preview could not complete. Try again.') }
  }
  form.addEventListener('change', e => { if ((e.target as HTMLInputElement).name === 'add') { clearTimeout(timer); timer = setTimeout(() => void preview(), 200) } })
  search?.addEventListener('input', () => { const q = search.value.trim().toLowerCase(); let any = false; for (const c of candidates) { c.hidden = !(c.dataset.candidateSearch ?? '').includes(q) && !$<HTMLInputElement>(c, 'input[name=add]')!.checked; any ||= !c.hidden } if (empty) empty.hidden = any || !candidates.length })
  search?.addEventListener('keydown', e => { if (e.key !== 'Enter') return; e.preventDefault(); const url = new URL(location.href); url.searchParams.set('tab', 'people'); url.searchParams.set('sheet', 'add-people'); url.searchParams.set('people', search.value.trim()); location.assign(url) })
  form.addEventListener('submit', async e => {
    e.preventDefault(); const add = chosen(); if (!fingerprint || !add.length || submit.getAttribute('aria-disabled') === 'true') return
    ready(false); say('')
    try {
      const reply = await send('PUT', `${data.api}/members`, { ...body(add), accessFingerprint: fingerprint }, data.csrf, data.confirm.members)
      if (!reply.ok && 'redirect' in reply) { location.assign(reply.redirect); return }
      if (!reply.ok) {
        if (reply.error.code === 'ACCESS_PREVIEW_STALE' && reply.error.accessEffect) { fingerprint = reply.error.accessEffect.fingerprint; show(reply.error.accessEffect); ready(true); say('What adding these people does changed since the preview. Nothing was saved. Check each person again, then add them.'); return }
        ready(true); say(`${reply.error.message} ${reply.error.next}`); return
      }
      sessionStorage.setItem(successKey, add.length === 1 ? `1 person now has ${data.roleName}.` : `${add.length} people now have ${data.roleName}.`); sessionStorage.setItem(headingFocusKey, '1')
      const url = new URL(location.href); url.searchParams.delete('sheet'); url.searchParams.delete('people'); location.assign(url)
    } catch { ready(true); say('The request could not complete. Reload the page to check the current state before trying again.') }
  })
}
