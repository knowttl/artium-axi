import { isAccessChangeRoute, previewPath } from '../shared/access-change-routes.js'
import { confirmationRouteFor } from '../shared/confirmation-routes.js'
import { attrs, containsSwitch, html, raw, SwitchHtml, type HtmlPart, type RawHtml, type Tainted } from './html.js'

export type Tone = 'ok' | 'warn' | 'err' | 'info' | 'off' | 'neutral' | 'solid'
export interface Status { word: string, tone: Tone }
export const badgeVariants = { ok: 'success', warn: 'warning', err: 'error', info: 'info', off: 'neutral', neutral: 'neutral', solid: 'neutral' } as const
export const themeModes = ['system', 'light', 'dark'] as const
export type ThemeMode = typeof themeModes[number]
export interface ThemeSwitchProps { next: string }

const iconShapes = {
  home: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 14.6c1.8.7 3 2.6 3.5 5.4"/>',
  shield: '<path d="M12 3 4.5 6v6c0 4.5 3.2 7.8 7.5 9 4.3-1.2 7.5-4.5 7.5-9V6z"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3.5 6.5 8.5 6.5 8.5-6.5"/>',
  box: '<path d="M21 8 12 3 3 8v8l9 5 9-5z"/><path d="M3 8l9 5 9-5M12 13v8"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 6l3 3M15 8l2 2"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4-6 8-6s7 2 8 6"/>',
  lock: '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/>',
  unlock: '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 7.7-1.5"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  alert: '<path d="M12 3.5 2.5 20h19z"/><path d="M12 10v4.5M12 17.5h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5h.01"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  more: '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
  chev: '<path d="m9 6 6 6-6 6"/>',
  chevd: '<path d="m6 9 6 6 6-6"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/>',
  download: '<path d="M12 4v11M7 10.5l5 5 5-5M4 20h16"/>',
  test: '<path d="M20 12a8 8 0 1 1-2.3-5.7M20 4v4.5h-4.5"/>',
  book: '<path d="M5 4.5A1.5 1.5 0 0 1 6.5 3H19v15H6.5A1.5 1.5 0 0 0 5 19.5z"/><path d="M5 19.5A1.5 1.5 0 0 0 6.5 21H19"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
  cert: '<circle cx="12" cy="9" r="5"/><path d="m8.5 13-1.5 8 5-3 5 3-1.5-8"/>',
  pen: '<path d="M4 20h4L19 9l-4-4L4 16z"/>',
  logout: '<path d="M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 16l-4-4 4-4M6 12h10"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
  zap: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  sliders: '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
  monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
} as const
export type IconName = keyof typeof iconShapes

export const icon = (name: IconName) => html`<svg class="i" aria-hidden="true" viewBox="0 0 24 24">${raw(iconShapes[name])}</svg>`
export const badge = (label: string, variant: 'success' | 'warning' | 'error' | 'info' | 'neutral' = 'neutral') => html`<span class="badge badge-${variant}">${label}</span>`
export const statusBadge = (status: Status) => badge(status.word, badgeVariants[status.tone])
export const hid = (name: string, value: string | number, type?: string) => html`<input type="hidden" name="${name}"${type ? attrs({ 'data-type': type }) : ''} value="${value}" />`

export function tokenChip(label: string, o?: { href?: string, className?: string, dotOff?: boolean, title?: string }): RawHtml {
  const cls = `chip${o?.className ? ` ${o.className}` : ''}`
  const inner = html`${o?.dotOff ? raw('<span class="dot off" aria-hidden="true"></span>') : ''}<span>${label}</span>`
  return o?.href ? html`<a class="${cls}" href="${o.href}"${attrs({ title: o.title })}>${inner}</a>` : html`<span class="${cls}"${attrs({ title: o?.title })}>${inner}</span>`
}

export interface ButtonOptions {
  label: string, children?: HtmlPart, variant?: 'primary' | 'secondary' | 'ghost' | 'destructive', size?: 'sm' | 'md', type?: 'button' | 'submit' | 'reset'
  href?: string, icon?: IconName, iconOnly?: boolean, disabled?: boolean, ariaDisabled?: boolean, hidden?: boolean, fullWidth?: boolean
  className?: string, id?: string, name?: string, value?: string, attrs?: Record<string, string | number | boolean | null | undefined>
}

export function btn(o: ButtonOptions): RawHtml {
  const cls = ['btn', `btn-${o.variant ?? 'secondary'}`, o.size === 'sm' ? 'btn-sm' : '', o.iconOnly ? 'btn-icon' : '', o.fullWidth ? 'btn-full' : '', o.className ?? ''].filter(Boolean).join(' ')
  const ic = o.icon ? icon(o.icon) : ''
  const content = o.iconOnly ? ic : html`${ic}<span>${o.children ?? o.label}</span>`
  const extra = { id: o.id, hidden: o.hidden || undefined, 'aria-label': o.iconOnly || o.children ? o.label : undefined, 'aria-disabled': o.ariaDisabled || o.disabled ? 'true' : undefined, ...o.attrs }
  if (o.href && !o.disabled) return html`<a class="${cls}" href="${o.href}"${attrs(extra)}>${content}</a>`
  return html`<button type="${o.type ?? 'button'}" class="${cls}"${attrs({ name: o.name, value: o.value, disabled: o.disabled || undefined, ...extra })}>${content}</button>`
}

export function banner(o: { status: 'info' | 'warning' | 'error' | 'success', title: string, description?: HtmlPart, icon?: IconName, role?: string, endContent?: HtmlPart, children?: HtmlPart, attrs?: Record<string, string | number | boolean | null | undefined> }): RawHtml {
  const ic = o.icon ?? (o.status === 'success' ? 'check' : o.status === 'info' ? 'info' : 'alert')
  return html`<div class="banner banner-${o.status}"${attrs({ role: o.role, ...o.attrs })}><div class="banner-icon">${icon(ic)}</div><div class="banner-body"><div class="banner-title">${o.title}</div>${o.description ? html`<div class="banner-desc">${o.description}</div>` : ''}${o.children ?? ''}</div>${o.endContent ? html`<div class="banner-end">${o.endContent}</div>` : ''}</div>`
}

/** Shown on the SSO pages and where an invitation picks roles while the role model is in use (proposal section 7.3), because SSO role mapping is deferred. */
export const ssoRoleMappingNotice = () => banner({ status: 'warning', role: 'status', title: 'Role mapping is not yet supported in the new access model',
  description: 'Signing in with SSO or claiming an invitation gives no role and no access. Give each person a role on their person page.' })

export function panel(o: { title: string, description?: HtmlPart, link?: { href: string, label: string }, actions?: HtmlPart, children?: HtmlPart }): RawHtml {
  return html`<section class="card"><div class="card-head"><div class="grow"><h2>${o.title}</h2>${o.description ? html`<p class="supporting">${o.description}</p>` : ''}</div>${o.link ? btn({ href: o.link.href, label: o.link.label, variant: 'ghost', size: 'sm' }) : ''}${o.actions ?? ''}</div>${o.children ? html`<div class="card-body">${o.children}</div>` : ''}</section>`
}

export function emptyState(o: { title: string, description?: string, headingLevel?: 2 | 3, actions?: HtmlPart }): RawHtml {
  const tag = o.headingLevel === 3 ? 'h3' : 'h2'
  return html`<div class="empty-state"><${raw(tag)}>${o.title}</${raw(tag)}>${o.description ? html`<p class="supporting">${o.description}</p>` : ''}${o.actions ? html`<div class="empty-actions">${o.actions}</div>` : ''}</div>`
}
export const emptyCard = (o: Parameters<typeof emptyState>[0]) => html`<div class="card"><div class="card-body">${emptyState(o)}</div></div>`

export type TableCol = string | { label: string, cls?: string, srOnly?: boolean }
/** Gives each body cell its column's header as `data-label`, which the stacked-card layout shows before the value. Tables never nest, so every `<td` or `<th` in a row starts its next cell. */
function labelCells(rows: HtmlPart, cols: TableCol[]): RawHtml {
  const labels = cols.map(c => typeof c === 'string' ? c : c.srOnly ? null : c.label), body = html`${rows}`
  const labelled = body.value.replace(/<tr\b[\s\S]*?<\/tr>/g, row => {
    let cell = -1
    return row.replace(/<(td|th)\b([^>]*)>/g, (tag, name: string, rest: string) => { const label = ++cell === 0 ? null : labels[cell]; return name === 'td' && label && !/\sdata-label=/.test(rest) ? `<td${attrs({ 'data-label': label }).value}${rest}>` : tag })
  })
  return body instanceof SwitchHtml ? new SwitchHtml(labelled) : raw(labelled)
}

export function tbl(ariaLabel: string, cols: TableCol[], rows: HtmlPart, wrapClass = ''): RawHtml {
  return html`<div class="table-wrap${wrapClass ? ` ${wrapClass}` : ''}"><table class="tbl" aria-label="${ariaLabel}"><thead><tr>${cols.map(c => typeof c === 'string'
    ? html`<th scope="col">${c}</th>`
    : html`<th scope="col"${attrs({ class: c.cls })}>${c.srOnly ? html`<span class="sr-only">${c.label}</span>` : c.label}</th>`)}</tr></thead><tbody>${labelCells(rows, cols)}</tbody></table></div>`
}

export function metaList(items: [string, HtmlPart | false | null | undefined][], cls = ''): RawHtml {
  return html`<dl class="meta-list${cls ? ` ${cls}` : ''}">${items.filter(([, v]) => v !== false && v !== null && v !== undefined).map(([k, v]) => html`<div class="meta-item"><dt>${k}</dt><dd>${v}</dd></div>`)}</dl>`
}

export function chk(name: string, title: string, o?: { desc?: string, value?: string, checked?: boolean, bool?: boolean, id?: string, follow?: { checked: string, unchecked: string } }): RawHtml {
  const descId = o?.follow && o.id ? `${o.id}-hint` : undefined, desc = o?.follow ? (o.checked ? o.follow.checked : o.follow.unchecked) : o?.desc
  return html`<label class="check"><input type="checkbox" name="${name}"${attrs({ id: o?.id, value: o?.value, 'data-type': o?.bool ? 'boolean' : undefined, checked: o?.checked || undefined, 'aria-describedby': descId })} /><span><strong>${title}</strong>${desc ? html`<span${attrs({ id: descId, 'data-checked-text': o?.follow?.checked, 'data-unchecked-text': o?.follow?.unchecked })}>${desc}</span>` : ''}</span></label>`
}

export const asSwitch = (h: RawHtml) => new SwitchHtml(h.value)

/**
 * The one menu of the admin UI: a native `details`, so it opens and every item works before scripts load.
 * `initMenus` in menu-client.ts then lifts the open panel above the page, keeps it inside the screen, and closes it on Escape or a click elsewhere.
 */
export function menu(o: { button: HtmlPart, buttonClass: string, buttonAttrs?: Record<string, string | undefined>, className?: string, panelClass?: string, children: HtmlPart }): RawHtml {
  return html`<details class="menu${o.className ? ` ${o.className}` : ''}"><summary class="${o.buttonClass}"${attrs(o.buttonAttrs)}>${o.button}</summary><div class="menu-panel ${o.panelClass ?? 'menu-items'}">${o.children}</div></details>`
}

export const moreMenu = (ariaLabel: string, items: HtmlPart, o?: { id?: string, sm?: boolean }) =>
  menu({ button: icon('more'), buttonClass: `btn btn-icon ${o?.sm ? 'btn-ghost btn-sm' : 'btn-secondary'}`, buttonAttrs: { id: o?.id, 'aria-label': ariaLabel }, children: items })

export function fieldWrap(o: { label: string, inputId: string, description?: string, descriptionId?: string, hideLabel?: boolean, children: HtmlPart }): RawHtml {
  const descId = o.description ? (o.descriptionId ?? `${o.inputId}-hint`) : undefined
  return html`<div class="field"><label for="${o.inputId}"${o.hideLabel ? raw(' class="sr-only"') : ''}>${o.label}</label>${o.children}${o.description ? html`<p class="hint" id="${descId}">${o.description}</p>` : ''}</div>`
}

export function textInput(o: {
  label: string, name: string, id?: string, type?: string, value?: string, description?: string, placeholder?: string, hideLabel?: boolean
  size?: 'sm' | 'md', startIcon?: IconName, controlClassName?: string, autoComplete?: string, inputMode?: string, spellCheck?: boolean
  required?: boolean, disabled?: boolean, maxLength?: number, pattern?: string, form?: string, attrs?: Record<string, string | number | boolean | null | undefined>
}): RawHtml {
  const id = o.id ?? `field-${o.name.replace(/[^a-zA-Z0-9_-]/g, '-')}`
  const descId = o.description ? `${id}-hint` : undefined
  const control = html`<div class="astryx-text-input${o.size === 'sm' ? ' sm' : ''}">${o.startIcon ? html`<span class="input-ico" aria-hidden="true">${icon(o.startIcon)}</span>` : ''}<input id="${id}" name="${o.name}" type="${o.type ?? 'text'}" class="astryx-input${o.controlClassName ? ` ${o.controlClassName}` : ''}"${attrs({
    value: o.value ?? '', placeholder: o.placeholder, autocomplete: o.autoComplete, inputmode: o.inputMode,
    spellcheck: o.spellCheck === false ? 'false' : undefined, required: o.required || undefined, disabled: o.disabled || undefined,
    maxlength: o.maxLength, pattern: o.pattern, form: o.form, 'aria-describedby': descId, ...o.attrs,
  })} /></div>`
  if (o.hideLabel && !o.description) return html`<div class="field field-inline"><label class="sr-only" for="${id}">${o.label}</label>${control}</div>`
  return fieldWrap({ label: o.label, inputId: id, description: o.description, descriptionId: descId, hideLabel: o.hideLabel, children: control })
}

export function textArea(o: {
  label: string, name: string, id?: string, value?: string, description?: string, rows?: number, controlClassName?: string
  autoComplete?: string, spellCheck?: boolean, required?: boolean, disabled?: boolean, maxLength?: number, attrs?: Record<string, string | number | boolean | null | undefined>
}): RawHtml {
  const id = o.id ?? `field-${o.name.replace(/[^a-zA-Z0-9_-]/g, '-')}`
  const descId = o.description ? `${id}-hint` : undefined
  return fieldWrap({
    label: o.label, inputId: id, description: o.description, descriptionId: descId,
    children: html`<textarea id="${id}" name="${o.name}" rows="${o.rows ?? 4}" class="input${o.controlClassName ? ` ${o.controlClassName}` : ''}"${attrs({
      autocomplete: o.autoComplete, spellcheck: o.spellCheck === false ? 'false' : undefined,
      required: o.required || undefined, disabled: o.disabled || undefined, maxlength: o.maxLength, 'aria-describedby': descId, ...o.attrs,
    })}>${o.value ?? ''}</textarea>`,
  })
}

export const timeEl = (iso: string | null, empty = 'Not recorded') => iso === null ? html`${empty}` : html`<time datetime="${iso}" title="${iso}" data-local-time="">${iso}</time>`
export const lastChange = (actor: string | null, at: string | null) => at === null ? '' : html`<p class="card-meta supporting">Last changed ${actor ? html`by ${actor} ` : ''}on ${timeEl(at)}.</p>`
export const breakable = (text: string) => html`${text.split(/(?<=_)/).map((p, i) => i > 0 ? html`<wbr>${p}` : p)}`
export const mono = (text: string) => html`<span class="mono">${breakable(text)}</span>`

export interface TabLink { label: string, href: string, icon?: IconName, note: string | null, current: boolean }
export const tabsNav = (label: string, tabs: TabLink[]) => html`<nav class="tabs" aria-label="${label}">${tabs.map(t => btn({
  href: t.href, label: t.note ? `${t.label} ${t.note}` : t.label, variant: 'ghost', size: 'sm', icon: t.icon, attrs: { 'aria-current': t.current ? 'page' : undefined },
}))}</nav>`

export function themeSwitch(next: string, mode: ThemeMode): RawHtml {
  const labels: Record<ThemeMode, string> = { system: 'System', light: 'Light', dark: 'Dark' }
  return html`<form method="post" action="/theme">${hid('next', next)}<div class="btn-group" role="group" aria-label="Colour theme">${themeModes.map(o => btn({
    type: 'submit', name: 'theme', value: o, label: labels[o], size: 'sm', variant: o === mode ? 'secondary' : 'ghost', attrs: { 'aria-pressed': String(o === mode) },
  }))}</div></form>`
}

export const pagerFooter = (summary: string, prev: { href: string | null, label: string }, next: { href: string | null, label: string }, inCard = true) =>
  html`<div class="${inCard ? 'card-foot' : 'pager-row'}"><span class="supporting">${summary}</span>${prev.href || next.href ? html`<nav class="row" aria-label="Pages">${btn({ href: prev.href ?? undefined, disabled: !prev.href, label: prev.label, variant: 'secondary', size: 'sm' })}${btn({ href: next.href ?? undefined, disabled: !next.href, label: next.label, variant: 'secondary', size: 'sm' })}</nav>` : ''}</div>`

export const copyBlock = (label: string, text: string) =>
  html`<div class="copyblock" data-copy-scope=""><pre class="code" data-copy-source="" aria-label="${label}">${text}</pre><button type="button" class="btn btn-secondary btn-sm" data-copy="" aria-label="Copy: ${label}">${icon('copy')}Copy</button><p class="copy-status" role="status" data-copy-status=""></p></div>`

export const copyField = (label: string, value: string) =>
  html`<div class="copy-group" data-copy-scope=""><div class="copyfield"><input class="input" data-copy-source="" readonly aria-label="${label}" value="${value}" />${btn({ type: 'button', label: 'Copy', variant: 'secondary', icon: 'copy', attrs: { 'data-copy': '' } })}</div><p class="copy-status" data-copy-status="" role="status"></p></div>`

/** One choice of a filter row. The "Any" option sends an empty value, so an unset filter adds nothing to the address, unless the list needs a value to tell it apart (`anyValue`). */
export interface FilterSelect { name: string, label: string, any: string, anyValue?: string, value: string, options: readonly (readonly [value: string, text: string])[] }
/**
 * The one filter row above every list (proposal section 2.5, Filters): search on the left, then native selects, then the count on the right, with Clear while any filter is set.
 * It is a plain GET form, so it filters before scripts load. Once scripts load a changed select applies at once (`data-filter-form`), unless the list filters itself (`live`).
 */
export function filterRow(o: {
  action: string, label: string, search: { name: string, label: string, value: string, placeholder: string, maxLength: number, attrs?: Record<string, string> }
  alsoSearch?: HtmlPart, selects?: readonly FilterSelect[], extra?: HtmlPart, hidden?: HtmlPart, count: HtmlPart, countAttrs?: Record<string, string>, clearHref: string | null, clearHidden?: boolean, live?: Record<string, string>, apply?: 'always' | 'until-hydrated'
}): RawHtml {
  return html`<form${attrs({ class: 'filters filter-row', method: 'get', action: o.action, role: 'search', 'aria-label': o.label, ...(o.live ?? { 'data-filter-form': '' }) })}>
    ${textInput({ label: o.search.label, hideLabel: true, type: 'search', name: o.search.name, value: o.search.value, size: 'sm', startIcon: 'search', placeholder: o.search.placeholder, maxLength: o.search.maxLength, attrs: o.search.attrs })}${o.alsoSearch ?? ''}
    ${(o.selects ?? []).map(f => html`<select class="select" name="${f.name}" aria-label="${f.label}"><option value="${f.anyValue ?? ''}">${f.any}</option>${f.options.map(([v, t]) => html`<option value="${v}"${v === f.value ? raw(' selected') : ''}>${t}</option>`)}</select>`)}
    ${o.extra ?? ''}${o.hidden ?? ''}
    ${btn({ type: 'submit', label: 'Apply', variant: 'secondary', size: 'sm', attrs: (o.apply ?? 'until-hydrated') === 'until-hydrated' ? { 'data-hide-on-hydrate': '' } : undefined })}
    ${o.clearHref ? html`<a class="link filter-clear" href="${o.clearHref}" data-filter-clear=""${o.clearHidden ? raw(' hidden') : ''}>Clear</a>` : ''}
    <span${attrs({ class: 'count-note supporting', 'aria-live': 'polite', ...o.countAttrs })}>${o.count}</span>
  </form>`
}

export interface RoleOption { id: string, name: string, detail: string }
/** An optional single choice, because a person has at most one role. The API takes it as a list, which stays empty for "No role". */
export const roleOptions = (legend: string, roles: RoleOption[]) =>
  html`<fieldset class="options"><legend>${legend}</legend><input type="hidden" name="roleIds" disabled data-type="array" />${roles.length
    ? [{ id: '', name: 'No role', detail: 'Assign one later on the person page.' }, ...roles].map(r => html`<label class="check"><input type="radio" name="roleIds" value="${r.id}"${attrs({ checked: r.id === '' || undefined })} /><span><strong>${r.name}</strong><span>${r.detail}</span></span></label>`)
    : html`<p class="hint">No roles yet. Create a role on Roles to grant tool access.</p>`}</fieldset>`

/** The title is the action as a question and the action repeats its verb. Neither may default to the label of the control that opened the dialog. The consequence says only what will happen. */
export interface Confirmation { consequence: string, title: `${string}?`, action: string, typedName?: string }
const restatingOpeners = /^(are you sure|you are about to|this will|do you want)\b/i
/**
 * How a consequence says its dialog's question again, or undefined when it does not.
 * User-chosen names can contain question marks, including as their last character.
 */
function restatement({ consequence, title, action }: Confirmation): string | undefined {
  const text = consequence.trim(), firstWord = (s: string) => s.trim().split(/\s+/)[0]!.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, '').toLowerCase(), word = firstWord(text)
  if (text.startsWith(title)) return `repeats its title "${title}"`
  if (text.endsWith('?') || text.split(/(?<=[.?!])\s/, 1)[0]!.endsWith('?')) return 'asks a question'
  const opener = restatingOpeners.exec(text)?.[0]
  if (opener) return `opens with "${opener}"`
  if (word && [title, action].some(s => firstWord(s) === word)) return `starts with "${word}", as its title or button does`
  return undefined
}
export interface ConfirmationTokens { issued: Record<string, string>, mint?: (method: string, path: string, name: string) => string }
export const ConfirmationTokenContext = null as unknown as { Provider?: unknown }
let activeConfirmations: ConfirmationTokens = { issued: {} }
export function withConfirmations<T>(tokens: ConfirmationTokens, fn: () => T): T {
  const prev = activeConfirmations
  activeConfirmations = tokens
  try { return fn() } finally { activeConfirmations = prev }
}
interface ActionFormBase {
  action: string, method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', csrf: string, confirmation?: Confirmation, successUrl?: string, successMessage?: string
  trackChanges?: boolean, claimLink?: boolean, bodyMode?: 'token-settings' | 'create-token', createdToken?: boolean, saveTool?: string, retestUrl?: string
  className?: string, attributes?: Record<string, string | boolean | undefined>, children: HtmlPart
}
/**
 * `previewedOnPage`: the page already showed this access change's preview and the form carries its `accessFingerprint`, so the confirmation does not preview it again.
 * `staleUrl` is the page that previews it again, opened when the save is refused because the effect changed since.
 */
export type ActionFormProps = ActionFormBase & ({ previewedOnPage?: undefined, staleUrl?: undefined } | { previewedOnPage: true, staleUrl: string })

const mintToken = (method: string, action: string, typedName = '') =>
  activeConfirmations.issued[JSON.stringify([method, action, typedName])] ??= activeConfirmations.mint?.(method, action, typedName) ?? ''

export function actionForm(p: ActionFormProps): RawHtml {
  const { action, method, csrf, confirmation, successUrl, successMessage, trackChanges, claimLink, bodyMode, createdToken, saveTool, retestUrl, className, attributes, children } = p
  const route = confirmationRouteFor(method, action)
  if (Boolean(route) !== Boolean(confirmation) || route && (route.tier === 3) !== Boolean(confirmation?.typedName)) {
    throw new Error(`${method} ${action} and its confirmation disagree with the confirmation routes`)
  }
  // The dialog shows the title above the consequence, so a consequence that restates it says it twice.
  const restated = confirmation && restatement(confirmation)
  if (restated) throw new Error(`${method} ${action}: the confirmation's consequence ${restated}`)
  const access = isAccessChangeRoute(method, action)
  if (p.previewedOnPage && !access) throw new Error(`${method} ${action} is not an access change, so it has no preview`)
  if (access && !p.previewedOnPage && !confirmation) throw new Error(`${method} ${action} changes access, so its form needs a confirmation to show the preview in`)
  // The save needs the fingerprint of a preview that only the page script fetches, so the form stays gated until scripts load.
  const previewInDialog = access && !p.previewedOnPage, native = Boolean(route?.native) && !previewInDialog
  const token = confirmation && mintToken(method, action, confirmation.typedName)
  return html`<form${attrs({
    class: className, 'data-api': '', 'data-method': method, action, method: 'post',
    'data-confirm': confirmation?.consequence, 'data-confirm-title': confirmation?.title, 'data-confirm-action': confirmation?.action,
    'data-confirm-name': confirmation?.typedName, 'data-confirm-token': token || undefined,
    'data-success-url': successUrl, 'data-success-message': successMessage, 'data-tracked': trackChanges ? '' : undefined,
    'data-claim-link': claimLink ? '' : undefined, 'data-body-mode': bodyMode, 'data-created-token': createdToken ? '' : undefined,
    'data-save-tool': saveTool, 'data-retest-url': retestUrl, 'data-access-preview': previewInDialog ? previewPath({ method, path: action }) : undefined, 'data-stale-url': p.staleUrl, ...attributes,
  })}>${hid('_csrf', csrf)}${confirmation && native ? html`${hid('_confirmTitle', confirmation.title)}${hid('_confirmAction', confirmation.action)}${hid('_confirmText', confirmation.consequence)}` : ''}<fieldset data-hydration-gate=""${native ? '' : raw(' disabled')}>${children}</fieldset></form>`
}

type NoSwitch<C> = Tainted<C> extends SwitchHtml ? { 'A switch applies at once, so it cannot sit in a tracked form. Use a checkbox.': never } : unknown
export type TrackedFormProps<C> = Omit<ActionFormBase, 'children' | 'confirmation' | 'trackChanges'> & { confirmation: Confirmation, children: C & NoSwitch<C> }

/** A form edited in place and saved once through its save bar, which appears only while something changed. */
export function trackedForm<C extends HtmlPart>(p: TrackedFormProps<C>): RawHtml {
  if (containsSwitch(p.children)) throw new Error(`${p.method} ${p.action} places a switch inside a tracked form`)
  return actionForm({ ...p, trackChanges: true, children: html`${formMessage()}${p.children}${saveBar('Save')}` })
}

/** The save bar of a form marked data-tracked. Discard resets the form and the primary button submits it. */
export const saveBar = (submit: string, submitId?: string) => html`<div class="save-bar" role="region" aria-label="Unsaved changes" data-save-bar="" hidden><span class="save-bar-count" data-save-count="" aria-live="polite"></span><div class="row gap-2">${btn({ type: 'reset', label: 'Discard', variant: 'ghost', size: 'sm' })}${btn({ type: 'submit', label: submit, variant: 'primary', size: 'sm', id: submitId, ariaDisabled: true, attrs: { 'data-dirty-submit': '' } })}</div></div>`

export const revisionInput = (value: number) => hid('expectedRevision', value, 'number')
export const formMessage = () => raw('<p class="message" data-sheet-message="" role="alert" tabindex="-1"></p>')
export const sheetTriggerAttrs = (sheetId: string) => ({ 'data-sheet': sheetId })
export const sheetCancel = (closeHref: string) => btn({ href: closeHref, label: 'Cancel', variant: 'ghost', attrs: { 'data-sheet-close': '' } })

export interface SheetOptions {
  name: string, open: boolean, query?: readonly string[], returnFocusId?: string, closeHref: string, title: string, description: string, submit: string
  action: string, method?: 'POST' | 'PUT' | 'PATCH', csrf: string, confirmation?: Confirmation, trackChanges?: boolean
  successUrl?: string, successMessage?: string, claimLink?: boolean, saveTool?: string, footLead?: HtmlPart, children: HtmlPart
}

export function sheetFrame(o: Pick<SheetOptions, 'name' | 'open' | 'query' | 'returnFocusId' | 'closeHref' | 'title' | 'description' | 'children'>): RawHtml {
  const id = `sheet-${o.name}`
  return html`${o.open ? html`<a class="scrim" href="${o.closeHref}" tabindex="-1" aria-hidden="true" data-sheet-scrim=""></a>` : ''}<dialog class="sheet" id="${id}" aria-labelledby="${id}-title"${attrs({ open: o.open || undefined, 'data-sheet-query': (o.query ?? ['sheet']).join(','), 'data-return-focus': o.returnFocusId })}><div class="sheet-head"><div class="grow"><h2 id="${id}-title">${o.title}</h2><p class="supporting">${o.description}</p></div>${btn({ href: o.closeHref, label: 'Close', icon: 'x', iconOnly: true, variant: 'ghost', size: 'sm', attrs: { 'data-sheet-close': '' } })}</div>${o.children}</dialog>`
}

export function sheet(o: SheetOptions): RawHtml {
  return sheetFrame({
    name: o.name, open: o.open, query: o.query, returnFocusId: o.returnFocusId, closeHref: o.closeHref, title: o.title, description: o.description,
    children: actionForm({
      action: o.action, method: o.method ?? 'POST', csrf: o.csrf, confirmation: o.confirmation, trackChanges: o.trackChanges,
      successUrl: o.successUrl, successMessage: o.successMessage, claimLink: o.claimLink, saveTool: o.saveTool,
      children: html`<div class="sheet-body stack gap-3">${formMessage()}${o.children}</div><div class="sheet-foot">${sheetCancel(o.closeHref)}${o.footLead ?? ''}${btn({ type: 'submit', label: o.submit, variant: 'primary', ariaDisabled: o.trackChanges, attrs: o.trackChanges ? { 'data-dirty-submit': '' } : undefined })}</div>`,
    }),
  })
}

export function modal(id: string, title: HtmlPart, body: HtmlPart, foot: HtmlPart, o?: { cls?: string, titleAttrs?: Record<string, string>, extra?: Record<string, string | number | boolean | null | undefined>, wrapForm?: boolean }): RawHtml {
  const inner = html`<div class="modal-head"><h2 id="${id}-title"${attrs(o?.titleAttrs)}>${title}</h2></div><div class="modal-body stack${o?.cls === 'modal-wide' ? ' gap-3' : ''}">${body}</div><div class="modal-foot">${foot}</div>`
  return html`<dialog id="${id}" class="modal${o?.cls ? ` ${o.cls}` : ''}" aria-labelledby="${id}-title"${attrs(o?.extra)}>${o?.wrapForm ? html`<form data-reauth-form="">${inner}</form>` : inner}</dialog>`
}

export const confirmationDialog = () => modal('confirmation', '', html`<p id="confirmation-consequence" data-consequence=""></p>${banner({ status: 'warning', role: 'alert', title: 'What this change does changed since you confirmed it', description: 'Nothing was saved. Check the new effect below, then confirm again.', attrs: { 'data-access-stale': '', hidden: true } })}<div class="stack gap-2" data-access-effect="" aria-live="polite" hidden></div><div class="field" data-confirm-name-wrap="" hidden><label for="confirmation-name" data-confirm-name-label=""></label><div class="astryx-text-input"><input id="confirmation-name" class="astryx-input" type="text" autocomplete="off" spellcheck="false" data-confirm-name-input="" /></div></div>`,
  html`${btn({ type: 'button', value: 'cancel', label: 'Cancel', variant: 'ghost', attrs: { 'data-confirm-cancel': '' } })}${btn({ type: 'button', value: 'confirmed', label: 'Confirm', variant: 'primary', attrs: { 'data-confirm-button': '' } })}`,
  { titleAttrs: { 'data-confirm-title-el': '' } })

export const leaveDialog = () => modal('leave', 'Leave without saving?', html`<p id="leave-text" data-leave-text="">Your unsaved changes on this page will be lost.</p>`,
  html`${btn({ type: 'button', label: 'Keep editing', variant: 'ghost', attrs: { 'data-leave-stay': '' } })}${btn({ type: 'button', label: 'Discard changes', variant: 'destructive', attrs: { 'data-leave-go': '' } })}`,
  { extra: { 'aria-describedby': 'leave-text' } })

export const reauthDialog = (sso: boolean) => modal('reauth-dialog', sso ? 'Confirm your identity' : 'Confirm it’s you',
  html`<p>Sensitive changes need a confirmation every 15 minutes. ${sso ? 'Confirm with your provider in a new window.' : 'Enter your password.'} Cancel keeps your draft.</p>${!sso ? textInput({ label: 'Password', name: 'password', id: 'reauth-password', type: 'password', autoComplete: 'current-password', required: true }) : ''}<div class="banner banner-error" role="alert" data-reauth-error="" hidden><div class="banner-icon">${icon('alert')}</div><div class="banner-body"><div class="banner-title" data-reauth-error-text=""></div><div class="banner-desc message-detail" data-reauth-error-detail=""></div></div></div>`,
  html`${btn({ type: 'button', label: 'Cancel', variant: 'ghost', attrs: { 'data-reauth-cancel': '' } })}${btn({ type: 'submit', label: 'Confirm and continue', variant: 'primary', attrs: { 'data-reauth-submit': '' } })}`,
  { extra: { 'data-reauth-sso': sso ? 'true' : 'false' }, wrapForm: true })

export const claimLinkDialog = () => modal('invitation-link', 'Copy the invitation link now',
  html`<p>This link is shown once. Send it to the person over a channel you trust. Their provider must be enabled before they can claim it.</p><div class="copy-group" data-copy-scope=""><div class="copyfield"><input class="input" data-copy-source="" data-claim-link-input="" readonly aria-label="Invitation link" />${btn({ type: 'button', label: 'Copy', variant: 'primary', icon: 'copy', attrs: { 'data-copy': '' } })}</div><p class="copy-status" role="status" data-copy-status=""></p></div>`,
  btn({ type: 'button', label: 'Done', variant: 'secondary', attrs: { 'data-claim-link-done': '' } }))

export const createdTokenDialog = () => modal('created-token', 'Copy your token now',
  html`<p>It will not be shown again.</p><label class="field"><span>Token</span><input class="input mono" readonly autocomplete="off" data-created-token-input="" /></label>`,
  btn({ type: 'button', label: 'Done', variant: 'secondary', attrs: { 'data-created-token-done': '' } }))

export const toastRegion = () => raw('<div class="toast-region" data-toast-region="" aria-live="polite"></div>')
