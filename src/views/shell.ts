import { toolProducts } from '../shared/tool-products.js'
import { attrs, html, raw, type HtmlPart, type RawHtml } from './html.js'
import { announceReauth, reauthCompleteMessage, reauthEvent, reauthRequestEvent, requestReauth, type ReauthState } from './reauth.js'
import { confirmationEffectHtml, type AccessEffectShape } from './role-access-changes.js'
import { banner, btn, hid, icon, metaList, sheetTriggerAttrs, textArea, textInput, themeSwitch, timeEl, type IconName, type ThemeMode, type ThemeSwitchProps } from './ui.js'
export { announceReauth, reauthCompleteMessage, reauthEvent, reauthRequestEvent, requestReauth, type ReauthState }

export function reauthPill(remainingMs: number): RawHtml {
  const m = Math.ceil(Math.max(0, remainingMs) / 60_000)
  return html`<span class="unlock ${m ? 'on' : 'off'}" data-reauth-pill="" data-reauth-ms="${remainingMs}" title="Changes need an identity confirmation in the last 15 minutes. You are asked to confirm when you save.">${icon(m ? 'unlock' : 'lock')}<span data-reauth-text="">${m ? `Changes unlocked · ${m} min` : 'Changes locked'}</span></span>`
}

export interface NavigationLink { href: string, label: string, icon: IconName, current: boolean }
export interface NavigationSection { title?: string, links: NavigationLink[] }
export interface AccountMenuProps { name: string, initials: string, method: string, links: NavigationLink[], csrf: string }
export interface HelpPanelProps { title: string, paragraphs: string[] }
export interface FrameAction { id?: string, label: string, href: string, variant: 'primary' | 'secondary', icon: IconName, sheet?: string, disabled?: boolean }
export interface FrameProps {
  title: string, description?: string, actions?: FrameAction[], crumbs: { label: string, href?: string }[], brand: { name: string, href: string }
  navigation: NavigationSection[], account: AccountMenuProps, reauth: ReauthState, sso: boolean, themeSwitch: ThemeSwitchProps, help: HelpPanelProps
  /** The access model while its trial runs or is paused (proposal section 2.2), shown as a bar on every admin page. */
  trial: 'trial' | 'trial-paused' | null
}

const trialBar = (trial: 'trial' | 'trial-paused') => banner({
  status: trial === 'trial' ? 'info' : 'warning', icon: 'shield', attrs: { 'data-access-trial': trial, 'aria-label': 'Access model', role: 'region' },
  title: trial === 'trial' ? 'Trial of the new access model' : 'Trial paused: the old access model is deciding',
  description: trial === 'trial' ? 'The new model decides every call. Going back is one setting on the migration page.' : 'The old model decides from its copy of the new records. Some people have less than their role gives until the trial resumes.',
  endContent: btn({ href: '/admin/access-migration', label: 'Open trial controls', variant: 'secondary', size: 'sm' }),
})

const navLinks = (sections: NavigationSection[]) => html`${sections.map(({ title, links }) =>
  html`<div class="nav-section">${title ? html`<div class="nav-heading">${title}</div>` : ''}${links.map(l =>
    html`<a class="nav-item${l.current ? ' active' : ''}" href="${l.href}"${attrs({ 'aria-current': l.current ? 'page' : undefined })}>${icon(l.icon)}<span>${l.label}</span></a>`)}</div>`)}`

const accountMenu = ({ name, initials, method, links, csrf, sso }: AccountMenuProps & { sso: boolean }) => html`<details class="account-menu up">
  <summary><span class="avatar" aria-hidden="true">${initials}</span><span class="who"><span class="sr-only">Signed in as </span><strong>${name}</strong><span>${method}</span></span>${icon('chevd')}</summary>
  <div class="popover">
    ${links.length ? html`${links.map(l => html`<a href="${l.href}"${attrs({ 'aria-current': l.current ? 'page' : undefined })}>${icon(l.icon)}${l.label}</a>`)}<hr />` : ''}
    <form method="post" action="/logout">${hid('_csrf', csrf)}${sso ? html`<label class="check"><input type="checkbox" name="providerLogout" value="true" /> Also sign out of your identity provider</label>` : ''}<button type="submit" class="btn btn-ghost btn-sm">${icon('logout')}Sign out</button></form>
  </div>
</details>`

export function renderFrame({ title, description, actions, crumbs, brand, navigation, account, reauth, sso, themeSwitch: ts, help, trial, mode, children }: FrameProps & { mode: ThemeMode, children: HtmlPart }): RawHtml {
  const pill = reauthPill(reauth.remainingMs), label = navigation.length ? 'Administration' : 'Account', acct = accountMenu({ ...account, sso })
  const controls = (cls: string) => html`<div class="frame-controls ${cls}">${pill}<div class="frame-theme">${themeSwitch(ts.next, mode)}</div></div>`
  return html`<div class="app-shell">
    <aside class="astryx-app-shell-sidenav frame-side" aria-label="${label}">
      <div class="side-head"><a class="brand-link" href="${brand.href}"><span class="logo" aria-hidden="true">${brand.name[0] ?? ''}</span><span>${brand.name}</span></a></div>
      <nav class="side-nav" aria-label="${label}">${navLinks(navigation)}</nav>
      <div class="side-foot">${acct}</div>
    </aside>
    <div class="shell-main">
      <header class="topbar frame-topbar" role="presentation">
        <nav class="frame-mobile-nav" aria-label="${label}"><details><summary class="btn btn-ghost btn-sm" data-testid="mobile-nav-toggle">${navigation.length ? 'Navigation' : 'Menu'}</summary><div class="frame-mobile-menu">${navLinks(navigation)}${controls('frame-controls-drawer')}<div class="side-foot">${acct}</div></div></details></nav>
        <ol class="crumbs">${crumbs.map((c, i) => html`<li>${i === crumbs.length - 1 ? html`<strong aria-current="page">${c.label}</strong>` : c.href ? html`<a href="${c.href}">${c.label}</a>` : html`<span>${c.label}</span>`}</li>`)}</ol>
        <div data-frame-slot="header-end">${controls('frame-controls-header')}<div><details class="page-help learn"><summary class="btn btn-ghost btn-sm" aria-label="Learn">${icon('book')}<span class="label">Learn</span></summary><div class="learn-panel"><h2>Help with ${help.title.toLowerCase()}</h2>${help.paragraphs.map(p => html`<p>${p}</p>`)}</div></details></div></div>
      </header>
      <main id="main" class="content"><div class="stack gap-4">
        ${trial ? trialBar(trial) : ''}
        <div class="page-head">
          <div class="stack gap-1"><h1>${title}</h1>${description ? html`<p class="supporting">${description}</p>` : ''}</div>
          ${actions?.length ? html`<div class="row wrap gap-2">${actions.map(a => btn({ href: a.href, disabled: a.disabled, label: a.label, variant: a.variant, icon: a.icon, id: a.sheet ? undefined : a.id, attrs: a.sheet ? sheetTriggerAttrs(a.sheet) : undefined }))}</div>` : ''}
        </div>
        ${children}
      </div></main>
    </div>
  </div>`
}

export interface AuthButton { label: string, tone: 'primary' | 'secondary' | 'ghost' | 'destructive', href?: string, name?: string, value?: string, marker?: string, back?: true }
export interface AuthField { id: string, name: string, label: string, type: 'text' | 'password' | 'textarea', autoComplete: string, hint?: string, maxLength?: number, mono?: true, optional?: true }
export type AuthBlock =
  | { kind: 'text', parts: (string | { code: string })[], hint?: true }
  | { kind: 'divider', label: string }
  | { kind: 'banner', status: 'success' | 'warning', text: string }
  | { kind: 'code', value: string }
  | { kind: 'details', rows: { label: string, value: string, mono?: true, time?: true, copyLabel?: string }[] }
  | { kind: 'buttons', buttons: AuthButton[], row?: true }
  | { kind: 'form', action: string, fields: AuthField[], blocks: AuthBlock[], post?: { csrf: string, hidden?: Record<string, string> } }
  | { kind: 'access-effect', effect: AccessEffectShape }
export interface AuthProps {
  title: string, description?: string, mark?: { icon: IconName, tone: 'ok' | 'warn' | 'neutral' }, brand: { name: string, href: string }
  blocks: AuthBlock[], footnote?: string, signedIn?: { name: string, csrf: string, sso: boolean }, help: string[], themeSwitch?: ThemeSwitchProps
}

const toolNames = Object.fromEntries(Object.entries(toolProducts).map(([tool, p]) => [tool, p.name]))
function renderAuthBlock(b: AuthBlock): RawHtml {
  switch (b.kind) {
    case 'text': return html`<p${b.hint ? attrs({ class: 'supporting' }) : ''}>${b.parts.map(p => typeof p === 'string' ? p : html`<code>${p.code}</code>`)}</p>`
    case 'divider': return html`<div class="divider"><span>${b.label}</span></div>`
    case 'access-effect': return raw(confirmationEffectHtml(b.effect, toolNames))
    case 'banner': return banner({ status: b.status, title: b.text })
    case 'code': return html`<div class="card card-muted"><div role="group" aria-label="Code"><p class="auth-code">${b.value}</p></div></div>`
    case 'details': return metaList(b.rows.map(({ label, value, mono, time, copyLabel }) => [label, copyLabel
      ? html`<span data-copy-scope=""><code data-copy-source="">${value}</code> ${btn({ type: 'button', variant: 'ghost', size: 'sm', label: `Copy ${copyLabel}`, icon: 'copy', attrs: { 'data-copy': '' } })}<span role="status" data-copy-status=""></span></span>`
      : mono ? html`<code>${value}</code>` : time ? timeEl(value) : value]))
    case 'buttons': return html`<div class="${b.row ? 'row gap-2' : 'stack gap-2'}">${b.buttons.map(({ label, tone, href, name, value, marker, back }) => back
      ? btn({ label, variant: tone, fullWidth: true, type: 'button', hidden: true, attrs: { 'data-history-back': '' } })
      : btn({ label, variant: tone, fullWidth: true, href, name, value, type: href ? undefined : 'submit', attrs: marker ? { [marker]: '' } : undefined }))}</div>`
    case 'form': return html`<form method="${b.post ? 'post' : 'get'}" action="${b.action}"><div class="stack gap-3">${b.post ? hid('_csrf', b.post.csrf) : ''}${Object.entries(b.post?.hidden ?? {}).map(([k, v]) => hid(k, v))}${b.fields.map(f => f.type === 'textarea'
      ? textArea({ label: f.label, id: f.id, name: f.name, rows: 8, autoComplete: f.autoComplete, spellCheck: false, description: f.hint, controlClassName: 'mono', required: !f.optional, maxLength: f.maxLength })
      : textInput({ label: f.label, id: f.id, name: f.name, type: f.type, autoComplete: f.autoComplete, description: f.hint, controlClassName: f.mono ? 'mono' : undefined, required: !f.optional, maxLength: f.maxLength }))}${b.blocks.map(renderAuthBlock)}</div></form>`
  }
}

export function renderAuth({ title, description, mark, brand, blocks, footnote, signedIn, help, themeSwitch: ts, mode }: AuthProps & { mode: ThemeMode }): RawHtml {
  return html`<a class="skip" href="#main">Skip to content</a><main id="main" class="auth"><div class="auth-wrap">
    <div class="card auth-card"><div class="card-body stack gap-4">
      ${mark ? html`<div class="row gap-2 center"><span class="ico-circle${mark.tone === 'neutral' ? '' : ` ${mark.tone}`}">${icon(mark.icon)}</span><h1 class="display-3">${title}</h1></div>`
        : html`<a class="brand-link" href="${brand.href}"><span class="logo" aria-hidden="true">${brand.name[0] ?? ''}</span><span>${brand.name}</span></a><h1 class="display-3">${title}</h1>`}
      ${description ? html`<p class="supporting">${description}</p>` : ''}${blocks.map(renderAuthBlock)}
    </div></div>
    ${footnote ? html`<p class="auth-foot">${footnote}</p>` : ''}
    ${signedIn ? html`<form class="auth-foot" method="post" action="/logout">${hid('_csrf', signedIn.csrf)}Signed in as ${signedIn.name} · ${btn({ type: 'submit', variant: 'ghost', size: 'sm', label: 'Sign out' })}${signedIn.sso ? html`<label class="check"><input type="checkbox" name="providerLogout" value="true" /> Also sign out of your identity provider</label>` : ''}</form>` : ''}
    ${ts ? html`<div class="theme-row">${themeSwitch(ts.next, mode)}</div>` : ''}
    <details class="page-help auth-help"><summary>Need help?</summary><div>${help.map(p => html`<p>${p}</p>`)}</div></details>
  </div></main>`
}
