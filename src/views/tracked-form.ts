type Control = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement

const isTracked = (el: Element): el is Control =>
  (el instanceof HTMLInputElement && !['hidden', 'submit', 'button', 'reset', 'image'].includes(el.type) || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement)
  && !el.matches(':disabled') && !el.hasAttribute('data-untracked')

const isChanged = (el: Control) => el instanceof HTMLSelectElement ? Array.from(el.options).some(o => o.selected !== o.defaultSelected)
  : el instanceof HTMLInputElement && (el.type === 'checkbox' || el.type === 'radio') ? el.checked !== el.defaultChecked
  : el instanceof HTMLInputElement && el.type === 'file' ? Boolean(el.files?.length)
  : el.value !== el.defaultValue

// A form whose saved value differs from what it shows, such as retired operations a save removes, starts with one change that Discard cannot undo.
const unsavedCount = (form: HTMLFormElement) => changedControls(form).length + (form.hasAttribute('data-saved-differs') ? 1 : 0)

/** The changed controls of a form, with one entry per radio group. */
export function changedControls(form: HTMLFormElement): Control[] {
  const groups = new Set<string>(), changed: Control[] = []
  for (const el of Array.from(form.elements)) {
    if (!isTracked(el) || !isChanged(el)) continue
    if (el instanceof HTMLInputElement && el.type === 'radio') { if (groups.has(el.name)) continue; groups.add(el.name) }
    changed.push(el)
  }
  return changed
}

const requirements = (form: HTMLFormElement) => Array.from(form.querySelectorAll<HTMLElement>('[data-require-checked]')).map(scope => {
  const when = form.elements.namedItem(scope.dataset.requireWhen ?? '')
  const boxes = Array.from(scope.querySelectorAll<HTMLInputElement>(`input[name="${CSS.escape(scope.dataset.requireChecked!)}"]`))
  return { scope, error: scope.querySelector<HTMLElement>('[data-field-error]'), boxes, unmet: when instanceof HTMLInputElement && when.checked && !boxes.some(b => b.checked) }
})

const showError = (error: HTMLElement | null, text: string) => { if (error) { error.textContent = text; error.hidden = !text } }

/** Checks the form's selection rules next to their fields. Returns false, and focuses the field, when one is unmet. */
export function validateSelections(form: HTMLFormElement): boolean {
  const unmet = requirements(form).find(r => r.unmet)
  if (!unmet) return true
  showError(unmet.error, unmet.scope.dataset.requireMessage ?? '')
  const first = unmet.boxes.find(b => !b.closest('[hidden]'))
  if (first) { first.closest('details')?.setAttribute('open', ''); first.focus() }
  else if (unmet.error) { unmet.error.tabIndex = -1; unmet.error.focus() }
  return false
}

/** Tracks each edit form's changes and returns a query for the forms that hold an unsaved draft. */
export function initTrackedForms(rootEl: HTMLElement): () => HTMLFormElement[] {
  const forms = Array.from(rootEl.querySelectorAll<HTMLFormElement>('form[data-tracked]'))
  for (const form of forms) {
    // A select with no selected option shows its first one, so that shown option is the saved choice.
    for (const select of Array.from(form.querySelectorAll('select'))) if (!Array.from(select.options).some(o => o.defaultSelected)) for (const o of Array.from(select.options)) o.defaultSelected = o.selected
    const bar = form.querySelector<HTMLElement>('[data-save-bar]'), count = bar?.querySelector<HTMLElement>('[data-save-count]'), submit = form.querySelector<HTMLButtonElement>('[data-dirty-submit]')
    const countWords = () => { const changed = unsavedCount(form); return changed ? `${changed} unsaved ${changed === 1 ? 'change' : 'changes'}` : '' }
    // One edit sends both input and change, so until the frame after the bar appears no sync writes the count, which a screen reader announces only once its region is shown.
    let appearing = false
    const sync = () => {
      const changed = unsavedCount(form)
      if (submit) changed ? submit.removeAttribute('aria-disabled') : submit.setAttribute('aria-disabled', 'true')
      if (bar && count) {
        const appears = bar.hidden && changed > 0
        bar.hidden = !changed
        if (appears) {
          appearing = true
          requestAnimationFrame(() => {
            appearing = false
            if (bar.hidden) return
            count.textContent = countWords()
            // The bar can appear over the control that was just edited, and scroll padding moves only later focus.
            const focused = document.activeElement
            if (focused instanceof HTMLElement && form.contains(focused) && !bar.contains(focused) && focused.getBoundingClientRect().bottom > bar.getBoundingClientRect().top) focused.scrollIntoView({ block: 'nearest' })
          })
        } else if (!appearing) count.textContent = countWords()
      }
      for (const text of Array.from(form.querySelectorAll<HTMLElement>('[data-checked-text]'))) {
        const box = form.querySelector<HTMLInputElement>(`[aria-describedby~="${CSS.escape(text.id)}"]`)
        if (box) text.textContent = (box.checked ? text.dataset.checkedText : text.dataset.uncheckedText) ?? ''
      }
      for (const r of requirements(form)) if (!r.unmet) showError(r.error, '')
    }
    form.addEventListener('input', sync); form.addEventListener('change', sync)
    form.addEventListener('reset', () => {
      const restored = changedControls(form)
      queueMicrotask(() => { for (const el of restored) for (const type of ['input', 'change']) el.dispatchEvent(new Event(type, { bubbles: true })); sync() })
    })
    form.addEventListener('submit', e => { if (!unsavedCount(form)) { e.preventDefault(); e.stopImmediatePropagation() } })
    submit?.addEventListener('click', e => { if (submit.getAttribute('aria-disabled') === 'true') { e.preventDefault(); e.stopImmediatePropagation() } })
    sync()
  }
  return () => forms.filter(f => unsavedCount(f) > 0)
}

/** Asks before a save that reloads the page drops other drafts. Resolves to the step to run just before that reload, or null to keep editing. */
export type ConfirmDiscardOthers = (saving: HTMLFormElement, opener: HTMLElement) => Promise<(() => void) | null>
const saveWording = ['Discard your other changes?', 'Saving reloads this page, so your unsaved changes in other sections of it will be lost.'] as const

/**
 * Guards every way off the page: links, the browser's own navigation, and the reload after a save.
 * Only the draft being saved, or a draft the admin chose to discard, may be left without a warning, until the admin edits it again.
 * Returns the check a save runs before it reloads the page.
 */
export function initLeavePrompt(dialog: HTMLDialogElement, drafts: () => HTMLFormElement[]): ConfirmDiscardOthers {
  const title = dialog.querySelector('h2'), text = dialog.querySelector('[data-leave-text]'), leaveWording = [title?.textContent ?? '', text?.textContent ?? ''] as const
  let answer: ((discard: boolean) => void) | null = null, opener: HTMLElement | null = null, discard = false, leaving = false
  const letGo = new WeakSet<HTMLFormElement>(), unedited = new WeakSet<HTMLFormElement>(), submitted = new WeakSet<HTMLFormElement>()
  // A save or a script may change a form's fields, so only the admin's own edit after the save started guards it again. Select all and Clear all are such edits.
  const edited = (control: Element | null, e: Event) => {
    const form = control instanceof HTMLInputElement || control instanceof HTMLTextAreaElement || control instanceof HTMLSelectElement || control instanceof HTMLButtonElement ? control.form : null
    if (e.isTrusted && form && !control!.hasAttribute('data-untracked')) { letGo.delete(form); unedited.delete(form) }
  }
  for (const type of ['input', 'change']) document.addEventListener(type, e => edited(e.target as Element | null, e), true)
  document.addEventListener('click', e => edited((e.target as Element | null)?.closest?.('button[data-ops-select]') ?? null, e), true)
  // A submit made while another save is pending is ignored by that save, so it must not mark its form as saving either.
  document.addEventListener('submit', e => { if (e.target instanceof HTMLFormElement && !document.querySelector('form[data-submit-pending]')) { unedited.add(e.target); submitted.add(e.target) } }, true)
  const ask = (by: HTMLElement, [heading, body]: readonly [string, string]) => new Promise<boolean>(resolve => {
    if (title) title.textContent = heading; if (text) text.textContent = body
    answer = resolve; opener = by; discard = false
    dialog.showModal(); dialog.querySelector<HTMLElement>('[data-leave-stay]')?.focus()
  })
  document.addEventListener('click', e => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
    const link = (e.target as Element | null)?.closest<HTMLAnchorElement>('a[href]')
    if (!link || link.target || link.hasAttribute('download') || dialog.contains(link)) return
    const url = new URL(link.href, location.href)
    if (url.origin === location.origin && url.pathname === location.pathname && url.search === location.search && url.hash) return
    if (!drafts().length) return
    e.preventDefault()
    void ask(link, leaveWording).then(go => { if (go) { leaving = true; location.assign(url.href) } })
  })
  dialog.querySelector('[data-leave-stay]')?.addEventListener('click', () => dialog.close())
  dialog.querySelector('[data-leave-go]')?.addEventListener('click', () => { discard = true; dialog.close() })
  dialog.addEventListener('close', () => { const resolve = answer; answer = null; if (!discard) opener?.focus(); resolve?.(discard) })
  window.addEventListener('beforeunload', e => {
    if (leaving || drafts().every(f => letGo.has(f))) return
    e.preventDefault(); e.returnValue = ''
  })
  return async (saving, by) => {
    const others = drafts().filter(f => f !== saving)
    if (!submitted.has(saving)) unedited.add(saving)
    submitted.delete(saving)
    if (others.length && !await ask(by, saveWording)) return null
    for (const f of others) unedited.add(f)
    return () => { for (const f of [...others, saving]) if (unedited.has(f)) letGo.add(f) }
  }
}
