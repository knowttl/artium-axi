const gap = 6, edge = 8
// Firefox 120 to 124 is supported and has no popover. There a panel stays where the stylesheet puts it, and only the closing rules below apply.
// Closing such a panel moves the page under it, so it waits for the click. On the press it would move the control being pressed away from the pointer.
const liftable = 'popover' in HTMLElement.prototype
const button = (menu: HTMLDetailsElement) => menu.querySelector<HTMLElement>(':scope > summary')!
const panel = (menu: HTMLDetailsElement) => menu.querySelector<HTMLElement>(':scope > .menu-panel')!

function place(menu: HTMLDetailsElement) {
  const el = panel(menu), at = button(menu).getBoundingClientRect(), { clientWidth: width, clientHeight: height } = document.documentElement
  const below = height - at.bottom - gap - edge, above = at.top - gap - edge, needed = el.scrollHeight + el.offsetHeight - el.clientHeight
  const down = needed <= below || below >= above
  el.style.maxHeight = `${Math.max(0, Math.min(down ? below : above, height - 2 * edge))}px`
  const inside = (start: number, size: number, room: number) => `${Math.max(edge, Math.min(start, room - size - edge))}px`
  el.style.left = inside(at.left + at.right > width ? at.right - el.offsetWidth : at.left, el.offsetWidth, width)
  el.style.top = inside(down ? at.bottom + gap : at.top - gap - el.offsetHeight, el.offsetHeight, height)
}

/**
 * Makes each `menu` of ui.ts one that no table, card or drawer can clip, by lifting its open panel into the browser's top layer.
 * See the menu pattern in docs/design-system.md for dismissal and focus behavior.
 */
export function initMenus(root: HTMLElement) {
  const menus = Array.from(root.querySelectorAll<HTMLDetailsElement>('details.menu'))
  const lifted = (menu: HTMLDetailsElement) => liftable && panel(menu).matches(':popover-open')
  const sync = (menu: HTMLDetailsElement) => {
    if (!liftable || menu.open === lifted(menu)) return
    if (menu.open) { panel(menu).showPopover(); place(menu) } else panel(menu).hidePopover()
  }
  const set = (menu: HTMLDetailsElement, open: boolean) => {
    if (!open) for (const inner of menus) if (inner !== menu && inner.open && menu.contains(inner)) set(inner, false)
    menu.open = open; sync(menu)
  }
  const closeOutside = (target: EventTarget | null) => {
    if (!(target instanceof Element) || target.closest('dialog')) return
    for (const menu of menus) if (menu.open && !menu.contains(target)) set(menu, false)
  }
  const replace = (e: Event) => { for (const menu of menus) if (lifted(menu) && !(e.target instanceof Node && panel(menu).contains(e.target))) place(menu) }

  for (const menu of menus) {
    if (liftable) panel(menu).popover = 'manual'
    // Opening in the click itself lifts the panel before the page is painted, where the toggle event would come after.
    button(menu).addEventListener('click', e => { e.preventDefault(); if (!menu.open) closeOutside(menu); set(menu, !menu.open) })
    menu.addEventListener('toggle', e => { if (e.target === menu) sync(menu) })
    sync(menu)
  }
  for (const type of liftable ? ['pointerdown', 'focusin'] : ['click']) document.addEventListener(type, e => closeOutside(e.target))
  // Tabbing past the last focusable element leaves the document without firing focusin. Only Tab-driven focusout closes, so non-focusing clicks and window switches keep the menu open.
  let tabbing = false
  document.addEventListener('keydown', e => {
    if (e.key === 'Tab' && !e.altKey && !e.ctrlKey && !e.metaKey) tabbing = true
    const menu = menus.filter(m => m.open).at(-1)
    if (e.key !== 'Escape' || !menu || document.querySelector('dialog:modal')) return
    e.preventDefault(); set(menu, false); button(menu).focus()
  })
  document.addEventListener('focusout', e => {
    const byTab = tabbing; tabbing = false
    if (!byTab || document.querySelector('dialog:modal')) return
    if (e.relatedTarget === null) for (const menu of menus) if (menu.open) set(menu, false)
    else if (!liftable) closeOutside(e.relatedTarget)
  })
  for (const type of ['keyup', 'pointerdown']) document.addEventListener(type, () => { tabbing = false })
  document.addEventListener('scroll', replace, { capture: true, passive: true })
  window.addEventListener('resize', replace)
}
