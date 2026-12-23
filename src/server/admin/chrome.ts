import type { FrameProps, NavigationLink, NavigationSection } from '../../views/frame.js'
import type { IconName } from '../../views/icon.js'
import type { AccessModel } from '../store/role-access.js'

export interface PageHeader { heading?: string; description?: string }
export interface Viewer { name: string; method: string; administrator: boolean; mustChange: boolean; sso: boolean; local: boolean; csrf: string; accessModel: AccessModel; accessMigrationPending: boolean }
export interface Page extends PageHeader { parent?: { href: string, label: string }; title: string; content: string; help: string[]; path: string; viewer: Viewer }
const navigation: { group?: string, href: string, label: string, icon: IconName }[] = [
  { href: '/admin', label: 'Overview', icon: 'home' }, { group: 'Access', href: '/admin/users', label: 'People', icon: 'users' },
  { group: 'Access', href: '/admin/roles', label: 'Roles', icon: 'shield' }, { group: 'Access', href: '/admin/invitations', label: 'Invitations', icon: 'mail' },
  { group: 'Tools', href: '/admin/tools', label: 'Tools', icon: 'box' }, { group: 'Security', href: '/admin/settings/sign-in', label: 'Sign-in & SSO', icon: 'key' },
  { group: 'Security', href: '/admin/settings/key-vaults', label: 'Key Vaults', icon: 'key' }, { group: 'Security', href: '/admin/tokens', label: 'Access tokens', icon: 'key' },
  { group: 'Security', href: '/admin/audit', label: 'Audit log', icon: 'list' }, { group: 'Security', href: '/admin/access-migration', label: 'Access migration', icon: 'shield' },
]
export const product = { name: 'Artium', href: '/admin' }
export const initials = (name: string): string => { const w = name.trim().split(/\s+/); return (w.length > 1 ? w[0]![0]! + w[1]![0]! : name.trim().slice(0, 2)).toUpperCase() }
export type AdminChrome = Pick<FrameProps, 'crumbs' | 'brand' | 'navigation' | 'account' | 'help' | 'trial'>

export function adminChrome(page: Page): AdminChrome {
  const { viewer } = page, active = navigation.find(i => i.href === '/admin' ? page.path === '/admin' : page.path === i.href || page.path.startsWith(i.href + '/'))
  const sections: NavigationSection[] = []
  for (const i of navigation) {
    if (i.href === '/admin/access-migration' && !viewer.accessMigrationPending) continue
    const link = { href: i.href, label: i.label, icon: i.icon, current: i === active }, last = sections.at(-1)
    if (last && last.title === i.group) last.links.push(link); else sections.push({ title: i.group, links: [link] })
  }
  const accountLinks: NavigationLink[] = viewer.mustChange ? [] : [{ href: '/account', label: 'Your account', icon: 'user', current: page.path === '/account' }, ...(viewer.local ? [{ href: '/password', label: 'Change password', icon: 'key' as const, current: page.path === '/password' }] : [])]
  const parent = page.parent ?? (page.heading && active ? { href: active.href, label: active.label } : active?.group && active.group !== page.title ? { label: active.group } : undefined)
  return { crumbs: [...(parent ? [parent] : []), { label: page.heading ?? page.title }], brand: product, navigation: sections, account: { name: viewer.name, initials: initials(viewer.name), method: viewer.method + (viewer.administrator && !viewer.mustChange ? ' · Admin' : ''), links: accountLinks, csrf: viewer.csrf }, help: { title: page.title, paragraphs: page.help }, trial: viewer.administrator && (viewer.accessModel === 'trial' || viewer.accessModel === 'trial-paused') ? viewer.accessModel : null }
}
