import Fastify from 'fastify'
import { expect, test } from 'vitest'
import { onAccessChange, type AccessRouteContext } from '../src/server/admin/access-changes.js'
import { accessChangeRoutes } from '../src/shared/access-change-routes.js'
import { confirmationRouteFor } from '../src/shared/confirmation-routes.js'
import { html } from '../src/views/html.js'
import { confirmationEffectHtml } from '../src/views/role-access-changes.js'
import { actionForm, chk, sheet, subrequest, trackedForm, withAccessModel, type Confirmation } from '../src/views/ui.js'

// Proposal section 6.3 and line 839: no access-changing route can be called without a preview fingerprint, so no caller can skip the check.
// The routes come from the proposal's list of changes that can alter access, mapped to today's paths, independently of the list the code reads.
const accessRoutes: [method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string][] = [
  ['POST', '/v1/admin/users'], ['PATCH', '/v1/admin/users/ana'], ['POST', '/v1/admin/users/ana/archive'],
  ['DELETE', '/v1/admin/roles/ops'], ['POST', '/v1/admin/tools/falcon-axi/instances'], ['PATCH', '/v1/admin/tools/falcon-axi/instances/lab'], ['DELETE', '/v1/admin/tools/falcon-axi/instances/lab'],
  ['PATCH', '/v1/admin/tools/falcon-axi/credential'], ['PATCH', '/v1/admin/tools/falcon-axi/instances/lab/credential'], ['PUT', '/v1/admin/tools/awx-axi/origin'], ['POST', '/v1/admin/tools/gh-axi/device'],
  ['POST', '/v1/admin/ssh/hosts'], ['POST', '/v1/admin/ssh/host-delete'], ['POST', '/v1/admin/ssh/binding'], ['POST', '/v1/admin/ssh/credential-delete'],
  ['PATCH', '/v1/admin/tools/falcon-axi'], ['PATCH', '/v1/admin/tools/falcon-axi/write-access'], ['PATCH', '/v1/admin/tools/falcon-axi/raw-api'], ['PUT', '/v1/admin/tools/falcon-axi/raw-api/routes'],
  ['POST', '/v1/admin/sso/role-rules'], ['PATCH', '/v1/admin/sso/role-rules/rule-1'], ['DELETE', '/v1/admin/sso/role-rules/rule-1'],
  ['POST', '/v1/admin/sso/invitations'], ['POST', '/v1/admin/sso/invitations/inv-1/resend'],
]
const confirmationFor = (method: string, path: string): Confirmation => ({ title: 'Save this change?', action: 'Save', consequence: 'It applies at once.', ...(confirmationRouteFor(method, path)?.tier === 3 ? { typedName: 'lab' } : {}) })
const mark = (rendered: string) => /<form[^>]* data-access-preview="([^"]+)"/.exec(rendered)?.[1]

test('a form posting to any access change carries its preview twin, so the shared submit previews it in the confirmation', () => {
  for (const [method, path] of accessRoutes) {
    const rendered = actionForm({ action: path, method, csrf: 'CANARY-csrf', confirmation: confirmationFor(method, path), children: '' }).value
    expect(mark(rendered), `${method} ${path}`).toBe(`${path}/preview/${method.toLowerCase()}`)
  }
  const tracked = trackedForm({ action: '/v1/admin/tools/falcon-axi/write-access', method: 'PATCH', csrf: 'CANARY-csrf', confirmation: confirmationFor('PATCH', '/'), children: chk('allowWrites', 'Allow', { bool: true }) }).value
  expect(mark(tracked)).toBe('/v1/admin/tools/falcon-axi/write-access/preview/patch')
  const added = sheet({ name: 'add-user', open: false, closeHref: '/admin/users', title: 'Add user', description: '', submit: 'Add user', action: '/v1/admin/users', csrf: 'CANARY-csrf', confirmation: confirmationFor('POST', '/v1/admin/users'), children: '' }).value
  expect(mark(added)).toBe('/v1/admin/users/preview/post')
})

test('a form that changes no access has no preview, and one whose page already showed the preview is not previewed again', () => {
  expect(mark(actionForm({ action: '/v1/admin/users/ana/password-reset', method: 'POST', csrf: 'CANARY-csrf', confirmation: confirmationFor('POST', '/'), children: '' }).value)).toBeUndefined()
  expect(mark(actionForm({ action: '/v1/admin/users/ana/role', method: 'PUT', csrf: 'CANARY-csrf', previewedOnPage: true, staleUrl: '/admin/users/ana?sheet=change-role&stale=1', confirmation: confirmationFor('PUT', '/'), children: '' }).value)).toBeUndefined()
  expect(() => actionForm({ action: '/v1/admin/users/ana/password-reset', method: 'POST', csrf: 'CANARY-csrf', previewedOnPage: true, staleUrl: '/admin', confirmation: confirmationFor('POST', '/'), children: '' })).toThrow('is not an access change')
})

test('no form can post to an access change without a confirmation to preview it in, or as part of another form', () => {
  expect(() => actionForm({ action: '/v1/admin/tools/falcon-axi/credential', method: 'PUT', csrf: 'CANARY-csrf', children: '' })).toThrow('needs a confirmation to show the preview in')
  expect(() => subrequest({ action: '/v1/admin/tools/falcon-axi/raw-api/routes', method: 'PUT', legend: 'Routes', part: 'routes', tool: 'falcon-axi', children: html`` })).toThrow('changes access')
})

test('registering an access change route that the list of access change routes leaves out fails at startup', () => {
  const app = Fastify(), ctx = { app, db: {}, audit: {}, authorize: () => 'synthetic-admin', environment: {} } as unknown as AccessRouteContext
  expect(() => onAccessChange(ctx, { method: 'POST', path: '/v1/admin/planted' }, 'person-status', async () => ({}))).toThrow('missing from accessChangeRoutes')
  expect(() => onAccessChange(ctx, { method: 'POST', path: '/v1/admin/users' }, 'person-create', async () => ({}))).not.toThrow()
})

// The confirmation names no roles, so two people reached the same way read as one group, as the proposal's worked example of a later instance does (section 6.3).
test('people the server groups apart by role but who gain the same thing are shown as one group in the confirmation', () => {
  const target = { tool: 'falcon-axi', targetName: 'prod', before: null, after: { level: 'read' as const, roleLevel: 'read' as const, decidedBy: 'role' } }
  const group = (role: string, id: string, displayName: string) => ({ count: 1, people: [{ id, username: id, displayName }], role: { before: role, after: role }, targets: [target], later: [] })
  const shown = confirmationEffectHtml({ accessModel: 'trial', peopleAffected: 2, fingerprint: 'x', laterInstances: [], groups: [group('night-shift', 'noor', 'Noor Haddad'), group('soc-analyst', 'lee', 'Lee Tanaka')] }, { 'falcon-axi': 'CrowdStrike Falcon' })
  expect(shown.match(/class="effect-group/g)).toHaveLength(1)
  expect(shown).toContain('<summary>2 people</summary>')
  expect(shown.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')).toContain('gain read access to CrowdStrike Falcon prod 2 people Lee Tanaka lee Noor Haddad noor')
})

// Proposal line 129: in shadow the old model still decides, so a save confirms as it did before previews. Outside shadow the save needs the preview's fingerprint.
const concrete = (route: string) => { const [method, pattern] = route.split(' ') as ['POST' | 'PUT' | 'PATCH' | 'DELETE', string]; return { method, path: pattern.replace(/:\w+/g, 'lab') } }
const gated = (rendered: string) => /<fieldset data-hydration-gate="" disabled>/.test(rendered)

test('in shadow an access form has no preview, and a form that confirms without scripts still does', () => {
  const [users, rules] = [{ method: 'POST', path: '/v1/admin/users' }, { method: 'POST', path: '/v1/admin/sso/role-rules' }] as const
  const render = (r: typeof users | typeof rules) => withAccessModel('shadow', () => actionForm({ action: r.path, method: r.method, csrf: 'CANARY-csrf', confirmation: confirmationFor(r.method, r.path), children: '' }).value)
  expect(mark(render(users))).toBeUndefined()
  expect(mark(render(rules))).toBeUndefined()
  expect(gated(render(rules))).toBe(false)
})

test('outside shadow no access form can be posted without scripts, because only the page script fetches the fingerprint its save needs', () => {
  expect(accessChangeRoutes.some(r => { const { method, path } = concrete(r); return confirmationRouteFor(method, path)?.native }), 'no access route has a native confirmation, so this check proves nothing').toBe(true)
  // An access route without a confirmation route cannot sit in a form at all, as the test above shows.
  for (const model of ['trial', 'trial-paused', 'final'] as const) for (const route of accessChangeRoutes.filter(r => { const { method, path } = concrete(r); return confirmationRouteFor(method, path) })) {
    const { method, path } = concrete(route)
    const rendered = withAccessModel(model, () => actionForm({ action: path, method, csrf: 'CANARY-csrf', confirmation: confirmationFor(method, path), children: '' }).value)
    expect(gated(rendered), `${model} ${route}`).toBe(true)
    expect(rendered, `${model} ${route}`).not.toContain('name="_confirmTitle"')
  }
})
