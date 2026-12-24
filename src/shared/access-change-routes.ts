// Every admin route under the access-change contract (proposal section 6.3).
// onAccessChange refuses to register a route missing here, and the shared form helpers read this list,
// so a form posting to one of these routes always shows its preview in the confirmation and saves with the fingerprint.
export const accessChangeRoutes = [
  'POST /v1/admin/users', 'PATCH /v1/admin/users/:id', 'POST /v1/admin/users/:id/archive', 'PUT /v1/admin/users/:id/role',
  'DELETE /v1/admin/roles/:id', 'PUT /v1/admin/roles/:id/access', 'PUT /v1/admin/roles/:id/members',
  'POST /v1/admin/tools/:tool/instances', 'PATCH /v1/admin/tools/:tool/instances/:name', 'DELETE /v1/admin/tools/:tool/instances/:name',
  'PUT /v1/admin/tools/:tool/credential', 'PATCH /v1/admin/tools/:tool/credential', 'PUT /v1/admin/tools/:tool/instances/:name/credential', 'PATCH /v1/admin/tools/:tool/instances/:name/credential',
  'PUT /v1/admin/tools/awx-axi/origin', 'POST /v1/admin/tools/gh-axi/device',
  'POST /v1/admin/ssh/hosts', 'POST /v1/admin/ssh/host-delete', 'POST /v1/admin/ssh/binding', 'POST /v1/admin/ssh/credential-delete',
  'PATCH /v1/admin/tools/:tool', 'PATCH /v1/admin/tools/:tool/write-access', 'PATCH /v1/admin/tools/:tool/raw-api', 'PUT /v1/admin/tools/:tool/raw-api/routes', 'PATCH /v1/admin/tools/:tool/restrict-commands', 'PATCH /v1/admin/tools/:tool/show-secrets',
  'POST /v1/admin/sso/role-rules', 'PATCH /v1/admin/sso/role-rules/:id', 'DELETE /v1/admin/sso/role-rules/:id',
  'POST /v1/admin/sso/invitations', 'POST /v1/admin/sso/invitations/:id/resend',
] as const

/** The preview twin of a save route: the same input, saves nothing, answers with the effect and its fingerprint. */
export const previewPath = (route: { method: string; path: string }): string => `${route.path}/preview/${route.method.toLowerCase()}`

const matchers = accessChangeRoutes.map(key => {
  const [method, pattern] = key.split(' ') as [string, string]
  return { method, path: new RegExp(`^${pattern.replace(/:\w+/g, '[^/]+')}$`) }
})
export const isAccessChangeRoute = (method: string, path: string): boolean => matchers.some(m => m.method === method.toUpperCase() && m.path.test(path))
