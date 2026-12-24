export interface ConfirmationRoute { tier: 2 | 3; native?: readonly string[] }

const t2Empty = [
  'POST /v1/account/sessions/revoke', 'POST /v1/account/sessions/:sessionId/revoke', 'POST /v1/account/tokens/:id/revoke',
  'POST /v1/admin/tokens/:id/revoke', 'POST /v1/admin/tokens/revoke-all', 'POST /v1/admin/users/:id/sessions/revoke',
  'POST /v1/admin/users/:id/sessions/:sessionId/revoke', 'POST /v1/admin/users/:id/unlock',
]
const t2 = [
  'POST /v1/admin/users', 'POST /v1/admin/users/:id/password-reset', 'POST /v1/admin/sso/providers', 'POST /v1/admin/sso/invitations',
  'POST /v1/admin/sso/invitations/:id/resend', 'POST /v1/admin/sso/invitations/:id/revoke', 'POST /v1/admin/tools/gh-axi/device',
  'POST /v1/admin/tools/:tool/instances', 'POST /v1/admin/ssh/credential', 'POST /v1/admin/ssh/hosts', 'POST /v1/admin/ssh/binding', 'POST /v1/admin/ssh/grant',
  'PUT /v1/admin/key-vaults', 'PUT /v1/admin/tools/awx-axi/origin', 'PUT /v1/admin/tools/:tool/user-grants', 'PUT /v1/admin/tools/:tool/raw-api/routes',
  'PUT /v1/admin/users/:id/roles', 'PUT /v1/admin/users/:id/role', 'PUT /v1/admin/roles/:id/access', 'PUT /v1/admin/roles/:id/members', 'PUT /v1/admin/roles/:id/tools', 'PUT /v1/admin/roles/:id/tools/:tool/raw-api', 'PUT /v1/admin/roles/:id/tools/:tool/writes', 'PUT /v1/admin/roles/:id/tools/:tool/instances',
  'PATCH /v1/admin/token-settings', 'PATCH /v1/admin/users/:id', 'PATCH /v1/admin/sso/providers/:id', 'PATCH /v1/admin/sso/providers/:id/activation',
  'PATCH /v1/admin/sso/providers/:id/credential', 'PATCH /v1/admin/sso/role-rules/:id', 'PATCH /v1/admin/tools/:tool', 'PATCH /v1/admin/tools/:tool/credential',
  'PATCH /v1/admin/tools/:tool/write-access', 'PATCH /v1/admin/tools/:tool/raw-api', 'PATCH /v1/admin/tools/:tool/restrict-commands', 'PATCH /v1/admin/tools/:tool/show-secrets', 'PATCH /v1/admin/tools/:tool/instances/:name', 'PATCH /v1/admin/tools/:tool/instances/:name/credential',
  'DELETE /v1/admin/tools/:tool/certificates', 'DELETE /v1/admin/tools/:tool/instances/:name/certificates',
  'PUT /v1/admin/access-migration/backup-directory', 'PUT /v1/admin/access-migration/decisions', 'POST /v1/admin/access-migration/trial', 'POST /v1/admin/access-migration/pause',
  'POST /v1/admin/access-migration/resume', 'POST /v1/admin/access-migration/finish', 'POST /v1/admin/access-restore/review/resolve', 'POST /v1/admin/access-restore/review/close',
]
const t3 = [
  'POST /v1/admin/users/:id/archive', 'POST /v1/admin/ssh/credential-delete', 'POST /v1/admin/ssh/host-delete',
  'DELETE /v1/admin/key-vaults/:name', 'DELETE /v1/admin/roles/:id', 'DELETE /v1/admin/sso/role-rules/:id', 'DELETE /v1/admin/tools/:tool/instances/:name',
]

export const confirmationRoutes: Readonly<Record<string, ConfirmationRoute>> = {
  ...Object.fromEntries(t2Empty.map(k => [k, { tier: 2 as const, native: [] as readonly string[] }])),
  'POST /v1/admin/sso/role-rules': { tier: 2, native: ['providerId', 'claim', 'value', 'roleId'] },
  ...Object.fromEntries(t2.map(k => [k, { tier: 2 as const }])),
  ...Object.fromEntries(t3.map(k => [k, { tier: 3 as const }])),
}

const matchers = Object.entries(confirmationRoutes).map(([k, route]) => {
  const [method, pattern] = k.split(' ') as [string, string]
  return { method, route, path: new RegExp(`^${pattern.replace(/:\w+/g, '[^/]+')}$`) }
})
export const confirmationRouteFor = (method: string, path: string): ConfirmationRoute | undefined =>
  matchers.find(m => m.method === method.toUpperCase() && m.path.test(path))?.route
