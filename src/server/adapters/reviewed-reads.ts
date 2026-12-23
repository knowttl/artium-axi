const expand = (p: string, e: readonly (readonly [string, string])[]) => e.flatMap(([s, v]) => v.split(' ').map(x => `${p}${s ? s + ' ' : ''}${x}`))
const ls = 'list show', lsc = 'list show count', lc = 'list count'
export const mgReadCommands = new Set([
  'home', 'doctor', 'config path', 'auth status', 'api get', 'security hunting query', ...expand('profile ', [['', ls]]),
  ...expand('mail ', [['attachment', 'list'], ['settings', 'show'], ['rule', ls], ['category', 'list'], ['message', ls], ['folder', ls]]),
  ...expand('entra ', [
    ['user', ls], ['user authentication-method', 'list'], ['registration', 'list'], ['group', ls], ['group member', 'list'], ['group member-of', 'list'], ['directory-role', ls], ['directory-role-template', ls], ['directory-role member', 'list'], ['directory-role scoped-member', ls], ['scoped-role-membership', ls], ['role-assignment', 'list'],
    ['pim eligible', 'list'], ['pim active', 'list'], ['pim group-assignment-schedule', ls], ['pim group-assignment-instance', ls], ['pim group-eligibility-schedule', ls], ['pim group-eligibility-instance', ls], ['pim group-eligibility-request', ls],
    ['device', 'list show owners users'], ['administrative-unit', ls], ['administrative-unit member', 'list'], ['organization', ls], ['organization branding', 'show'], ['organization branding-localization', ls], ['domain', ls], ['domain verification-dns-record', ls], ['domain service-configuration-record', ls], ['domain-dns-record', ls],
    ['certificate-auth-pki', lsc], ['certificate-authority', lsc], ['subscription', lsc], ['on-premises-synchronization', ls], ['agreement', ls], ['agreement acceptance', ls], ['agreement-acceptance', ls], ['directory-object', lsc],
    ['contact', 'list show count show-manager list-direct-reports show-direct-report count-direct-reports list-member-of show-member-of count-member-of'], ['group-lifecycle-policy', lsc], ['group-setting-template', lsc], ['attribute-set', lsc], ['custom-security-attribute-definition', lsc], ['allowed-value', lsc], ['contract', lsc],
    ['delegated-admin-customer', 'list show count list-service-management-details show-service-management-detail count-service-management-details'], ['delegated-admin-relationship', 'list show count list-access-assignments show-access-assignment list-operations show-operation list-requests show-request count-access-assignments count-operations count-requests'],
    ['multi-tenant-organization', 'show'], ['multi-tenant-organization join-request', 'show'], ['multi-tenant-organization tenant', lc], ['tenant-information', 'show'], ['sign-in', ls], ['directory-audit', ls], ['provisioning', ls], ['application', ls], ['service-principal', ls], ['application owner', 'list'], ['service-principal owner', 'list'],
    ['service-principal oauth2-grant', 'list'], ['service-principal app-role-assignment', ls], ['service-principal app-role-assigned-to', ls], ['application federated-credential', ls], ['service-principal federated-credential', ls], ['risky-user', ls], ['risk-detection', 'list correlate show'], ['risky-service-principal', ls], ['risky-service-principal history', ls], ['service-principal-risk-detection', ls],
    ['conditional-access policy', ls], ['conditional-access named-location', ls], ['conditional-access auth-strength-policy', ls], ['conditional-access combination-configuration', ls], ['conditional-access auth-method-mode', ls], ['conditional-access template', ls], ['conditional-access auth-context', ls], ['conditional-access deleted-policy', ls], ['conditional-access deleted-named-location', ls],
    ['identity-provider', 'list show count available-types'], ['federation-configuration', 'list show count available-types'], ['deleted-user', lc], ['deleted-group', lc], ['deleted-application', lc], ['deleted-service-principal', lc], ['deleted-administrative-unit', lc], ['deleted-item', 'show'],
    ['data-policy-operation', lsc], ['fraud-protection-provider', lsc], ['web-application-firewall-provider', lsc], ['web-application-firewall-verification', lsc], ['web-application-firewall-verification provider', 'show'],
    ['access-review definition', ls], ['access-review instance', ls], ['access-review decision', ls], ['access-review contacted-reviewer', ls], ['access-review stage', ls],
    ['entitlement catalog', lsc], ['entitlement access-package', lsc], ['entitlement assignment-policy', lsc], ['entitlement resource-role-scope', lsc], ['entitlement assignment', lsc], ['entitlement assignment-request', lsc],
    ['lifecycle workflow', lsc], ['lifecycle workflow-template', lsc], ['lifecycle task-definition', lsc], ['lifecycle settings', 'show'], ['lifecycle run', lsc], ['lifecycle user-processing-result', lsc], ['lifecycle subject-processing-result', lsc], ['lifecycle task-report', lsc], ['lifecycle task-report task', 'show'], ['lifecycle task-report task-definition', 'show'],
    ['lifecycle run user-processing-result', lsc], ['lifecycle run subject-processing-result', lsc], ['lifecycle run task-processing-result', lsc],
  ]),
])
export const vectraReadCommands = new Set([
  'home', 'doctor', 'auth status', 'profile list', 'config path', 'api get', 'lockdown list',
  ...expand('', [['detection', ls], ['detection event', 'list'], ['detection note', 'list'], ['detection tag', 'list'], ['host', ls], ['host note', 'list'], ['host tag', 'list'], ['account', ls], ['account note', 'list'], ['account tag', 'list'], ['entity', ls], ['entity scoring', 'list'], ['assignment', 'list'], ['threat-feed', ls], ['match enablement', 'show'], ['match ruleset', 'show'], ['match assignment', 'list'], ['setting internal-network', 'show'], ['notification destination', ls], ['proxy', ls], ['assignment outcome', ls], ['user', ls], ['audit', 'list'], ['group', ls], ['group member', 'list'], ['triage rule', ls], ['health', ls], ['health event', 'list']]),
])
// Every inventoried command outside the read set above, reviewed as a change. The effect coverage test fails on a command in neither set.
export const mgWriteCommands = new Set([
  'login', 'auth login', 'auth logout', 'profile create', 'setup', 'setup hooks', 'api post', 'api put', 'api patch', 'api delete',
  ...expand('entra ', [['user', 'update revoke-sessions'], ['group member', 'add'], ['risky-user', 'dismiss'], ['conditional-access policy', 'update']]),
  ...expand('mail ', [['folder', 'create delete'], ['category', 'create'], ['rule', 'create update delete'], ['message', 'tag flag mark move copy trash']]),
])
export const vectraWriteCommands = new Set([
  'setup', 'setup hooks', 'host close', 'account close', 'host key-asset set', 'api post', 'api put', 'api patch', 'api delete',
  ...expand('', [['detection triage', 'set clear'], ['detection fixed', 'set'], ['detection', 'close open']]),
  ...['detection', 'host', 'account'].flatMap(e => expand(`${e} `, [['tag', 'set bulk-set bulk-delete'], ['note', 'bulk-add add edit delete']])),
  ...expand('', [['assignment', 'set resolve'], ['threat-feed', 'create edit delete'], ['threat-feed file', 'set delete'], ['match enablement', 'set'], ['match ruleset', 'upload delete'], ['match assignment', 'set delete']]),
  ...expand('', [['setting internal-network', 'set'], ['setting syslog', 'set'], ['setting kafka', 'set'], ['notification destination', 'create edit delete'], ['proxy', 'create edit delete'], ['assignment outcome', 'create edit delete']]),
  ...expand('', [['group', 'create edit delete'], ['group member', 'add remove set'], ['triage rule', 'create edit delete']]),
])
