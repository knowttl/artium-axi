import proxmox from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import type { ToolName } from '../store/credential-store.js'

/**
 * The commands a delegated token gets only with an exact pick and never read only, because they create or return a credential, by tool.
 * With "Restrict commands" off, `secretEffect` below decides which of them "Show secrets" can open.
 * Credential, token and secret routes the native tools refuse outright, such as Vectra API clients and Azure key listing, are not listed because no setting can open them.
 */
export const credentialCommands: Partial<Record<ToolName, readonly string[]>> = {
  'awx-axi': ['user token-create'], 'kubernetes-axi': ['create token'],
  'technitium-axi': ['user create-token', 'user create-single-use-token', 'admin session create-token', 'settings backup', 'settings set', 'settings restore', 'admin cluster primary transfer-config'],
  'proxmox-axi': [...proxmox.commands, ...proxmox.streamCommands].filter(c => c.privateResult).map(c => c.command),
}
export const credentialCommand = (tool: ToolName, command: string): boolean => credentialCommands[tool]?.includes(command) ?? false

/**
 * More commands that create, return, rotate or set a credential, by tool, each with its reason.
 * They need no exact pick by a delegated token while the stored limits decide. With "Restrict commands" off, `secretEffect` below decides them as it does the ones above.
 */
export const moreCredentialCommands: Partial<Record<ToolName, Readonly<Record<string, string>>>> = {
  'technitium-axi': {
    'user 2fa init': 'Returns a new TOTP secret for the caller (a confidential result in the pinned tool).',
    'user 2fa enable': 'Turns on the TOTP secret from 2fa init with a TOTP code.',
    'user 2fa disable': 'Removes the caller\'s second factor, so signing in needs only the password.',
    'user change-password': 'Sets a new password for the caller.',
    'admin user create': 'Creates a user with a password.',
    'admin user set': 'Can set another user\'s password.',
    'admin sso set': 'Sets the single sign-on client secret.',
    'admin ldap set': 'Sets the LDAP bind password.',
    'admin ldap test': 'Checks an LDAP bind password against the directory, so it can confirm a guessed credential.',
    'app config get': 'Returns an app\'s stored configuration, which can hold its secrets (a confidential result in the pinned tool).',
    'app config set': 'Sets an app\'s configuration, which can hold its secrets.',
    'zone dnssec sign': 'Generates or imports the zone\'s private signing keys.',
    'zone dnssec properties add-private-key': 'Adds a private signing key to the zone.',
    'zone dnssec properties rollover-dns-key': 'Rotates a private signing key.',
    'admin cluster init-join': 'Joins this server to a cluster with the primary\'s administrator password and TOTP code.',
    'admin cluster primary join': 'Trusts a secondary node\'s certificate, after which that node receives the replicated configuration and its secrets.',
    'admin cluster primary update-secondary': 'Replaces the trusted certificate of a secondary node, as primary join does.',
  },
  'proxmox-axi': {
    'set /access/password': 'Sets a user\'s password.',
    'set /access/tfa/{userid}/{id}': 'Changes a user\'s second factor.',
    'delete /access/tfa/{userid}/{id}': 'Removes a user\'s second factor, so signing in needs only the password.',
    'create /nodes/{node}/certificates/custom': 'Sets the node\'s TLS certificate and private key.',
  },
  'kubernetes-axi': {
    'certificate approve': 'Approves a certificate signing request, which issues a client certificate.',
    'native -- certificate approve': 'Approves a certificate signing request, which issues a client certificate.',
    'create secret': 'Creates a Secret.',
    'create secret generic': 'Creates a Secret.',
    'create secret tls': 'Creates a Secret holding a TLS private key.',
    'create secret docker-registry': 'Creates a Secret holding registry credentials.',
    'native -- create secret generic': 'Creates a Secret.',
  },
  'gitea-axi': {
    'secret set': 'Sets a repository or organization Actions secret.',
  },
  'unifi-axi': {
    'hotspot voucher create': 'Creates guest network vouchers, whose codes are credentials.',
    'wifi broadcast create': 'Sets the new network\'s passphrase.',
    'wifi broadcast update': 'Can set the network\'s passphrase.',
  },
  'awx-axi': {
    'credential create': 'Creates a stored credential.',
    'credential edit': 'Sets a stored credential\'s secrets.',
    'credential copy': 'Copies a stored credential with its secrets.',
    'team credential-create': 'Creates a stored credential owned by a team.',
    'user create': 'Can create a user with a password.',
    'user edit': 'Can set a user\'s password.',
    'notification-template create': 'Sets the notification backend\'s configuration, which can hold its password or token.',
    'notification-template edit': 'Can set the notification backend\'s configuration, which can hold its password or token.',
    'notification-template copy': 'Copies a notification template with its stored secrets.',
  },
  'beyondtrust-axi': {
    'scim user create': 'Can create a user with a password.',
    'scim user replace': 'Can set a user\'s password.',
    'scim user patch': 'Can set a user\'s password.',
  },
  'shodan-axi': {
    'notifier create': 'Sets a notification provider\'s configuration, which can hold its token or webhook URL.',
    'notifier update': 'Can set a notification provider\'s configuration, which can hold its token or webhook URL.',
    'alert import': 'Can create notifiers with the provider configuration in the imported file.',
  },
  'vectra-axi': {
    'setting syslog set': 'Replaces the syslog export configuration, including its secrets.',
    'setting kafka set': 'Replaces the Kafka export configuration, including its secrets.',
    'notification destination create': 'Sets a webhook URL and its token.',
    'notification destination edit': 'Replaces a webhook URL and its token.',
  },
}

/** Inventory commands that take a secret input or option, are writes named after a secret, or hand a credential to another server, but neither list holds, each with the reason. */
export const secretInputExceptions: Partial<Record<ToolName, Readonly<Record<string, string>>>> = {
  'awx-axi': {
    'user token-revoke': 'Only removes a token, and returns no credential.',
    'job launch': 'Unlocks credentials AWX already stores for one run, and sets or returns none.',
    'template launch': 'Unlocks credentials AWX already stores for one run, and sets or returns none.',
  },
  'mg-axi': { 'profile create': 'Writes only a local profile that names where its secret is kept, and changes nothing at Microsoft.' },
  'hybrid-axi': {
    'quick-scan submit': 'The document password only opens the submitted sample.',
    'submit file': 'The document password only opens the submitted sample.',
    'submit url': 'The document password only opens the submitted sample.',
  },
  'gitea-axi': { 'secret delete': 'Only removes an Actions secret, and returns no credential.' },
  'technitium-axi': {
    'zone create': 'The optional proxy password is for the upstream a forwarder zone uses, part of ordinary zone settings.',
    'zone record add': 'The optional proxy password is for the upstream a forwarder record uses, part of ordinary record settings.',
    'zone record update': 'The optional proxy password is for the upstream a forwarder record uses, part of ordinary record settings.',
    'zone record delete': 'The proxy password only identifies the forwarder record to delete.',
    'admin cluster secondary update-primary': 'Returns no credential, but the server then signs in with the cluster API token at the primary address the input names. The owner decides how it is granted.',
    'admin cluster secondary notify': 'Returns no credential, but the server then signs in with the cluster API token at the primary address the input names. The owner decides how it is granted.',
  },
  'proxmox-axi': {
    'get /nodes/{node}/scan/cifs': 'Uses a share password to list a remote share, and returns no credential.',
    'get /nodes/{node}/scan/pbs': 'Uses a backup server password to list its datastores, and returns no credential.',
    'set /nodes/{node}/lxc/{vmid}/config': 'General guest configuration. Its password fields set a guest account password, and listing it would keep every guest change restricted, so the owner decides.',
    'set /nodes/{node}/qemu/{vmid}/config': 'General guest configuration. Its cloud-init password sets a guest account password, and listing it would keep every guest change restricted, so the owner decides.',
  },
}

/** Reads that return confidential data, which keep today's settings when the tool's "Restrict commands" setting is off. */
export const confidentialReads: Partial<Record<ToolName, Readonly<Record<string, string>>>> = {
  'technitium-axi': {
    'user session get': 'Returns the session, including its token.',
    'zone export': 'Returns the whole zone file, which can hold TSIG and other keys.',
    'zone record get': 'Returns a record with its secret fields, such as a forwarder proxy password.',
    'settings get': 'Returns the server settings, which hold its secrets.',
  },
}

/** Exceptions above that can still set a credential. They keep today's settings while the owner decides how such commands are granted. */
const exceptionsThatSetACredential: Partial<Record<ToolName, readonly string[]>> = {
  'technitium-axi': ['zone create', 'zone record add', 'zone record update'],
  'proxmox-axi': ['set /nodes/{node}/lxc/{vmid}/config', 'set /nodes/{node}/qemu/{vmid}/config'],
}

/**
 * Tools that keep every one of today's settings even when their "Restrict commands" setting is off, each with the reason.
 * Their generic writes can create, return or set a credential that a command name cannot show.
 */
export const settingsKeptTools: Partial<Record<ToolName, string>> = {
  'kubernetes-axi': 'Prepare and confirm apply, replace or patch any manifest, a Secret included, so the command name cannot show whether a credential is set.',
}

/**
 * Whether the command keeps today's settings when the tool's "Restrict commands" setting is off:
 * it creates, returns, rotates or sets a credential, or it is a confidential read.
 */
export const protectedCommand = (tool: ToolName, command: string): boolean =>
  credentialCommand(tool, command) || Object.hasOwn(moreCredentialCommands[tool] ?? {}, command) || Object.hasOwn(confidentialReads[tool] ?? {}, command) || (exceptionsThatSetACredential[tool]?.includes(command) ?? false)

/**
 * Protected commands that can give out or change a credential of the account Artium signs in with, by argument, by default or because the vendor ignores the argument, each with the reason.
 * They keep today's settings whatever "Restrict commands" and "Show secrets" say. A command whose target only its arguments name belongs here, because Artium does not compare them with that account.
 */
export const ownCredentialCommands: Partial<Record<ToolName, Readonly<Record<string, string>>>> = {
  'technitium-axi': {
    'user 2fa init': 'Sets up a second factor for the account Artium signs in with.',
    'user 2fa enable': 'Turns on a second factor for the account Artium signs in with.',
    'user 2fa disable': 'Removes the second factor of the account Artium signs in with.',
    'user change-password': 'Changes the password of the account Artium signs in with.',
    'user session get': 'Returns a session of the account Artium signs in with.',
    'user create-token': 'Issues an API token for the account Artium signs in with.',
    'user create-single-use-token': 'Issues a token for the account Artium signs in with.',
    'admin user set': 'Can change the password of the account Artium signs in with.',
    'admin session create-token': 'Issues an API token for the user its input names, which can be the account Artium signs in with.',
    'admin cluster init-join': 'Uses the primary\'s administrator password and TOTP code.',
    'admin cluster primary join': 'Lets the node its input names receive the replicated configuration, with every user, session and API token.',
    'admin cluster primary update-secondary': 'Replaces the certificate of a node that receives the replicated configuration, with every user, session and API token.',
    'admin cluster primary transfer-config': 'Returns the replicated configuration as an archive, with every user, session and API token.',
    'settings backup': 'Returns an archive that holds every user, session and API token when it includes the authentication configuration.',
    'settings restore': 'Replaces every server setting and user, the account Artium signs in with included.',
  },
  'proxmox-axi': {
    ...Object.fromEntries((credentialCommands['proxmox-axi'] ?? []).map(c => [c, 'Returns a ticket or second factor secret, or issues or changes an API token, which can be for the account Artium signs in with.'])),
    'set /access/password': 'Can change the password of the account Artium signs in with.',
    'set /access/tfa/{userid}/{id}': 'Can change the second factor of the account Artium signs in with.',
    'delete /access/tfa/{userid}/{id}': 'Can remove the second factor of the account Artium signs in with.',
  },
  'awx-axi': {
    'user edit': 'Can change the password of the account Artium signs in with.',
    'user token-create': 'AWX issues the token for the account Artium signs in with, whatever user the argument names.',
  },
  'kubernetes-axi': {
    'create token': 'Issues a token for the service account it names, which can be the one Artium uses.',
    'certificate approve': 'Issues a client certificate for the name in the request, which can be the account Artium uses.',
    'native -- certificate approve': 'Issues a client certificate for the name in the request, which can be the account Artium uses.',
  },
}

/**
 * Protected commands that issue or return a credential, but never one of the account Artium signs in with, each with the reason. "Show secrets" can open them.
 * A protected command in none of the three lists counts as one on Artium's own account, so a missing decision keeps it closed, and a test names it.
 */
export const otherCredentialCommands: Partial<Record<ToolName, Readonly<Record<string, string>>>> = {
  'technitium-axi': {
    'settings get': 'The server settings hold TSIG keys and certificate and proxy passwords, never users, sessions or API tokens.',
    'settings set': 'Returns the server settings, which hold TSIG keys and certificate and proxy passwords, never users, sessions or API tokens.',
    'app config get': 'Returns what an administrator stored for a DNS app, never the server\'s users, sessions or API tokens.',
    'app config set': 'Stores a DNS app\'s configuration, never the server\'s users, sessions or API tokens.',
    'admin ldap test': 'Only says whether the LDAP bind works, and Artium signs in to Technitium with a token.',
    'zone export': 'Returns DNS records, which hold no Technitium account.',
    'zone record get': 'Returns DNS records, which hold no Technitium account.',
  },
  'awx-axi': {
    'credential copy': 'AWX answers with every stored secret encrypted, and the copy holds no sign-in to AWX that Artium uses.',
    'notification-template copy': 'Copies a messaging backend\'s password or token, which is no AWX account, and AWX answers with it encrypted.',
  },
  'kubernetes-axi': {
    'create secret': 'Stores the caller\'s own values, and the answer holds none of them.',
    'create secret generic': 'Stores the caller\'s own values, and the answer holds none of them.',
    'create secret tls': 'Stores the caller\'s own values, and the answer holds none of them.',
    'create secret docker-registry': 'Stores the caller\'s own values, and the answer holds none of them.',
    'native -- create secret generic': 'Stores the caller\'s own values, and the answer holds none of them.',
  },
  'unifi-axi': { 'hotspot voucher create': 'A voucher lets a guest on the Wi-Fi and signs in to no UniFi account.' },
  'shodan-axi': {
    'notifier create': 'The secret belongs to the messaging provider, and Shodan\'s API key is never part of a notifier.',
    'notifier update': 'The secret belongs to the messaging provider, and Shodan\'s API key is never part of a notifier.',
    'alert import': 'The secrets belong to messaging providers, and Shodan\'s API key is never part of a notifier.',
  },
  'vectra-axi': {
    'notification destination create': 'The token belongs to the webhook receiver, never to a Vectra account.',
    'notification destination edit': 'The token belongs to the webhook receiver, never to a Vectra account.',
  },
}

/** Protected commands that set a password or key and never return or show one. With "Restrict commands" off the role's level and the vendor decide them. */
export const setOnlyCommands: Partial<Record<ToolName, readonly string[]>> = {
  'technitium-axi': ['admin user create', 'admin sso set', 'admin ldap set', 'zone dnssec sign', 'zone dnssec properties add-private-key', 'zone dnssec properties rollover-dns-key', ...exceptionsThatSetACredential['technitium-axi']!],
  'proxmox-axi': ['create /nodes/{node}/certificates/custom', ...exceptionsThatSetACredential['proxmox-axi']!],
  'awx-axi': ['credential create', 'credential edit', 'team credential-create', 'user create', 'notification-template create', 'notification-template edit'],
  'gitea-axi': ['secret set'], 'unifi-axi': ['wifi broadcast create', 'wifi broadcast update'], 'beyondtrust-axi': ['scim user create', 'scim user replace', 'scim user patch'],
  'vectra-axi': ['setting syslog set', 'setting kafka set'],
}

/**
 * How a protected command touches a secret: `own` for a credential of the account Artium signs in with, `sets` for one that only sets a secret, and `returns` for one that issues or returns another credential.
 * A command nobody decided counts as `own`. Undefined for a command that is not protected.
 */
export type SecretEffect = 'own' | 'sets' | 'returns'
export function secretEffect(tool: ToolName, command: string): SecretEffect | undefined {
  if (!protectedCommand(tool, command)) return undefined
  if (Object.hasOwn(ownCredentialCommands[tool] ?? {}, command)) return 'own'
  return setOnlyCommands[tool]?.includes(command) ? 'sets' : Object.hasOwn(otherCredentialCommands[tool] ?? {}, command) ? 'returns' : 'own'
}

/** Whether an answer of the tool, once it is told to show secrets, can hold a credential of the account Artium signs in with. */
export interface ShownAnswer { own: boolean; reason: string }
const never = (reason: string): ShownAnswer => ({ own: false, reason }), possible = (reason: string): ShownAnswer => ({ own: true, reason })
const each = (commands: readonly string[], answer: ShownAnswer): Record<string, ShownAnswer> => Object.fromEntries(commands.map(c => [c, answer]))
const rawVerbs = ['api get', 'api post', 'api put', 'api patch', 'api delete']
/**
 * That decision for each raw API command by name, and as `named` for the tool's other commands, for every tool with a raw API or with its own setting to show secrets.
 * A tool is told to show secrets only for a call without an `own` answer, and never while its decision is missing.
 */
export const shownAnswers: Partial<Record<ToolName, Readonly<Record<string, ShownAnswer>>>> = {
  'mg-axi': {
    named: never('Graph returns no secret of an app registration to a read, and no named write issues one.'),
    ...each(rawVerbs, never('Graph issues a password only to a POST. A drive listing can return download links, each with a token that lasts briefly and opens one file the caller can already read.')),
    'api post': possible('Can issue a new password for the app registration Artium signs in with, also inside a batch.'),
  },
  'hybrid-axi': {
    named: never('Reports, searches and submissions hold no API key of an account.'),
    ...each(rawVerbs, possible('Reaches every route under the API roots, the routes that read or create an API key among them.')),
  },
  'ldap-axi': { named: possible('Reads any entry the arguments name, the one Artium binds as among them, and the setting opens its password attributes. A password hash is not a form the output scanner knows.') },
  'kubernetes-axi': { named: possible('Can read a Secret or issue a token of the service account Artium uses.'), native: possible('Can read a Secret or issue a token of the service account Artium uses.') },
  'ado-axi': { named: never('No named command returns a personal access token.'), api: possible('The token routes answer for the account that signs in.') },
  'gh-axi': { named: never('No named command returns a token.'), api: never('Sends only reads, and GitHub issues a token only to a write.') },
  'awx-axi': { named: never('The tool hides every access token whatever the setting says, and AWX answers with stored secrets encrypted.'), ...each(rawVerbs, never('The tool hides every access token whatever the setting says.')) },
  'az-axi': { named: never('No named command sends a request whose answer carries a secret.'), api: never('A hosted run only reads from Graph, where new app passwords are issued. Resource Manager returns the password of the caller\'s own publishing user, and `requestToolSettings` never tells the tool for that path.') },
  'beyondtrust-axi': { named: never('Artium signs in with an API account, whose secret the API never returns. The passwords shown are of SCIM users.') },
  'falcon-axi': { named: never('No documented route returns the secret of an API client, and the tool hides every access token whatever the setting says.'), ...each(['raw get', 'raw write'], never('No documented route returns the secret of an API client, and the tool hides every access token whatever the setting says.')) },
  'gitea-axi': { named: never('The tool refuses the access token routes whatever the setting says.'), api: never('The tool refuses the access token routes whatever the setting says. Hook secrets, runner tokens and OAuth2 clients sign in to no account.') },
  'ha-axi': { named: never('The tool refuses the routes that issue a token whatever the setting says.'), ...each(['api', 'ws'], possible('Registering a mobile app returns a webhook that acts as the calling user without a sign-in, and the webhook list returns it again.')) },
  'shodan-axi': { named: never('The setting shows only the arguments of notifiers, which belong to messaging providers.') },
  'tenable-axi': { named: never('No named command returns API keys.'), ...each(['raw get', 'raw write'], never('The tool refuses the key routes of its own user, and any it cannot tell apart, whatever the setting says.')) },
  'unifi-axi': { named: never('The tool hides every API key and token whatever the setting says. The setting shows voucher codes and Wi-Fi passphrases.') },
  'vectra-axi': { named: never('The tokens shown belong to webhook receivers.'), ...each(rawVerbs, never('The tool refuses its own token exchange whatever the setting says. The routes the setting opens hold the sensor token and AWS connectors.')) },
}
/** Whether a tool that knows the setting may be told to show secrets for a call of these commands, or for any call of its named commands without any. */
export const mayShowSecrets = (tool: ToolName, commands: readonly string[]): boolean => ['named', ...commands].every(c => (shownAnswers[tool]?.[c] ?? shownAnswers[tool]?.named)?.own === false)

/** Shodan write grants that set a notifier's provider secrets, which keep today's settings when "Restrict commands" is off. */
export const shodanCredentialGrants: Readonly<Record<string, string>> = {
  'OP-027': 'notifier create sets the notifier provider\'s webhook address or key.',
  'OP-030': 'notifier update can replace the notifier provider\'s webhook address or key.',
}
