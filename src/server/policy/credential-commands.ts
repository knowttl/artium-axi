import proxmox from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import type { ToolName } from '../store/credential-store.js'

/**
 * The commands that create or return a credential, by tool. The one list of them, so the owner's decision on how they are granted changes only this list.
 * They stay exactly as restricted as today for every tool, whether or not its "Restrict commands" setting is on:
 * a delegated token needs an exact pick of the command and never gets one read only, and the tool's own gate still applies (for example the Kubernetes credential switch).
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
 * Delegated tokens do not use this list, so adding to it changes nobody's access today.
 * It is for the coming unrestricted path, which must keep these commands as restricted as the ones above.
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

/** Inventory commands that take a secret input or option, or are writes named after a secret, but neither list holds, each with the reason. */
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
 * Protected commands that read, change or open a session of a credential Artium itself uses, or the account it signs in with, each with the reason.
 * They keep today's settings whatever "Restrict commands" and "Show secrets" say.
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
    'admin cluster init-join': 'Uses the primary\'s administrator password and TOTP code.',
    'settings restore': 'Replaces every server setting and user, the account Artium signs in with included.',
  },
  'proxmox-axi': {
    ...Object.fromEntries((credentialCommands['proxmox-axi'] ?? []).filter(c => !c.startsWith('create /access/users/')).map(c => [c, 'Returns a ticket or second factor secret, or changes an API token, which can be the one Artium uses.'])),
    'set /access/password': 'Can change the password of the account Artium signs in with.',
    'set /access/tfa/{userid}/{id}': 'Can change the second factor of the account Artium signs in with.',
    'delete /access/tfa/{userid}/{id}': 'Can remove the second factor of the account Artium signs in with.',
  },
  'awx-axi': { 'user edit': 'Can change the password of the account Artium signs in with.' },
}

/** Protected commands that set a password or key and never return or show one. With "Restrict commands" off the role's level and the vendor decide them. */
export const setOnlyCommands: Partial<Record<ToolName, readonly string[]>> = {
  'technitium-axi': ['admin user create', 'admin sso set', 'admin ldap set', 'zone dnssec sign', 'zone dnssec properties add-private-key', 'zone dnssec properties rollover-dns-key', ...exceptionsThatSetACredential['technitium-axi']!],
  'proxmox-axi': ['create /nodes/{node}/certificates/custom', ...exceptionsThatSetACredential['proxmox-axi']!],
  'awx-axi': ['credential create', 'credential edit', 'team credential-create', 'user create', 'notification-template create', 'notification-template edit'],
  'gitea-axi': ['secret set'], 'unifi-axi': ['wifi broadcast create', 'wifi broadcast update'], 'beyondtrust-axi': ['scim user create', 'scim user replace', 'scim user patch'],
  'vectra-axi': ['setting syslog set', 'setting kafka set'],
  'kubernetes-axi': ['create secret', 'create secret generic', 'create secret tls', 'create secret docker-registry', 'native -- create secret generic'],
}

/**
 * How a protected command touches a secret: `own` for a credential Artium itself uses, `sets` for one that only sets a secret, and `returns` for every other one.
 * A command not known to only set a secret counts as returning one. Undefined for a command that is not protected.
 */
export type SecretEffect = 'own' | 'sets' | 'returns'
export const secretEffect = (tool: ToolName, command: string): SecretEffect | undefined =>
  !protectedCommand(tool, command) ? undefined : Object.hasOwn(ownCredentialCommands[tool] ?? {}, command) ? 'own' : setOnlyCommands[tool]?.includes(command) ? 'sets' : 'returns'

/**
 * Commands during which the tool is never told to show secrets, each with the reason: the answer can be a new credential for the account Artium signs in with,
 * and the command's name does not show which one. They run as with "Show secrets" off, so the tool hides that answer.
 */
const untoldCommands: Partial<Record<ToolName, Readonly<Record<string, string>>>> = {
  'mg-axi': { 'api post': 'Can issue a new password for the app registration Artium signs in with.' },
}
export const mayShowSecrets = (tool: ToolName, commands: readonly string[]): boolean => !commands.some(c => Object.hasOwn(untoldCommands[tool] ?? {}, c))

/** Shodan write grants that set a notifier's provider secrets, which keep today's settings when "Restrict commands" is off. */
export const shodanCredentialGrants: Readonly<Record<string, string>> = {
  'OP-027': 'notifier create sets the notifier provider\'s webhook address or key.',
  'OP-030': 'notifier update can replace the notifier provider\'s webhook address or key.',
}
