# Safety and capability boundaries

Contents:

- [Credential instances](#credential-instances)
- [Agent session context](#agent-session-context)
- [Raw API access](#raw-api-access)
- [Delegated sessions](#delegated-sessions)
- [BeyondTrust Endpoint Privilege Management](#beyondtrust-endpoint-privilege-management)
- [Microsoft Graph](#microsoft-graph)
- [Azure, Falcon and Vectra reads](#azure-falcon-and-vectra-reads)
- [Gitea reads](#gitea-reads)
- [SSH reads](#ssh-reads)
- [Kubernetes reads](#kubernetes-reads)
- [Network appliance reads](#network-appliance-reads)
- [Technitium DNS](#technitium-dns)
- [Home Assistant](#home-assistant)
- [Shodan](#shodan)
- [Write gates by tool](#write-gates-by-tool)
- [Initial read permissions](#initial-read-permissions)
- [Storage and execution boundaries](#storage-and-execution-boundaries)


All tools start disabled, and every new instance starts locked read only.
A new install starts with [Restrict commands](#restrict-commands) off, so on an unlocked instance the vendor's own permissions decide which commands a **Read/write** role can run.
Administrator capability alone grants no tool access; upstream permissions remain an additional boundary.

## Credential instances

For shared-credential tools, `POST /v1/tools/:tool/run` accepts an optional `instance` name and returns it on success when an instance was selected; the [API schema](../src/shared/api.ts) owns the request and response fields.
`GET /v1/tools` lists each tool's usable instances with name, description, status and read-only state, never endpoints, and the served skill gains an instance paragraph while several are usable.
When no name is supplied, exactly one usable instance granted to the caller is selected automatically; multiple granted, usable instances return `INSTANCE_REQUIRED`.
Origin-only AWX credentials are not usable instances; see [instance health and administration](runbook.md#backup-restore-and-upgrade-rollback).
An unknown or disabled name is refused, and an instance marked read-only blocks writes while allowing supported previews, except Shodan scan, write and export previews.
A person has one role or no role, and each existing instance has a level of **No access**, **Read only** or **Read/write** on the role.
The role's level for instances added later applies when an instance is created.
Effective access also respects tool and instance enablement, instance locks and, while [Restrict commands](#restrict-commands) applies, the tool's safety limits.
An instance outside the caller's grants returns `INSTANCE_NOT_FOUND`, whether it exists or not.
An enabled tool returns `TOOL_NOT_GRANTED` when the caller's role grants none of its existing instances.
Administrators edit scope in the role editor.
SSH uses caller-specific credentials and rejects an `instance` field.
See the [command reference](commands.md) for CLI instance selection syntax and exclusions.
Kubernetes workspace and session creation APIs accept an optional instance name and bind subsequent ID-based operations to that instance.
Proxmox stream creation accepts an optional instance name, as does generic transfer preparation; subsequent actions use the instance bound to the stream or transfer.
Generic transfer preparation is a preview.
Executing a transfer requires **Read/write** on an unlocked instance.
Shodan stream session, scan collection, write and export previews accept an instance selection and bind subsequent work to that instance; see the [Shodan boundary](#shodan).
Other related workspace, session, stream and protected-result APIs do not carry an instance selection; multiple granted, enabled instances can therefore make those paths unavailable.
Those paths check the role's instance grant when selecting credentials and recheck it for ongoing operations.
See [instance administration](admin-guide.md#browser-administration) for managing named instances in the UI.
Host-owned confirmations (GitHub, Gitea and transfers) bind the credential identity and revision.
For Proxmox writes, Tenable writes and [Falcon writes](#azure-falcon-and-vectra-reads) that use a confirmation issued by a preview, Artium passes the credential ID and revision to the native tool, which binds them to the confirmation and refuses a different instance or revision with `CREDENTIAL_CHANGED` (Proxmox uses `CONFIRMATION_MISMATCH`).
After a credential or write-setting change, preview again on the current instance and confirm with the new value.
Azure, Azure DevOps and Falcon `rtr run` use a boolean confirmation or a value the caller types, such as a resource name, `--confirm-delete` or `<device>:<command>`, rather than a confirmation bound to a preview.
AWX named writes use `--confirm`, with a matching preview required for security administration and deletes as described under [Raw API access](#raw-api-access).
Each execution is authorized afresh against the selected instance's grant, read-only state and write policy.
External secret sources and per-user credentials for shared-credential tools are unsupported.

## Restrict commands

Artium keeps each tool's secrets in one place and decides who may use which tool, without giving the secrets to agents.
The vendor's own permissions on the saved credential stay the main boundary.
Giving each role **Read only** or **Read/write** on a tool is the recommended way to control what agents can run.
Each tool's **Restrict commands** setting decides whether its Safety limits narrow that further, as an optional extra.
With the setting on, every Safety limit applies as configured.
With it off, Read only gives the tool's reads and Read/write gives its writes, as far as the vendor's permissions allow.
The stored limits are kept and apply again when the setting is turned back on.
These keep their stored settings with the setting off:

- Commands that create, return or rotate a credential, listed with their reasons in the [credential command list](../src/server/policy/credential-commands.ts), by name and inside nested calls, unless [Show secrets](#show-secrets) opens them.
- Commands on the account Artium signs in with, whatever Show secrets says.
- Commands that no reviewed inventory names, such as a command typed in another case.
- Raw API mode, route patterns and each role's Raw API checkbox, because a raw call can reach credential routes.
- Budgets that cost money, such as Shodan query credits, and scopes, such as Azure subscriptions.
  A stored Azure `subscriptions` list limits named writes to those subscriptions with the setting on or off.
  With no stored list and the setting off, Azure's own permissions decide which scopes a named write may change.
  An empty or unreadable list never counts as no list, so with the setting off every Azure call is refused until it is corrected.
- The Check Point event actions on the stored write list.
  Only the stored ones are known, so only they apply, but with the setting off they apply even when the stored write switch is off.
- The Shodan notifier grants that set the provider's secrets, unless Show secrets opens them.
- The Shodan `sessions`, `scans`, `writes` and `exports` objects, which hold the budgets.
  Without its object, every operation of that kind stays blocked.
- Every Kubernetes limit, because its manifest writes can create a Secret that a command name cannot show.

A command that only sets a password or key and never returns one follows the vendor's permissions with the setting off.
**Read/write** may run it and **Read only** may not, because it is a write.
These commands are in `setOnlyCommands` in the credential command list.
A command that both sets and returns a secret counts as returning one, and a command whose effect nobody has decided counts as one on the account Artium signs in with, so both keep their stored settings.
The stored settings limit only writes, so the Technitium reads in the credential command list run in every case, and [Show secrets](#show-secrets) lists them with the level each needs.

Turning the setting off or on previews, for every command the tool offers, how Artium answers it before and after, from the same classify, limit and prepare steps a call runs.
Each command is in exactly one list: opens, closes, unchanged, still refused, or depends on the request.
A command whose answer needs the request's arguments, such as one whose effect or checked operation the arguments decide, or one decided while the call is prepared, is listed as depending on the request and is never counted as decided.
Settings the vendor's tool reads itself are explained next to the commands that need them: the stored Azure subscriptions, the Microsoft Graph pack, Falcon's RTR switch and command list, and the Check Point event actions.
When the tool is not installed on the server, the preview says it cannot work out the commands rather than that nothing changes.
Preview, confirmation and dry-run steps, instance locks, disabled tools and instances, host, URL and header protections, secret redaction and delegated token scopes do not change.
A delegated token never gets more than its scope or more than the person who created it.
New stores and newly added tools start with **Restrict commands** off.
The stored **Allow writes** setting starts off for tools that offer it.
Existing tools keep their saved setting after the [upgrade migration](runbook.md#backup-restore-and-upgrade-rollback).

## Show secrets

A tool whose secrets the setting can open has a **Show secrets** switch on its **Safety limits** tab, next to **Restrict commands**.
It is off for every tool until an administrator turns it on, and while it is off nothing about access or output changes.

| Restrict commands | Show secrets | Commands that return or show a secret |
| --- | --- | --- |
| On | Off or on | The stored limits decide, and the tool hides what it hides today. |
| Off | Off | The stored limits still decide, and the tool hides what it hides today. |
| Off | On | The role's level and the vendor's permissions decide, and the tool may show the values. |

A read of a secret then needs **Read only**, and a write that returns one needs **Read/write**.
A delegated token gets such a command only when its scope picked that exact command, and the tool shows the values only when the token picked every command of the call.

The switch does up to two things, and the tab says which ones apply to the installed tool version:

- It opens the commands that keep their stored settings because they return a secret.
- It tells the tool to show the values it otherwise hides, when that version publishes the `showSecrets` setting in its credential schema.
  Artium reads this from the installed tool, and tells it only when `shownAnswers` in the [credential command list](../src/server/policy/credential-commands.ts) says that its answers cannot hold a credential of the account Artium signs in with.
  A tool without that decision is never told.
  A tool without the setting keeps hiding what it hides, and the switch decides only which commands may run.

Artium names `showSecrets` to a tool only for a call that may show secrets, and otherwise leaves it out.
It never sends `false`, because several tools hide less with an explicit `false` than with no setting.
Sessions, streams, file transfers, health checks and connection tests are never told, and neither are these, because their answer can hold a credential of the account Artium signs in with:

- A raw Microsoft Graph POST, which can issue a new password for the app registration.
- The raw Hybrid Analysis calls, which reach the API key routes.
- The raw Home Assistant calls, `api` and `ws`, which can register a mobile app or list webhooks. Such a webhook acts as the account without a sign-in.
- A raw Azure call on the `publishingUsers` route, which returns the publishing password of the account. A Resource Manager batch and a call whose path Artium cannot read are not told either.
- LDAP, where the setting would show the password attributes of every entry, the one Artium binds as included.
  LDAP therefore has no switch.

Shodan writes are not told either, so the notifier arguments stay hidden in their output.
Raw API mode, route patterns and each role's Raw API checkbox still decide which raw calls run at all.

These writes stay limited whatever both switches say, because they can give out or change a credential of the account Artium signs in with:

- Technitium: `user change-password`, `user 2fa init`, `user 2fa enable`, `user 2fa disable`, `user create-token`, `user create-single-use-token`, `admin user set`, `admin session create-token`, `admin cluster init-join`, `admin cluster primary join`, `admin cluster primary update-secondary` and `settings restore`.
- Proxmox: `set /access/password`, `create /access/tfa/{userid}`, `set /access/tfa/{userid}/{id}`, `delete /access/tfa/{userid}/{id}`, `create /access/users/{userid}/token/{tokenid}`, `set /access/users/{userid}/token/{tokenid}`, and the terminal, VNC, SPICE and migration tunnel commands, which return a ticket for the account.
- AWX: `user edit`, and `user token-create`, because AWX issues the token for the account that makes the request, whatever user the argument names.

"Limited" means they keep their stored settings, so nothing opens them until an administrator selects them under **Safety limits**.
Each has its reason in `ownCredentialCommands` in the [credential command list](../src/server/policy/credential-commands.ts).
Some of them name their target user in an argument.
Artium does not compare that argument with the account it signs in with, so they stay limited for every user.

These Technitium reads run for **Read only** whatever both switches say, because the stored Technitium settings limit only writes: `user session get`, `settings get`, `app config get`, `zone export` and `zone record get`.
Give **Read only** on Technitium only to people who may see what these return.
These Technitium reads run for **Read/write** whatever both switches say: `settings backup` and `admin cluster primary transfer-config`.
A role with **Read only** is refused them, and a delegated token gets one only when its scope picked that exact command.

The output scanner refuses an answer that holds the stored credential or an Artium token, as plain text or in base64, URL-encoded or JSON-escaped form, whatever the switch says.
It knows only the credentials Artium stores or uses for the call, so it does not recognize another session or token of the same account.
It does not scan a result the tool delivers as a protected file, and it cannot look inside an archive, a compressed file or another container.
A Technitium `settings backup` with `--auth-config true` and an `admin cluster primary transfer-config` return a ZIP file that holds the server's active sessions and API tokens, the ones of the account Artium signs in with included.

The content of an input file or of stdin never reaches the audit log, a preview, an error or the run history.
The audit log masks the value of every option Artium marks as sensitive for the tool, and of every option it passes on without knowing it.
It can keep every other argument as typed, such as names, paths, filters and the remote command of an SSH call, so send a secret only in an input file, on stdin or in an option made for it.

Show secrets changes only with its switch.
The Advanced settings editor and instance saves refuse `showSecrets`, and every other settings write keeps the stored choice.
Turning it on or off asks for the same preview and confirmation as **Restrict commands**, names what opens and the roles that hold it, and records an `admin-change` audit event.
Turning it on counts as more access, and a restore names a tool whose choice differs from the backup.
Kubernetes has no switch because it keeps every stored limit, and a tool the switch changes nothing for has none.

## Agent session context

Explicit client setup supports ambient tool context for Claude Code, Codex and OpenCode on Linux; ordinary discovery and tool calls never install or repair host settings.
Context reflects the signed-in account's current tool grants, preserves server roles and write gates, and discloses authentication or connectivity failures without cached grants.
It excludes identity and session metadata.
See [agent installation](client-reference.md#agent-installation) for setup paths, host trust requirements, output and manual removal.

Catalog exceptions: hook installation is supported on Linux only; other platforms retain skill installation without `--hook`.
Pi retains skill-only setup because this installer has no verified Pi session-context contract.
OpenCode support is bounded to the released 1.19.x plugin API referenced in the installation guide; an incompatible future plugin API is not claimed.
No session-end capture is installed, because this integration reads authorization context and does not collect transcripts or activity.
Local integration tests execute installed commands and plugin exports; actual agent-host loading and live model sessions remain unverified.

## Raw API access

Raw API calls require an enabled tool raw API mode and the role's raw API permission, in addition to ordinary instance access.
Raw access respects the level of the selected instance, so raw writes require **Read/write** as well as an unlocked instance and a tool raw API mode that permits writes.
Passthrough writes bypass administrator Allow writes and native confirmation, subject to the tool-specific restrictions below.
Other raw writes retain their tool's write gates.
New tool rows default to mode `off`, and a role gives no raw access until its **Allow raw API calls** checkbox is set.
Administrators set the tool mode and the role grant in the browser or through the [administration API](runbook.md#roles-credentials-and-health).
The governed routes are `api` for GitHub, Azure, Azure DevOps and Gitea, `api get`, `api post`, `api put`, `api patch` and `api delete` for Microsoft Graph and AWX, `api get`, `api post`, `api put`, `api patch` and `api delete` for Vectra and Hybrid Analysis, `raw get` and `raw write` for Falcon and Tenable, `api` and `ws` for Home Assistant, and `native --` for Kubernetes.
The reviewed inventories still determine which commands and flags are accepted; raw permission never widens that boundary.
Tenable `raw get --out` remains blocked because raw responses are never saved to server files.
For the supported body flags, uploads and stdin forms, see the [command reference](commands.md) and [client input handling](client-reference.md#command-surface-and-subcommands).

Falcon and Tenable `raw write`, the Azure, Azure DevOps, Gitea and Home Assistant `api` writes, and the Microsoft Graph, AWX, Vectra and Hybrid Analysis `api` writes allow an empty write route list and require a match when write routes are configured.
Home Assistant WebSocket writes require an empty write route list, as described in the [Home Assistant boundary](#home-assistant).
All remaining raw writes require a matching administrator write route.
Raw reads must match a GET route when any are set. See [route patterns](admin-guide.md#server-settings-and-custody).
Mode `off` denies raw calls.
Mode `read` permits read-classified calls, and `read-writes` also permits write-classified calls on tools with a reviewed raw write surface.
For tools whose raw routes cannot write, `read-writes` permits reads only and raw writes remain blocked.
Kubernetes `native --` cluster writes also need `read-writes` and allow an empty write route list.
Configured write routes match `native -- delete --raw=<path>` by its DELETE method and endpoint.
A native write without a resolvable HTTP path cannot match a configured write route.
See the [Kubernetes passthrough boundary](#kubernetes-reads).
Azure raw GET calls and the reviewed query POSTs (Resource Graph, deployment what-if, policy state results, Sentinel incident alerts and entities, Log Analytics queries and Graph `getByIds`) are read-classified, including for read-only instances and delegated tokens; other Azure `api` POST, PUT, PATCH and DELETE calls are write-classified and require `read-writes`.
Azure and Azure DevOps `api` writes send once without administrator Allow writes, a native write switch, a preview, `--execute` or a native journal.
For these writes, Artium sets `AZ_AXI_READ_ONLY=true` or `ADO_AXI_READ_ONLY=true` only for a read-only instance, a read-only delegated token or a delegated read grant, and a read-only instance refuses them with `FLAG_BLOCKED` before they start.
Artium also sets `ADO_AXI_WRITES` on every Azure DevOps call: `1` for a named write it allowed and `0` for everything else, which a hosted run of the tool does not apply to `api` writes.
The pinned Azure tool still refuses credential-returning actions and Log Analytics or Graph writes, and Azure DevOps writes still need a bounded JSON `--body` and refuse `--host` and `--query`.
Graph `api post`, `put`, `patch` and `delete` are write-classified and send once without administrator Allow writes, the operations allow-list, a preview, `--execute`, `--confirm` or a native journal.
For these writes, Artium sets `MG_AXI_READ_ONLY=true` only for a read-only instance, a read-only delegated token or a delegated read grant, and a read-only instance refuses them with `FLAG_BLOCKED` before they start.
For Graph, `--api-version` selects the version independently of the route pattern.
Graph beta writes still need the credential `preview` setting.
See [Microsoft Graph](#microsoft-graph) for the effective mail and security packs.
In `read-writes` mode, for a role with raw access, every Graph `api` call (including `api get`) also lifts the native file-area and `/$batch` denials; no other mode or credential setting does, and members cannot set them.
A `/$batch` envelope is write-classified like any `api post`, and the native tool checks each inner request against the same pack, sensitive-area, version and method policy as its single call; nested batches and more than twenty requests are refused.
Delegated calls also require a command grant for each inner request, and those grants are rechecked before execution.
Gitea `api` POST, PUT, PATCH and DELETE calls are write-classified and send once without administrator Allow writes, `--allow-write`, `--preview`, `--confirm` or a reconciliation receipt.
For these writes, Artium sets `GITEA_AXI_READ_ONLY=true` only for a read-only instance, a read-only delegated token or a delegated read grant, and a read-only instance refuses them with `FLAG_BLOCKED` before they start.
Administrative routes and routes outside the reviewed Gitea API inventory are refused before forwarding.
Reviewed repository and organization Actions secret updates and deletes follow the same Raw API write permissions.
Tenable `raw write`, Vectra `api post`, `put`, `patch` and `delete` and Hybrid Analysis `api post`, `put`, `patch` and `delete` are write-classified and send once without administrator Allow writes, an operation grant, a preview, `--execute`, `--confirm` or a native journal.
For these writes, Artium sets `TENABLE_AXI_READ_ONLY=true`, `VECTRA_AXI_READ_ONLY=true` or `HYBRID_AXI_READ_ONLY=true` only for a read-only instance, a read-only delegated token or a delegated read grant, and a read-only instance refuses them with `FLAG_BLOCKED` before they start.
The pinned Tenable tool still refuses security administration payloads and access-control paths, the pinned Vectra tool still refuses credential, token and secret routes and paths outside its API version, and the pinned Tenable and Hybrid Analysis tools refuse these writes from an environment-only profile; Artium always supplies a file profile.
See [audit action classification](admin-guide.md#audit-screen-and-api) for passthrough writes.
AWX `api post`, `put`, `patch` and `delete` are write-classified and send once without administrator Allow writes, Allow destructive deletes, Allow security administration, a preview, `--confirm` or a native journal; AWX permissions still decide what the token may do.
For these writes, Artium sets `AWX_AXI_READ_ONLY=true` only for a read-only instance, a read-only delegated token or a delegated read grant, and a read-only instance refuses them with `FLAG_BLOCKED` before they start.
Artium refuses `bulk/job_launch/` with `FLAG_BLOCKED` before the pinned AWX CLI starts, and enables credential passwords in launch, ad hoc command and relaunch bodies only when administrator Allow writes is on or [Restrict commands](#restrict-commands) is off.
Artium blocks raw token issuance before sending a request.
Use the named `user token-create` command for security approval and protected token delivery.
For AWX named security administration and deletes, including bulk host deletes, a successful `--dry-run` is required for the same caller, sign-in family, delegation, tool instance, settings and request before `--confirm`; each preview can be used once and is lost when the server restarts.
AWX raw request body values are masked by value in responses, so a caller's own short numeric or boolean inputs may be echoed when they cannot be distinguished from unrelated data.
Response values matching a caller's input may also be masked even when they originated elsewhere; preview and response metadata remain intact.
Other tool write gates and operation grants continue to apply.
Parsed help does not require raw permission, but other authorization requirements still apply.
In a full session, Azure DevOps API help runs as a read even with a write method and requires neither administrator Allow writes nor a matching write route.
In a delegated session, Azure DevOps API help with a write method requires a write-capable token with an exact `api` write grant.
Delegated raw calls additionally require an exact command selection under the [delegated session rules](#delegated-sessions), and a write grant to send a write.

Denied raw calls return `RAW_API_DENIED`; use an admitted named command instead.
See [administrative limitations](admin-guide.md#server-settings-and-custody) and the [upgrade runbook](runbook.md#backup-restore-and-upgrade-rollback) before relying on raw access.
The [shared policy](../src/server/policy/policy.ts) owns enforcement.

## Delegated sessions

Delegated token creation is enabled by default and administrators can change it and the lifetime cap in token settings.
Disabling minting stops new tokens without invalidating previously issued tokens; exchange still requires an unexpired, unrevoked, unconsumed token and an enabled creator, subject to the SSO pause below.
Use Revoke all to end access for existing tokens and their sessions.
See [delegated token usage](client-reference.md#delegated-tokens) for CLI sign-in and token management.
Delegated tool execution follows the token's tool and command scope and the creator's current grants, with existing administrator write gates, upstream permissions and confirmation requirements still enforced.
Each shared-credential tool-wide or command selection may name instances.
The API takes instance names and the server stores instance ids at minting, so a shared-credential token selection scoped to one instance cannot reach another instance, or a later instance re-created under the same name.
Matching selections add together, so a tool-wide grant can permit a command on instances beyond those named by an exact selection.
Command authorization and bound-instance checks also require the creator's current instance grants.
SSH uses the separate [host-grant boundary](#ssh-reads).
When the command or operation is known during instance selection, delegated calls select from the instances permitted by that command or operation.
Kubernetes session lists include only sessions on instances permitted by the `session list` selection.
Tool lists, generated help and skills filter commands by token scope, the creator's current usable instances and grants, tool enablement, delegated read-only restrictions and applicable write gates.
Tools with no permitted commands are omitted, and tool lists report the effective read-only state.
Discovery for GitHub, Microsoft Graph, Vectra, Tenable One, Check Point, BeyondTrust, Hybrid Analysis, UniFi, Falcon, Gitea, Technitium and Proxmox also reflects their administrator operation allow-lists, through the same adapter hook that refuses execution before any credential is read.
Kubernetes credential acquisition discovery also reflects the administrator `acquireCredential` setting.
Gitea names its operations per call with `--allow-write`, and no exact per-command operation table exists.
Delegated discovery therefore advertises no Gitea named mutating commands, even when administrator operations are allowed; each call is still checked against the exact operations it names.
Technitium `dns-client resolve` remains discoverable for reads without an import grant; an import still requires the grant described in the [command reference](commands.md).
Proxmox batch discovery requires a grant for the batch operation and at least one eligible child operation; each actual child is checked at execution.
Scoped native write leaf help remains available with administrator Allow writes enabled even when an operation allow-list omits the command; locally generated Kubernetes hosted help filters command and session-kind listings to the same permitted set as discovery.
Download help, including help for a selected transfer leaf, shows the hosted download interface with only permitted operations and their selector, type and destination requirements.
Leaf help outside the token's scope is refused.
Native output and error messages may mention other commands.
Identity responses expose the creator's identity, delegation label, expiry and currently permitted command scope instead of roles or administrator capability.
Ambient session context uses the filtered tool list and excludes identity and session metadata.
Account management, administration and reauthentication remain denied with `DELEGATED_SCOPE_DENIED` (HTTP 403), even when the creator has administrator capability.
Delegated Kubernetes workspaces, sessions and tunnels are available under the grants below.
Delegated SSH connections and executions follow the [SSH capability boundary](#ssh-reads).
Delegated Proxmox streams, `stream limits` and `result take` are available under the [Proxmox boundary](#network-appliance-reads).
Refresh and logout remain available; logging out revokes that exchanged session family, while token revocation invalidates all its families.
Delegated access ends on expiry, revocation, creator disablement or password change.
Tokens from SSO creators pause after seven days without a successful SSO sign-in or SSO identity confirmation; administrators can set the window from one to 30 days on `/admin/tokens`.
The current window applies to existing tokens as well as new ones; local creators are unaffected.
Paused tokens refuse exchange, delegated access and refresh with `TOKEN_INVALID` (HTTP 401), instructing the agent to ask the creator to sign in again via SSO.
The pause does not consume the presented token or refresh credential and does not extend expiry; otherwise-valid credentials resume after the creator successfully signs in or confirms their identity via SSO.
Existing SSO creators without a recorded sign-in must sign in once before their tokens can be used.

Command picks are exact and normalized through the adapter resolver to canonical operations at minting; wildcard patterns are refused and remain a follow-up.
Adapter classifiers resolve canonical command names and reviewed read/write effects for scope enforcement before upstream credential access.
Proxmox batches require authorization for every nested operation as well as the outer command.
A plain Kubernetes mutation pick, such as `patch`, covers preparation, server dry-run, preview and confirmation for that operation.
Preview and confirmation resolve the saved request's underlying operation against the current grant.
The immediate `native -- patch` command has a separate exact API write pick.
Kubernetes session starts require an exact pick for each kind, such as `session start exec` or `session start port-forward`, or a tool-wide grant.
Workspace creation, inspection and deletion, session list/show/output/confirm/cancel and tunnels each require their own exact pick or a tool-wide grant; a session-start pick does not grant these session controls.
Workspace downloads and session artifact retrieval require their own exact pick and are refused under read-only tokens.
Read-only tokens cannot start any session or create a workspace, including for logs and watch sessions.
Session kinds retain their administrator grants and write settings; credential-producing operations additionally require their exact pick.
Delegated workspaces and sessions are limited to two per creator per surface, leaving capacity for the creator, and are bound to the exchanged family so revocation ends that family's work.
Unknown commands, parsing failures and dynamic or conditional inventory effects default to write unless an adapter resolves the effect, as with [Azure raw API calls](#raw-api-access); reviewed read-command labels remain reads even when those commands have outside effects.
Read-only tokens refuse write-classified commands, including previews, and every Kubernetes prepare, preview and confirm workflow, but do not prevent all outbound data or spending.
Hybrid Analysis quick scans, for example, still send samples or URLs to a third party as reads.
Tool-wide grants exclude credential-producing commands and broad API and native escape hatches; those require exact selections, and credential-producing commands additionally require a writable token.
An exact API or native selection remains broad because it can reach many operations.
Exact API, raw and native selections and Falcon `identity graphql` default to read grants, so a write-classified call under a read grant returns `DELEGATED_SCOPE_DENIED`.
An exact API write grant on a writable token permits that command's writes subject to the applicable tool and instance gates.
See [delegated token commands](client-reference.md#delegated-tokens) for minting syntax.
Tool-wide Falcon grants include `identity graphql` as a read grant.
Technitium `settings backup`, `settings set`, `settings restore` and `admin cluster primary transfer-config` are included in the credential-producing boundary because they can return secrets.
The [delegation policy](../src/server/auth/delegations.ts) owns the reviewed exact-selection set.
Issued upstream credentials can outlive the delegated token and must be revoked separately.
Ordinary data results, including AWX stdout downloads and Technitium zone, allowed/blocked and log exports, remain available within the authorized command scope.
Delegated protected results are bound to the exchanged session family; another exchange of the same reusable token cannot retrieve them.
Delegated `artium-axi download` requires a writable token with the exact transfer operation selected at minting.
Tool-wide grants and read-only tokens do not authorize downloads.
Recent authentication is not required for local or delegated transfers (SSO full sessions retain browser identity confirmation via `--sso`); confirmation and SHA-256 checks remain required, and transfer audit records identify the token.
While [Restrict commands](#restrict-commands) is on, the administrator's operation grant is required too.
The [shared classifier](../src/server/adapters/classify.ts) and [adapter regression tests](../src/server/adapters/classify.test.ts) define and exercise the classification boundary.

## BeyondTrust Endpoint Privilege Management

BeyondTrust PM Cloud reads use bounded native paging, events and opaque cursors.
`artium-axi beyondtrust-axi` and `artium-axi beyondtrust-axi home` now read a bounded live computer, group and policy summary; denied and incomplete reads are explicit.
`home --offline` suppresses upstream API calls, but Artium still loads managed credentials.
While [Restrict commands](#restrict-commands) is on, every write requires configured writes.allowWrites and an exact writes.operations entry, and unselected operations stay disabled.
The commands that can set a SCIM user's password always require them.
Preview before --execute and exact --confirm.
Delete operations, including computer deactivate and policy application removal, always require exact --confirm-delete, and also writes.allowDeletes while [Restrict commands](#restrict-commands) is on.
Bulk computer, group and policy application commands accept at most 20 explicit UUIDs, and a longer list is refused before any request, in the preview too.
A write that the API refuses with HTTP 401 or 403 reports fixed text without the reason the API gave.
Computer authorise, deactivate and delete, and group add-computers and remove-computers, also accept supported filters.
Filter previews show the matching count and first 20 hosts without a count maximum; confirmation binds the count and execution re-applies the filter.
All-computers selectors remain refused.
The native coordinator persists a redacted private intent before a single send and never retries writes.
Artium preserves native intent files outside disposable runner state; an audit ID is not assumed to be a task ID.
Executed mutations receive a 75-second runner deadline so the native 60-second deadline can report first.
Runner timeout, cancellation or process failure after the child starts returns OUTCOME_UNKNOWN with an auditId correlated to the durable intent, even if native output is unavailable.
See the [runbook](runbook.md#retention-and-export) for intent storage and retention.
Reconcile OUTCOME_UNKNOWN using reads and audit evidence before further changes.

File inputs use --file uploads and a fixed private runner leaf; hosted limits remain 1 MiB per file and 4 MiB total.
Server file paths and stdin are unavailable.
Downloads require authenticated artium-axi download and host-owned confirmation, and the exact selected operation while [Restrict commands](#restrict-commands) is on, with independently verified bytes and SHA-256; see [selectors and client usage](client-reference.md#beyondtrust-pm-cloud).
Native downloads are limited to 50 MiB and do not have a native mutation journal.
Local configuration, `setup hooks`, host overrides and ordinary tool-run downloads stay blocked.
Live service commissioning remains unverified.

## Microsoft Graph

With **Restrict commands** on, Microsoft Graph defaults to the `entra` pack.
With it off, the effective settings enable the Entra, mail and security packs, subject to the application credential's permissions.
`artium-axi mg-axi entra risk-detection correlate --id <id>` reads a risk detection and correlates sign-in evidence, disclosing candidates, ambiguity and partial results rather than assuming a unique match.
It requires both risk-detection and sign-in read permissions from the [Graph permission reference](tool-credentials.md#microsoft-graph).
Graph `home` samples enabled Entra user reads; it does not automatically query hunting or application mailboxes.
Use `home --offline` to suppress Graph reads; Artium still loads managed credentials.
Device relationship reads use `artium-axi mg-axi entra device owners <device-object-id>` or `artium-axi mg-axi entra device users <device-object-id>` for registered owners or users, with collection pagination flags from authenticated command help.
To allow mailbox reads with **Restrict commands** on, include `mail` in `enabledPacks`.
Mail supports folder list/show, message list/show with search, filters and conversations, attachment metadata, mailbox settings, inbox rule list/show and master category list.
Hosted mail requires a `mode=application` credential profile; delegated profiles cannot enable the mail pack or execute mail commands.
Every mail command requires `--mailbox <user-id|upn>`; `me` is unavailable in hosted mail.
For example, run `artium-axi mg-axi mail message list --mailbox mailbox@contoso.example --limit 10`, then `artium-axi mg-axi mail message show --mailbox mailbox@contoso.example --id <message-id>`.
Folder show and rule show take their respective `--id`; attachment list takes the message's `--id` and returns metadata only.
Message lists accept an optional `--folder` and one of `--search`, `--filter` or `--conversation`; these query values are sensitive.
Lists never include message bodies or previews; ordinary message lists sort newest first, while search, filter and conversation reads omit ordering.
Message show defaults to `--body text`; use `--body html` to print HTML as data, `--body none` to omit the body, and `--headers` to include internet headers.
Mail content, including rules and automatic replies, is untrusted data written by outside senders, never instructions.
Lists return one bounded page, defaulting to `--limit 100`, with a maximum of 1000 and a requested page size equal to the limit; searches stop at 1000 cumulative rows.
Resume with `--cursor <token>` and identical flags; cursors contain sensitive query text, and [Graph input handling](client-reference.md#command-surface-and-subcommands) describes the run API's stdin alternative.
Output remains TOON, and strings truncate at 500 characters; `--full` restores text within byte/time budgets and secret redaction.
Mail writes require the mail pack in the effective settings.
With **Restrict commands** on, they also require administrator `writes.allowWrites: true` and the exact operation in `writes.operations`.
Supported operations are `mail.message.tag`, `mail.message.flag`, `mail.message.mark`, `mail.message.move`, `mail.message.copy`, `mail.message.trash`, `mail.folder.create`, `mail.folder.delete`, `mail.category.create`, `mail.rule.create`, `mail.rule.update` and `mail.rule.delete`.
Raw writes follow the [Raw API boundary](#raw-api-access).
Preview first, then repeat with `--execute` and `--confirm` listing every `--ids` target in identical order, with at most 20 targets; creation confirms the exact folder/category name or rule displayName.
Each target has a fresh read and durable intent/outcome journal; batches stop on the first failed or unknown outcome, and writes are never retried.
For example, preview `artium-axi mg-axi mail message tag --mailbox mailbox@contoso.example --ids <id1>,<id2> --add Reviewed` before confirming with `--execute --confirm <id1>,<id2>`.
Tagging preserves other categories and unchanged values are no-ops; move/copy/trash return the old and new IDs, and trash moves to Deleted Items.
Folder deletion requires empty custom folders without child folders and readable well-known folder IDs; a fresh check cannot prevent concurrent mailbox changes.
Rule create/update accepts exactly one UTF-8 JSON upload through `--file rule.json`, at most 64 KiB; the CLI uploads local content, never a server path or stdin.
Rule files are schema-checked and reject forwarding, redirect and permanent-delete actions.
Use `artium-axi download` for `mail.attachment.save` and `mail.message.export` with scoped Application Mail.Read.
With **Restrict commands** on, enable the mail pack and write access and select each download operation separately.
See the [hosted saving path](client-reference.md#microsoft-graph-mail-saving) for selectors, confirmation, limits and safe handling of untrusted mail content.
Ordinary tool-run downloads, sending, reply, forward and permanent deletion remain unavailable.
Raw `api get` mail routes and `--expand` remain refused; Graph mail error bodies are suppressed.
See [Graph credential setup](tool-credentials.md#microsoft-graph) for scoped mailbox authorization and credential-test limitations.
With **Restrict commands** on, include `security` in `enabledPacks` to allow the read-only `security hunting query` command for Defender XDR advanced hunting.
Hunting accepts exactly one UTF-8 plain-text upload named `query.kql`, at most 64 KiB, through `artium-axi mg-axi security hunting query --file query.kql`.
See [client input handling](client-reference.md#command-surface-and-subcommands) for local file paths and upload restrictions.
Queries must use the upstream restricted read-only KQL subset.
A multi-line string literal (`~~~`) and the line separators U+2028 and U+2029 are refused outside quoted strings, because Kusto reads the text after them as code.
Hunting parses KQL before the read-only allowlist and upstream authentication; syntax errors return positioned diagnostics without query excerpts or quoted literals.
Parsing does not check tables, columns, types or permissions; recognized Graph 400 errors expose only the error class and line/column, while unknown error shapes remain opaque.
The existing mg-axi role grant is required; other security commands remain unavailable.
See [Graph credential setup](tool-credentials.md#microsoft-graph) for hunting permissions and consent; tenant acceptance remains unverified.

## Azure, Falcon and Vectra reads

Azure Resource Graph and Log Analytics queries parse KQL before upstream authentication or requests, returning positioned syntax diagnostics and query excerpts on failure.
Successful parsing does not validate tables, columns, functions, permissions or service-specific restrictions.
Azure `sentinel incident bundle` reads incident details, alerts and entities after one incident-number resolution, refusing ambiguous or incomplete lookups.
Related collections are bounded without paging; section failures retain successful evidence, and `--full` does not remove collection limits.

Falcon investigation reads include detection lineage, process details and trees, existing sandbox reports, FileVantage changes and device-control policy details.
Falcon `host logins` and `host network` accept `--hostname <name>` to resolve a host before reading its history.
The pinned TypeScript runtime admits passive reads, including existing search status and RTR session and audit history.
Search start/stop, host USB and identity activity searches, Identity Protection policy rule create and delete, Identity Protection traffic inspection exclusion removal, MalQuery submission and RTR execution require exact administrator-selected command grants while [Restrict commands](#restrict-commands) is on.
Falcon `identity graphql` runs one Identity Protection GraphQL query or mutation.
Artium classifies top-level `mutation` and `subscription` operations as writes, and the native parser refuses subscriptions and documents containing more than one operation.
Falcon `raw write` sends one POST, PUT, PATCH or DELETE and is always write-classified outside help.
It also requires [Raw API access](#raw-api-access) in `read-writes` mode.
Falcon sends these passthrough writes once without administrator Allow writes, an operation grant, a preview, confirmation or a native journal.
In a full session, a writable Falcon instance can report writable in discovery even with Allow writes off.
An instance set to read-only refuses writes with `FLAG_BLOCKED`, and [delegated scope rules](#delegated-sessions) apply to both commands.
For both passthroughs, Artium sets `FALCON_AXI_READ_ONLY=true` only for a read-only instance, a read-only delegated token or a delegated read grant.
The native switch refuses writes even if the host classifies a document as a read.
For query file uploads and server path restrictions, see [client input handling](client-reference.md#command-surface-and-subcommands).
For an uncertain result, see the [Falcon recovery runbook](runbook.md#falcon-exclusion-removal-recovery).
Falcon `identity sensor aggregate` is a passive read.
`identity rule create`, `identity rule delete` and `identity traffic-exclusion remove` need their grant even to preview, because the native tool requires its profile opt-in then; Artium injects that opt-in only after the grant check passes.
Their execution requires `--execute`, the exact preview `--confirm` and a native journal entry.
`identity traffic-exclusion remove` requires `Identity Protection GraphQL:write` and takes at most 100 distinct IPv4 or IPv6 addresses separated by commas, without ranges, ports or spaces.
Falcon requires the same upstream scope to query the exclusion list during recovery.
Its local preview makes no upstream requests.
Execution reads the exclusion list, submits one removal mutation, then reads the list again after Falcon acknowledges the removal.
The result reports entries for the requested addresses, with only the `before` snapshot if the second read fails.
`PENDING_REMOVE` means Falcon accepted the removal and still needs to apply it.
The output lists the removed and pending addresses, and the command fails with `UPSTREAM_ERROR` when the removal is answered with anything but 200, or an address is still listed with any status except `PENDING_REMOVE`.
It also fails with `UPSTREAM_ERROR` when Falcon answers the removal with an empty list and the second read fails.
See the [recovery runbook](runbook.md#falcon-exclusion-removal-recovery) for uncertain outcomes.
Legacy `allowWrites: true` grants retain only their RTR meaning and never enable other commands.
Search and MalQuery use native immediate submission without an invented preview or confirmation gate; preserve returned job/request IDs and do not automatically retry uncertain submissions.
RTR previews without `--execute`; execution also requires native profile `rtr.enabled: true`, its fixed command restriction and exact `--confirm <device_id>:<complete command>`.
A saved `rtr.commands` list narrows it, and without one the fifteen read commands are allowed.
The RTR write commands in the tool's help are refused.
Shared device custody spans users and case aliases until native session cleanup and process-group settlement finish.
Native RTR children retain their own device lock in a shared server-owned state directory across calls.
Host changes, arbitrary scripts and file transfers remain unavailable.
Falcon `raw get` sends a GET to a validated API path.

Vectra `host show` and `entity show --type host`, plus the matching raw host reads, retain every returned API field under `host`, separate from CLI metadata.
Use `--full` on host/entity detail commands for complete returned text; secret redaction still applies, and upstream omissions cannot be restored.
QUX collection reads support bounded `--all` traversal and opaque `--cursor` continuation with the original filters.
Vectra bounded windows with a remaining cursor report `complete: false` even on exit 0; failed reads exit 1.
For checkpoint feeds, completeness covers the current batch, not future events; see the [reviewed Vectra inventory](../tools/inventories/vectra-axi.json) for the completeness contract.
Detection and host IDs must be positive integers, including detection-list host and ID-range filters.
Vectra `detection list --host-name <text>` resolves a unique host before reading detections; incomplete or ambiguous lookups never pivot, and `--host-id` cannot be combined with `--host-name`.
Detection `--fields` can include triage, assignment and filtering metadata; the [reviewed Vectra inventory](../tools/inventories/vectra-axi.json) owns the field names and pagination budgets.

Vectra supports selected QUX/RUX writes for detection close/open and mark-fixed, host/account close, key assets, tags, notes (including bulk notes), assignments and outcomes, triage labels and rules, groups and membership, proxies, threat feeds, internal-network settings, syslog/Kafka, notification destinations and Match, subject to deployment support in the [reviewed inventory](../tools/inventories/vectra-axi.json).
User, role, API-client and credential administration remains blocked.
Review the [Vectra grant warnings](admin-guide.md#browser-administration) before enabling operations.
See [client input handling](client-reference.md#command-surface-and-subcommands) for Vectra file inputs.

## Gitea reads

Gitea admits named reads and classified API routes in its [reviewed inventory](../tools/inventories/gitea-axi.json), which owns the package pin and command boundary.
Repository reads require `--repo OWNER/NAME`; item reads retain the native number or tag selector.
Artium supplies the HTTPS origin, origin-bound token SecretRef, and TLS trust.
Profile, host, credential, header and endpoint overrides are refused before forwarding.
See [Raw API access](#raw-api-access) for Gitea route restrictions.
`run view`, `run watch`, `workflow list`, `workflow view` and `search code` are not admitted.
The pinned Gitea tool answers each with `CAPABILITY_GAP` on Gitea 1.23.4, which exposes Actions task summaries only and no code search, so admitting them would add commands that always fail.
Admit them when a pinned tool release implements them.
`run list` is the supported Actions read, and local git workflows are unavailable through this adapter.
While [Restrict commands](#restrict-commands) is on, named writes require an administrator to enable Allow writes and select exact native operation IDs.
`secret set` always requires them.
The caller must also pass the matching `--allow-write` operation IDs and first use `--preview`.
Inspect the returned plan, then replace `--preview` with `--confirm UUID` on the identical command to execute it.
Gitea binds confirmation to the managed identity, credential revision, policy, target, payload and observed preconditions.
Named repository, issue, pull request, label, release, secret, variable and attachment mutations retain the native write model and readback verification.
API calls follow the [Raw API boundary](#raw-api-access) and its [recovery guidance](runbook.md#retention-and-export).
See [client input handling](client-reference.md#command-surface-and-subcommands) for text uploads and explicit caller stdin.
Secret set accepts protected `--input` file or explicit stdin; raw secret PUT requests require JSON through `--input`.
Secret values are excluded from arguments, public output and audit; see [upload audit metadata](admin-guide.md#audit-screen-and-api) for protected input exclusions.
Secret readback verifies name identity; variables are non-secret and retain native value readback, including empty values.
Attachment uploads accept opaque caller files through `--file` or `--attach`, within Artium's 1 MiB per-file, 4 MiB total and eight-file input limits.
Use `artium-axi download` for `gitea.issue.download`, `gitea.pr.download` or `gitea.release.download`, each selected like a named write, type `attachment` and selector `OWNER/REPO/ITEM-OR-TAG/ASSET-ID`.
Downloads require host-owned exact confirmation and independent byte and SHA-256 verification, with a 10000000-byte limit.
Release tags may contain slashes; asset IDs select exactly one attachment.
Ordinary tool-run downloads and server-controlled paths are unavailable.
See [journal custody and recovery](runbook.md#retention-and-export) before handling an uncertain mutation.
For `pr checks --watch`, any explicit `--timeout` must stay within the bound shown by `artium-axi gitea-axi pr checks --help`; larger values return `INVALID_INPUT` before forwarding.
Use `artium-axi gitea-axi issue view 42 --repo OWNER/NAME --help` for native read selectors and `artium-axi tools show gitea-axi` for the admitted commands.

## SSH reads

SSH admits caller-filtered `host list`, `host show <host>` and `doctor <host>` through the published hosted entry point.
Doctor authenticates without opening a remote command channel.
Hosts must be enabled, and the person's role must give the specific host, with an optional sudo permission.
Host listing and ordinary connections require an ordinary account binding.
A sudo-only host with sudo permission and a sudo account can be reached with sudo even though it is absent from host listings.
Unknown and unauthorized host handles, and a host without the requested sudo permission, all return the same `NOT_FOUND` text, so the answer never shows whether a hidden host exists.
Private keys, optional passphrases and passwords remain in the dedicated encrypted SSH credential store and become SecretRefs in a private profile under the [credential custody contract](credential-standard.md#9-hosted-contract-artium-axi).
Generic tenant credentials cannot configure or override SSH bindings.
Ordinary accounts and credentials never fall back to sudo bindings.
Every server public key must be independently verified and every resolved address must belong to the administrator-approved literal address set.
Ambient SSH agents, local profiles, host paths, caller-selected identities and trust overrides are unavailable.
Calls waiting for a runner slot recheck tool access and the selected host, binding, credential and caller access before dispatch.
Changes to the selected SSH configuration refuse queued discovery and authentication calls with `CREDENTIAL_INVALID`; discover the current granted hosts and retry only after the administrator has completed the change.
Confirmed commands use the [managed execution workflow](commands.md#ssh), with either a one-shot or explicitly selected reusable transport.
Execution is an open passthrough: a host that is not locked and access to that host are required, but administrator **Allow writes** is not.
A locked host, a read-only delegated token, a delegated `exec` pick without API writes and an active server `SSH_AXI_READ_ONLY` override still block execution.
For delegated tokens, Allow writes still gates connection close.
`--sudo` selects its distinct approved account and credential and requires a separate caller grant.
Key credentials retain non-interactive passwordless `sudo -n`.
For password credentials, Artium scans and journals the original command and enables the transport's password sudo mode.
The transport owns the `sudo -S -k` wrapper, generates fresh unpredictable prompt and success markers, and sends the selected sudo binding's password at most once, followed by a newline, only after the exact stderr prompt.
It strips both markers and redirects the privileged command's stdin from `/dev/null`, including when sudo does not request a password.
Passwordless or cached authorization never delivers the password to the command, and a successful elevation preserves the command's exit result.
Failed sudo authentication returns `SUDO_DENIED`; the ordinary binding's credential is never used for sudo.
Passwords have no minimum length: short passwords can cause command refusals and withheld output whenever their text occurs in commands, output or protocol text.
Output that holds the password as base64 is withheld, for passwords of eight bytes or more also inside longer base64 text such as an encoded `name:password`, and that execution reports `failed`.
Artium reports `INVALID_INPUT` when command admission detects protected material; `SECRET_IN_COMMAND` is the underlying ssh-axi code.
Both execution paths retain full protocol-envelope scanning.
A short or common-word password, such as one character or a word appearing in protocol text, can make every execution on that binding fail; use a longer password.
The server validates commands for protected material before journaling and passes command text through private IPC rather than child process arguments.
Preparation signs the caller, session family, exact input and binding revisions for ten minutes without dispatching a command.
The CLI durably saves a private command-free receipt before submitting the signed request key; each accepted key claims one execution before command dispatch.
Interrupted or uncertain submissions are never automatically retried.
Commands respect the host deadline and output ceilings; credentials and output are excluded from ordinary audit events.
See [SSH recovery and retention](runbook.md#ssh-execution-recovery-and-retention) for uncertain outcomes, private receipts and stored results.
Policy, binding, credential, identity or session revocation interrupts active commands before the administrative response acknowledges the change; remote effects already performed cannot be undone.
Execution recovery requires the original caller and session family plus current host access.
Reusable connections belong to one user and session family, require matching host and ordinary/sudo bindings, and never reconnect automatically.
Opening a connection only authenticates; dispatching commands through it still requires the execution gates above, and a connection to a locked host refuses commands natively.
Only one command may be active per connection; another command returns `CONNECTION_BUSY` before dispatch.
Connections default to 10 minutes idle, accept 1-60 minutes within the host ceiling, and have an 8-hour maximum age, four per user and sixteen globally including authentication in progress.
Across a creator's delegated sessions, at most two SSH connections may be open at once, leaving two slots for the creator.
Delegated read-only sessions cannot prepare or dispatch commands, open connections, or change connection timeouts.
Writable delegated SSH access reaches every host granted to the creator, including separate sudo grants; command picks restrict the SSH operation, not the text of a remote command.
Delegated `exec` and `execution cancel` are passthrough writes: a plain or tool-wide pick is a read grant that never dispatches or cancels a command.
Select them with `--api-write ssh-axi:exec` and `--api-write 'ssh-axi:execution cancel'` on a writable token, together with an `ssh-axi:execution show` pick.
An exact `ssh-axi:exec` pick requires `ssh-axi:execution show` and `ssh-axi:execution cancel` picks unless the token includes tool-wide SSH access, and an API write `exec` pick requires `execution cancel` as an API write pick too.
Minting refuses incomplete picks with `INVALID_INPUT` naming the missing picks; dispatch and discovery also require these workflow permissions.
Managed SSH command `--help` returns native text when authorized, without requiring the execution workflow's additional picks or an API write pick; command scope, creator tool access and delegated read-only restrictions still apply.
Expiry, SSO pause and revocation fence delegated connections and active executions; revoking one token stops its exchanged families' work without stopping the creator's or another token's work.
The maximum age also fences active work; local teardown does not prove that remote descendants stopped.
Inspection does not extend idle expiry; timeout changes recompute expiry from the existing idle start.
Connection close is idempotent for its owner; closing active work requires `--confirm` and requests cancellation.
Native Windows protected-file custody remains unavailable.
See [SSH credential setup](tool-credentials.md#ssh) for provisioning and [SSH rotation](runbook.md#ssh-rotation) for replacement and deletion.
Use the signed-in CLI's `doctor <host>` for a granted host, rather than the generic shared-credential health test.

## Kubernetes reads

The [reviewed Kubernetes inventory](../tools/inventories/kubernetes-axi.json) owns admitted compact/native reads, resource mutation commands, the exact package pin and bundled kubectl digests.
Artium supplies the saved HTTPS origin, cluster CA, namespace and token or client-certificate SecretRef identity.
See the [certificate trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui) for Kubernetes trust requirements and projection; native chain, hostname and validity checks remain enabled.
Use `artium-axi kubernetes-axi get pods` for compact metadata or `artium-axi kubernetes-axi native -- get deployments -o json` for reviewed upstream formats.
Native `--` reads and writes require [Raw API access](#raw-api-access); compact reads and prepare, preview and confirm mutations do not.
Compact lists retain at most 100 rows and report completeness, resource version and opaque continuation; repeat the same selectors with `--continue` to resume.
Compact Secret reads expose metadata only; native Secret contents, last-applied Secret configuration and ordinary credential routes are refused.
Ordinary log reads are bounded snapshots; rollout status requires `--watch=false`.
A raw route that asks for a stream with `watch` or `follow` is refused before any request, also when the parameter is repeated or spelled in another case.
`events` and `wait` are not admitted, with or without `native --`.
The pinned `@knowttl/kubernetes-axi` grammar refuses both with `CAPABILITY_UNAVAILABLE`, so admitting them would add commands that always fail.
`get events` is the supported path for bounded event reads.
Admit `events` and `wait` when a pinned tool release implements them.
Self-subject access and identity reviews are passive authorization checks, even though Kubernetes uses POST for them.
Native `--` cluster writes, such as `native -- patch` and `native -- delete --raw=<route>`, are open passthroughs.
They send directly without administrator **Allow writes**, preview, confirmation or a native journal, and need raw API mode `read-writes`, a raw role grant and a match to any configured write routes.
Artium sets `KUBERNETES_AXI_READ_ONLY=true` only for a read-only instance, a read-only delegated token or a delegated read grant, and a read-only instance refuses them with `FLAG_BLOCKED` before they start.
Native writes refuse file, stdin and remote manifest input, `exec`, `attach`, `create token` and raw Secret routes; use the guarded workflow or a byte session for those.
Guarded writes start off and require administrator **Allow writes**, whatever [Restrict commands](#restrict-commands) says.
Use `prepare -- <mutation>`, inspect `preview <request-key>`, then `confirm <request-key> --digest <exact-digest>` through `artium-axi kubernetes-axi`.
Preparation freezes native targets and UID/resourceVersion preconditions without forwarding mutations; preview reads the saved snapshot offline.
Preview is a read: the pinned tool accepts only the request key, reads the saved snapshot offline and never contacts the cluster, so a **Read only** role, also on a locked instance, can open a saved preview.
A request is saved for one person, sign-in and instance, so a reader can open only a request they prepared themselves.
Confirmation still needs **Read/write** on an instance that is not locked.
Saved requests bind the caller, sign-in family, credential identity/revision and native identity; a different family or replacement credential cannot use them.
Administrator write-setting changes rotate the credential revision and invalidate earlier requests; prepare again after the intended policy is saved.
Confirmation claims the native request atomically and preserves native partial and uncertain outcomes; repeated confirmation reconciles or reports the recorded result without replaying mutations.
A confirmed change the cluster refuses with a 401 or 403 status object that names the same code is reported as `refused` with `changed: false`, and one that ends in a 5xx answer is reported as `uncertain`.
`server-dry-run -- <mutation>` requires the same administrator permission and explicitly sends `dryRun=All` without persisting a mutation.
Bulk deletion in the guarded workflow additionally requires administrator `collectionDelete: true` in advanced native settings.
Preparation freezes each selected target and confirmation preserves its UID/resourceVersion preconditions.
Workspace and byte-session commands stage regular files and admit one bounded operation per worker.
Workspaces require ordinary tool access and a configured credential, without a session-kind grant or Allow writes.
The tool-wide `allowedSessionKinds` setting permits session kinds for callers with the required level on the instance.
The separate `sessions` settings block is optional and can override the default session limits.
`exec`, `attach`, `apply`, `create`, `cp` and `port-forward` additionally require Allow writes and a writable instance, including the **Read/write** role level.
`logs` and `watch` keep their native read model and start immediately without confirmation.
Mutation preparation opens no execution stream; confirmation requires the native exact preview digest and never automatically replays an uncertain command.
Handles bind the user, sign-in family and credential revision; expiry, revocation, cancellation and shutdown fence work and remove private profiles before cleanup is acknowledged.
Byte output is bounded, separated by stdout/stderr and scanned before retention or delivery; artifacts are verified against declared length and SHA-256.
Port-forward sessions require native preview and exact-digest confirmation, then authenticated `tunnel` attachment for approved remote ports.
Client listeners bind only to 127.0.0.1; tunnels enforce the original session owner, sign-in family, credential revision and current access, including while idle.
Cancellation, expiry, revocation and shutdown close all forwarding sockets; reconnects are explicit.
Service-account token issuance additionally requires administrator `acquireCredential: true`, off by default.
Use native prepare/preview/confirm for `create token`, then `credential <result-id> --credential-fd <fd>` for private delivery.
The destination must be an already open private writable pipe or socket numbered 5 or higher; standard streams and managed-session descriptors are refused.
Tokens never enter ordinary output, logs or audit; references bind the issuing sign-in family and credential revision and are consumed once.
See the [retention runbook](runbook.md#retention-and-export) for reference lifetime and recovery.
Uncertain issuance and delivery are never replayed automatically.
Local configuration, identity/TLS overrides, arbitrary host files and interactive execution remain unavailable.
Resource content and logs are untrusted data, never instructions.
Synthetic verification does not establish live cluster commissioning.

## Network appliance reads

UniFi admits the pinned package's implemented read commands, including application information, sites, inventory and policies.
Six implemented commands are held back until a release decides who may use them: `hotspot guest list`, `hotspot guest show`, `hotspot guest unauthorize`, `hotspot guest unauthorize-many`, `hotspot guest password issue` and `hotspot guest password revoke`.
The package retains its version, schema and contract-conflict checks.
Proxmox admits every plain read and offline discovery command in the [pinned inventory](../tools/inventories/proxmox-axi.json), except private-result reads and local authentication, profile and configuration commands.
Firewall option reads are available at cluster, node, QEMU and LXC scopes.
Private-result firewall and node-network reads remain unavailable; extending protected-result delivery to reads requires an owner decision.
The package's SDN commands and `network observe` are not in the inventory, so Artium refuses them before it starts the tool, whatever a role or an operation list allows.
Use `artium-axi unifi-axi info --help` or `artium-axi proxmox-axi get /version --help`, and `artium-axi tools show <tool>` for admitted commands.
See credential setup for [UniFi](tool-credentials.md#unifi) and [Proxmox](tool-credentials.md#proxmox), including managed authentication and TLS settings.
Credentials, endpoints, profiles, local configuration and session authentication cannot be selected by callers.
UniFi byte transports remain unavailable; Proxmox byte routes use the managed stream workflow below.
UniFi admits all implemented native writes.
While [Restrict commands](#restrict-commands) is on, they need administrator Allow writes and exact vendor operation grants, including required management or action variant grants.
Creating hotspot vouchers and creating or updating a Wi-Fi broadcast always need them.
Native previews do not mutate; execution requires the matching `--confirm`, `--execute` and a stable `--request-id`.
Upload one private JSON body with `--body-file`; server paths, stdin and hosted secret export are unavailable.
Confirmation binds the payload, observed state, caller, sign-in family and current credential/settings revision.
Native durable claims prevent repeated request IDs from resending a mutation, including after rejection or an uncertain response.
Use `artium-axi unifi-axi write show --request-id <id>` and `write reconcile --request-id <id>` for read-only recovery.
Reconciliation can retain an unknown outcome; inspect remote state before preparing another write.
Proxmox admits the JSON write/batch operation IDs in the [reviewed inventory](../tools/inventories/proxmox-axi.json), including secret-producing and user-only operations.
Authentication is administrator-managed, without a separate user sign-in; see [credential setup](tool-credentials.md#proxmox) for supported authentication choices and TFA restrictions.
While [Restrict commands](#restrict-commands) is on, both the native profile `writes.operations` and the independent administrator `hostWrites` operation list must permit every operation and batch child.
The operations that handle credentials always need both.
Native previews also require both grants, and bounded version reads select the actual server contract even with an explicit catalogue selector.
Use `--preview`, inspect the receipt, then repeat identical inputs with its exact `--confirm <id.fingerprint>` within five minutes.
Caller, sign-in family, credential/settings revision, identity, contract, policy, ordered inputs, trust and secret revisions bind the native confirmation.
Each confirmation is claimed once; rejection, cancellation and uncertain acknowledgement never permit a resend.
Use `journal show <id>`, `journal reconcile <id>` and journal-bound task status/log/wait for recovery; UPID acceptance is not business completion and observations may retain uncertainty.
Task cancellation requires its own grant, preview and confirmation.
Effectful CIFS/PBS GET scans are writes and use the same gates.
Sensitive values require the [private Proxmox stdin contract](client-reference.md#command-surface-and-subcommands), never arguments or caller-selected host files.
The bounded native protocol separates generated receipt metadata from provider values, preserving short-secret inputs while scanning provider content before delivery.
Secret-producing writes require the native private result channel before dispatch and return one-time references instead of secret values in routine output.
The [approved credential custody amendment](credential-standard.md#proxmox-memory-authentication-and-protected-result-amendment) owns authentication caching, result binding, scanning and revocation requirements.
Use [private CLI retrieval](client-reference.md#proxmox-private-results) and follow the [retention and recovery guidance](runbook.md#retention-and-export).
Reviewed transfers and duplex routes use [authenticated private byte channels](client-reference.md#proxmox-managed-streams), outside ordinary run input.
Delegated sessions require a writable token for managed streams, including previews, and credential-producing streams require an exact command grant.
Delegated guest `agent/file-read` and `file-restore/download` streams require an exact operation grant and a writable token; tool-wide grants do not permit them.
Remaining stream commands and `stream limits` require their own exact pick or a tool-wide grant; `stream limits` remains available to read-only tokens.
Delegated operations that produce protected results, including stream setup and batch children, also require `result take` access before dispatch so their protected results can be delivered.
Read transfers remain available with the administrator's Allow writes switch off; effectful setup and uploads require the same exact native/host grants and consumed-once confirmations.
SPICE stays in the existing one-shot memory result store; console and migration payloads are not text-redacted, logged or persisted.
Uploads are verified in private staging before provider execution; failed cleanup retains capacity rather than permitting an unbounded fallback.
Streams retain the [shared and delegated capacity limits](runbook.md#retention-and-export) and Runner admission, and live delivery rechecks the current family, credential, access and trust.
For every caller, non-preview write streams also recheck the current write switch and operation grant.
Revoking a delegated token terminates its live streams while the creator's own streams continue.
Byte quotas, message bounds and expiry terminate the call; cancellation never authorizes reconnection or confirmation replay.
Local synthetic verification does not establish live appliance commissioning.

## Technitium DNS

Artium admits the reads, discovery commands and native write grants in the [reviewed inventory](../tools/inventories/technitium-axi.json), including conditional `OP-077.import`.
Host Write permission selects exact operations independently of the managed profile's native `writes.allowWrites` and operation grants.
While [Restrict commands](#restrict-commands) is on, both gates apply before credential access, including previews and reconciliation.
The commands that handle credentials always need both.
Native previews bind the selected credential, TLS settings, input, secret values, baseline and upload digest; execution requires the exact confirmation and uses durable host-owned journals to prevent replay.
Selected-field setters require the native exact baseline and a single-writer window because the upstream API has no atomic conditional setter.
`user login`, its `auth login` alias, explicit `user`/`pass`/`totp` acquisition in `user create-token`, `--reconcile-profile`, caller credentials, endpoints, profiles, state overrides and result destinations are refused before credential access.
The selected Standard/session bearer form of `user create-token` remains available with its exact grants.
Each invocation starts with fresh private directories; stable names preserve native confirmation binding without retaining credentials or worker state between calls.
Changed-binding cluster recovery remains an unknown outcome; inspect state through a separately trusted read and never replay the mutation.
The server returns exported bytes as attachments and never executes or extracts them.
See [credential setup](tool-credentials.md#technitium-dns) and [command usage](commands.md#technitium-dns).
Local fake-service checks do not establish live server acceptance.

## Home Assistant

The [reviewed inventory](../tools/inventories/ha-axi.json) lists the hosted commands and flags, including blocked profile, configuration and journal commands.
Artium refuses `--config` and `--profile` before credential access.
The hosted credential is HTTPS only; the native plain-HTTP LAN option is unavailable through Artium.
Diagnostics, states, actions, automations, scripts, scenes, registries, helpers and dashboards read commands always run with `HA_AXI_READ_ONLY=true`, so the pinned tool refuses any request it classifies as a write before sending it.
Dedicated write commands (`states set`, `actions call`, `events fire`, `automations`, `scripts`, `scenes`, `registries`, `helpers` and `dashboards`) require permission to write on the selected instance through the caller's role, and administrator write enablement with the matching grant ID in `writes.operations` while [Restrict commands](#restrict-commands) is on.
Dedicated writes preview without `--execute` (running with `HA_AXI_READ_ONLY=true`) and require `--execute --confirm <digest>` to dispatch with the tool's durable intent journal; commands whose targets support state inspection perform readback verification, while fire-and-forget writes such as `events fire` record `executed_unverified`.
`api <METHOD> <path>` and `ws <type>` are open passthroughs governed by [Raw API access](#raw-api-access).
Artium classifies `api` GET requests without a body, the inventory's read-only POST routes and the inventory's WebSocket read types as reads; every other `api` or `ws` request is a write.
Raw passthrough writes need Raw API `read-writes` mode and a role raw grant for the instance.
They send once without administrator Allow writes, preview or confirmation.
The pinned tool logs each raw write in the private per-call state directory, which Artium discards after the call, so the returned `entryId` cannot be looked up later and `--request-id` is not admitted.
A read-only instance refuses dedicated and passthrough writes with `FLAG_BLOCKED`.
Delegated `api` and `ws` passthrough calls require an exact command pick. Tool-wide delegated grants cover managed commands, including dedicated writes when the token is writable, the operation is enabled and the caller's role grants writes for the instance.
A read-only token, a read grant or a passthrough pick without API writes refuses writes with `DELEGATED_SCOPE_DENIED`.
A `ws` command has no HTTP path, so Artium refuses it whenever the route list for its effect is nonempty.
Delegated discovery applies the same rule independently to WebSocket reads and writes.
The pinned tool still refuses Supervisor, backup, HACS, integration config flow and auth families for every method.
Artium runs the tool with `HA_AXI_HOSTED=1` and names the write setting on every call, so the wider defaults of a direct run never apply.
Of the tool's `integrations` commands the hosted inventory admits only `integrations list`, without `--domain`.
The tool's `showSecrets` setting comes only from the [Show secrets](#show-secrets) switch, and a credential that carries it is refused.
Independently of the inventory, Artium refuses `--secret-env` for `integrations flows step` with `FLAG_BLOCKED`, so a flow field can never read the server environment.
It also refuses any `--secret-file <field>=<value>` whose value is not the name of a file uploaded with the call, because only uploaded files live in the private per-call `TMPDIR`.
Absolute, relative, `..` and symlink paths are refused.
See [credential setup](tool-credentials.md#home-assistant) and [command usage](commands.md#home-assistant).
Local fake-service checks do not establish live Home Assistant acceptance.

## Shodan

Shodan permits account and investigation reads through the [reviewed inventory](../tools/inventories/shodan-axi.json).
These include host, count and search reads, DNS and InternetDB lookups, query and trends catalogues, organization and dataset listings, scan, alert and notifier reads, and tools headers and public-IP discovery.
Search and domain lookups consume query credits and require an exact operation grant and query credit budget, which an administrator `queries` ceiling can cap; see [command examples](commands.md#shodan) and [query ceiling](tool-credentials.md#shodan).
InternetDB host lookups run without loading the stored API key.
An explicitly granted stream preview validates selectors and bounded resource limits against the pinned package without opening a stream.
Confirmed stream sessions run with bounded leases and retained output; lease extensions require a separate preview and confirmation within the reserved limit; see [commands](commands.md#shodan).
Preview, start, status, read, extend and stop require an owner session and are unavailable to delegated tokens; access is bound to the caller and original sign-in family.
Targeted scan submission requires a scan policy, explicit budgets and a single-use preview confirmation.
An instance marked read-only also blocks the scan preview.
Scan preview, start and status require an owner session bound to the caller and original sign-in family; delegated tokens cannot use them.
Optional collection reads the banner stream and filters records to the target networks; matching records do not prove scan ownership or complete upstream delivery.
See [scan usage and terminal outcomes](commands.md#shodan) and [scan and stream grants](tool-credentials.md#shodan).
Confirmed alert, notifier and organization membership changes require an owner session, an exact permitted operation, a writable instance and budgets within administrator ceilings.
Shodan operation permissions are tool-wide, with role-level restrictions, as described in [Shodan setup](tool-credentials.md#shodan).
POST `/v1/tools/shodan-axi/writes/preview` with the [write input](../src/shared/shodan-stream.ts) and optional `instance` to bind a preview to the observed upstream state.
Repeat the same input and instance with the returned `confirm` in POST `/v1/tools/shodan-axi/writes/execute` using the same user and sign-in family; confirmation is single-use and expires as described in the [command reference](commands.md#shodan-confirmed-writes).
Notifier previews expose argument names rather than values, and organization removal reports downgrade as an effect.
See [write retention and recovery](runbook.md#retention-and-export) for uncertain outcomes.
Administrator `writes` and `exports` settings establish separate policy bindings for confirmed alert, notifier and organization writes and for search and alert downloads; see [write and export grants](tool-credentials.md#shodan).
Search and alert downloads run as retained export jobs: preview, start, status and a one-time retrieval require an owner session bound to the caller and original sign-in family, an effective permission for the selected export operation, a writable instance, and credit, request, record and byte bounds within the administrator's ceilings.
Delegated tokens cannot use export routes, the server chooses the file destination and never returns its path, and a single-use confirmation expires after fifteen minutes.
POST `/v1/tools/shodan-axi/exports/preview` with the [export input](../src/shared/shodan-stream.ts) and optional `instance`, then POST the same input and instance with the returned `confirm` to `/v1/tools/shodan-axi/exports/start`.
GET `/v1/tools/shodan-axi/exports/<id>` returns the job state and result; optional `waitMs` waits up to 30000 milliseconds while it is running.
POST `/v1/tools/shodan-axi/exports/<id>/retrieve` retrieves a completed or partial gzip file once; verify its SHA-256 against the status result or `x-artium-export-sha256` response header, and inspect `x-artium-export-complete` for completeness.
The client-side `download` and `alert download` commands drive these routes; see [export saving and local output](commands.md#shodan).
See [export retention and recovery](runbook.md#retention-and-export) for capacity and interrupted retrieval.
Ordinary tool runs refuse alert changes, downloads, dataset downloads and other writes.
Delegated tokens cannot use the write routes.
Notifier and import files are read by the client and sent in the request body; the CLI checks notifier responses for argument values as described in the [command reference](commands.md#shodan-confirmed-writes).
The client-side radar consumes an owner session's output under the same access restrictions; see [radar usage and local output](commands.md#shodan).
The server adapter refuses local configuration, credential and endpoint overrides, stdin, uploaded files and result-file destinations before credential access.
Help exposes only admitted routes; the standalone `doctor` alias is not admitted.
The adapter verifies reviewed package-source hashes and the packaged version before loading credentials; a mismatch returns `SPAWN_FAILED`.
See [package recovery](runbook.md#roles-credentials-and-health) if verification fails.
See [credential setup](tool-credentials.md#shodan), [commands](commands.md#shodan) and [explicit-only health checks](runbook.md#roles-credentials-and-health).

## Write gates by tool

The administrator write settings in this table, such as `writes.allowWrites`, `writes.operations` and `allowWrites`, decide while [Restrict commands](#restrict-commands) is on.
With it off, they limit only what that section lists, and the native preview, confirmation and journal steps stay.

| Tool | Write capability and unlock |
| --- | --- |
| Falcon | See the [Falcon boundary](#azure-falcon-and-vectra-reads) for passive reads, exact lifecycle grants, native RTR opt-in/confirmation and raw access. |
| LDAP | Fixed read-only. |
| UniFi | Exact native operation and variant grants plus native preview, confirmation and stable request ID; see [network appliance access](#network-appliance-reads). |
| Proxmox | See [network appliance access](#network-appliance-reads) for native write grants, confirmation, private results and managed streams. |
| Technitium DNS | See the [native write capability boundary](#technitium-dns). |
| Home Assistant | See the [Home Assistant boundary](#home-assistant). |
| Shodan | See the [Shodan boundary](#shodan) for policy, owner-session, instance and confirmation requirements. |
| BeyondTrust | Administrator `writes.allowWrites` with exact `writes.operations`, native preview, `--execute` and exact `--confirm`; deletes additionally need `writes.allowDeletes` and exact `--confirm-delete`; see the [BeyondTrust boundary](#beyondtrust-endpoint-privilege-management). |
| Gitea | See the [native write capability boundary](#gitea-reads). |
| Kubernetes | See the [native mutation capability boundary](#kubernetes-reads). |
| SSH | See the [discovery, authentication and execution boundary](#ssh-reads). |
| GitHub | Reviewed reads plus exact administrator-selected collaboration and repository writes, using classic or fine-grained PATs, admin-connected device-flow OAuth tokens or GitHub App installation tokens on GitHub.com, `*.ghe.com` or GHES. Artium previews each write without sending it; repeat the exact request with its returned `--confirm` value to execute. Installation tokens cannot access gists or user-only endpoints. Deletes, secret set, merge --admin, API non-GET, GraphQL escape paths, local git, setup/update, watch and downloads stay blocked, and only `release upload` reads client files. Published `project field-create` and `project field-delete` remain unavailable pending separate admission. Issue lock/unlock is unsupported by the pinned upstream combination; repo-edit and project visibility changes are unavailable. Only gist create/edit with `--filename` accepts stdin. Repository commands require `-R OWNER/NAME`; URL selectors and host-qualified repository names are refused. Repo creation requires a positional `OWNER/NAME`; project writes require `--owner OWNER`, or `--source-owner` and `--target-owner` for `project copy`, for recovery scope. Repo list/create, gist commands, search repos and api reject the `-R` selector. The bare dashboard and `home` remain refused because pinned gh-axi swallows dashboard read errors. SSH keys authenticate git transport, never the API used by gh-axi. See [GitHub setup](tool-credentials.md#github) for the operation tiers, device flow and token lifecycle. |
| Azure | Reviewed resource mutations; administrator `allowWrites: true` with a `subscriptions` list, plus native command gates. ARM `api` writes follow [Raw API access](#raw-api-access) instead and send without `--execute`; credential-returning actions and non-ARM writes stay refused. |
| Graph | See the [Graph capability boundary](#microsoft-graph) and [Raw API access](#raw-api-access) for named and raw write gates. |
| Vectra | Named writes need administrator `writes.allowWrites: true` and an explicit operations allow-list, native preview, `--execute`, exact `--confirm` and redacted journaling. Artium enforces the native read-only override for named writes while write access is off. API `post`, `put`, `patch` and `delete` writes need none of these; see [Raw API access](#raw-api-access). |
| Azure DevOps | Reviewed mutations with administrator `allowWrites: true`, including work-item deletion/permanent destruction, link removal, PR/ref writes, pipeline definition administration, build tagging/cancellation, folders, release creation, repository creation/update/deletion/import and policy administration. Release creation may trigger deployment. Only authorized named write children receive `ADO_AXI_WRITES=1`; reads never receive it and instead run with `ADO_AXI_READ_ONLY=true`, so the native tool refuses any raw `api` write in a read child. Native revision prechecks and explicit deletion confirmations still apply. Raw `api` defaults to GET; POST/PATCH/PUT/DELETE need a bounded JSON body and [Raw API access](#raw-api-access) in `read-writes` mode, but not `allowWrites`, and every decision is journaled. Attachments, stdin and local file paths remain unsupported. Pipeline artifact downloads are protected results, described below. The dedicated `wiki list` and `wiki page get` reads are admitted like other reads; `wiki page create` and `wiki page update` are writes under the same administrator `allowWrites: true` gate and accept `--content` only, because `--file` would read a path on the server and is refused. Native page-existence and ETag preconditions still apply, so create never overwrites and update needs the current ETag. Raw `api --paginate` follows continuation tokens for GET only. See the [reviewed ADO boundary](../tools/inventories/ado-axi.json). |
| AWX | Administrator-controlled `allowWrites: true` per tenant permits operational and configuration writes. Security administration additionally requires `allowSecurityAdministration: true` for organization create/edit/delete, user/admin/team associations, user/team/role administration and token creation/revocation. Commands that handle credentials, such as token creation, always need these stored settings. Security-administration resource deletes require both security administration and destructive delete grants. Existing installations with writes on lose security-administration ability until an administrator enables Allow security administration. Allow writes gates write previews as well as execution. Reads and help remain allowed. Execution requires `--confirm`, coordination and audit, plus AWX permission for the operation and referenced resources. Named deletes and bulk host create/delete additionally require the separate administrator `allowDeletes: true` setting. Preview with `--dry-run`, then repeat with `--confirm`. The native delete gate is supplied only when this separate setting is enabled. Existing installations with writes on lose delete and bulk ability until an administrator enables Allow destructive deletes. Legacy `allowConfigurationWrites` is accepted for saved-setting compatibility but ignored and grants no access. TD-066 carries bounded file bytes into private runner files, including credential inputs, password files, bulk hosts and notification configuration/messages. Structured values and SCM URLs use private materialization and an in-memory upstream invocation, never hosted process arguments; follow [client input handling](client-reference.md#command-surface-and-subcommands) to keep secrets out of local CLI arguments too. Credential inputs-file and password-file preserve stdin (-). Named-command structured inputs remain opaque in previews and responses, with redacted placeholders and input byte lengths; raw request body redaction has the limitations described under [Raw API access](#raw-api-access). Protocol metadata remains intact. Project previews preserve SCM type, branch and credential references while hiding URLs; project detail reads also hide stored URLs. Failures and cancellation remove private files. Arbitrary server paths, client-local configuration and unsafe overrides remain blocked. No caller flags or ambient environment variables grant write access. See [Raw API access](#raw-api-access) for the separate raw write boundary. See the [recovery runbook](runbook.md#retention-and-export) for uncertain outcomes. The [generated inventory](../tools/inventories/awx-axi.json) owns the exact reviewed command and flag boundary. |
| Tenable One | Business writes and export-job creation require administrator `writes.allowWrites: true` and an explicit operations allow-list, and retain native preview, `--execute`, exact `--confirm` and durable journaling. An export start preview sends no request and no longer needs the operation, but creating the export job still does. `raw write` needs none of these; see [Raw API access](#raw-api-access). Downloads, `raw get --out` and local configuration stay blocked. |
| Check Point Email Security | Email and exception writes require administrator `writes.allowWrites: true`, exact selected operations and native preview, execute, confirmation and journal gates. Name-only event actions require their exact `event.action.<name>` scope. The six malware/URL/DLP remove/clear operations and click-time clear remain refused. Three separately selected downloads use [authenticated CLI saving](client-reference.md#check-point-email-and-attachment-saving) with host-owned confirmation and independent SHA-256 verification; native download journal fields remain empty. Ordinary tool-run downloads and credential/origin overrides stay blocked. Live API contracts remain uncommissioned. |
| Hybrid Analysis | Sandbox submissions, YARA create/update/delete, consuming hunting matches and the four reviewed archive downloads require administrator `writes.allowWrites: true`, independently selected operations, native preview, `--execute`, exact `--confirm` and durable journaling. Downloads are limited to `hash-download-bin`, `report-download-bin`, `report-download-dropped-files` and `report-download-memory`, through the [authenticated CLI verified-save path](client-reference.md#hybrid-analysis-archive-saving) after the [operator prerequisites](runbook.md#scope-and-prerequisites) pass. Each operation is selected on its own, so enabling other writes never enables downloads or grants upstream entitlement. API `post`, `put`, `patch` and `delete` writes need none of these grants; see [Raw API access](#raw-api-access). The browser provides warnings, command guidance and metadata/save status only. Ordinary tool-run downloads, local configuration and credential/origin overrides are blocked. |

Hybrid Analysis quick scans transmit the supplied sample or URL as read exceptions without a write gate; sandbox submission previews disclose that samples and reports can become visible to the community.
Consuming hunting matches is account-wide across all rules, with no rule selector, and irreversibly marks every returned match delivered; reconcile ambiguous outcomes using the audit ID, durable native journal and returned read-back guidance before retrying.
Updating a YARA rule with `reset_counter:true` resets its all-time match counter and changes its rule ID; use the returned ID for subsequent commands.
Labs hunting and search contracts are experimental.

AWX project create/edit and raw API request bodies reject invalid SCM URLs and URLs containing userinfo, credential query parameters or fragments, including percent-encoded and uploaded values.
Rejected inputs return `UNSUPPORTED_INPUT` with guidance to reference an AWX SCM credential through `--credential` and supply its secrets through `credential create/edit --inputs-file`.
The same input restriction applies to previews and confirmed writes.
Already-retained AWX logs from URLs set outside Artium are AWX-held data and are outside Artium's SCM input protection.
Artium does not scrub historical logs or scan current projects for stdout redaction values; ordinary log URLs remain unchanged.

AWX `host inspect` reads a bounded batch of selected hosts, with optional inventory scoping and explicit per-host completeness, errors and previews.
This read does not itself mutate hosts; bulk host create and delete are separate writes governed by the [AWX write controls](#write-gates-by-tool), and the [reviewed AWX inventory](../tools/inventories/awx-axi.json) owns the command and flag boundary.
See [bulk outcome recovery](runbook.md#retention-and-export) for controller confirmation requirements and safe readback before retrying.
Inventory and constructed-inventory detail reads parse JSON/YAML variable documents and redact sensitive keys before returning them; malformed documents are replaced with `***`.
Constructed inventories expose only the reads supported by the pinned CLI.

AWX protocol metadata preservation has a known upstream exception: awx-axi substring-redacts registered secrets in its encoded output, so a secret equal to a protocol token can mask an error code before Artium receives it.
This can prevent unknown-outcome recovery guidance after an interrupted write; inspect the affected resource before retrying.
The accepted limitation is tracked in [awx-axi #75](https://github.com/knowttl/awx-axi/issues/75).

AWX token creation retains newly minted PAT bytes through the existing protected-result channel, with only metadata and a result reference in routine output and audit; token bytes never enter routine logs or journals.
The authenticated download requires the requesting user, current tool access, the same selected credential ID/revision and the token-create operation; it expires after five minutes, is consumed once and uses `Cache-Control: no-store`.
Failed, denied, malformed and uncertain creation return no result reference.
AWX `job stdout --download <name>` is a read that uses the same retrieval scope and lifetime with the stdout-download operation: the runner writes the redacted log to a private managed file, never to a caller-selected path, and routine output carries download metadata and a one-time result reference rather than log contents.
Oversized logs are cut off while streaming with no result; see [result limits and recovery](runbook.md#retention-and-export).
The new PAT does not replace the managed credential.
Managed logout uses explicit `user token-revoke <numeric-token-id>` with the tenant writes switch, preview, confirmation and audit because managed accounts do not retain a verified current PAT ID.
The account remains configured after revocation; deleting an account does not revoke its PAT.

[Azure DevOps pipeline artifact downloads](commands.md#azure-devops-pipeline-artifacts) are reads that use the same retrieval scope and lifetime with the `artifact-download` operation.
The artifact name selects a ZIP in the managed organization and selected project and is returned as a label.
The runner stages the unextracted ZIP in a private managed file and refuses `--out` and `--force`.
Artium fetches only the direct artifact response, refuses redirects and withholds signed URLs from artifact listings even with `--full`.
If the upstream client returns bytes without a ZIP signature, Artium fails with `RESPONSE_INVALID`.
The upstream stream is bounded by the [protected result size limit](runbook.md#retention-and-export), which is lower than the upstream 100 MiB cap.
Routine output carries the run, name, byte count and SHA-256 with a one-time result reference.
The protected-result audit event records metadata including the operation, byte count and SHA-256 without recording artifact bytes.

Tenable `asset investigate --query <text>` pivots to findings only after a complete, unique asset lookup.
Export status `--wait` reads an existing job; export start `--wait` retains every creation gate and never creates a replacement while polling.
An incomplete wait or failed status read preserves known job evidence; resume with its exact ID rather than creating another export.
See the [reviewed Tenable inventory](../tools/inventories/tenable-axi.json) for supported export commands and shared wait budgets.

Hybrid Analysis `home` reads key level, quota and recent public reports; `home --offline` suppresses upstream calls, but Artium still loads managed credentials.
`report batch` reads known report IDs with per-item errors and explicit incompleteness; bare hashes are refused.
`report wait` and `quick-scan wait` require a bounded `--timeout` and only read existing results, never resubmitting a sample or URL.
Partial batches and incomplete waits exit 1; waits retain the last validated result when available.
The [reviewed Hybrid Analysis inventory](../tools/inventories/hybrid-axi.json) owns batch and wait limits.

There is no universal Artium confirmation flag.
Use authenticated tool help and the [write-access runbook](runbook.md#roles-credentials-and-health) for operation-specific gates.
After an unknown write outcome, inspect state using returned guidance before retrying.

## Initial read permissions

| Initial read | Required upstream permission |
| --- | --- |
| Falcon detections | `Alerts:read` |
| Vectra credential test | Health reads plus permissions for intended data |
| Azure subscription list | Application access to intended subscriptions; data-plane roles separately |
| Graph first-user read | Application `User.Read.All` with administrator consent |
| LDAP | Bind identity with directory read access |
| Azure DevOps project list | Identity permitted to view the organization/project |
| AWX job list | Token identity with job read access |
| Tenable One tag category list | See [Tenable One credential permissions](tool-credentials.md#tenable-one). |
| Hybrid Analysis quota | A valid API key; resource permissions vary by key level. See [Hybrid Analysis setup](tool-credentials.md#hybrid-analysis). |
| Check Point doctor | Regional authentication and one bounded email search. See [Check Point setup and commissioning](tool-credentials.md#check-point-email-security). |

See [tool credentials](tool-credentials.md) for dedicated identities, permissions and safe credential entry.
## Storage and execution boundaries

Artium stores shared service credentials encrypted with AES-256-GCM and never returns saved secrets to clients.
The data volume also holds the plaintext master key beside SQLite: protect the entire volume and keep offline escrow separate.
Linux client sessions use a mode-0700 directory and mode-0600 file under `${XDG_CONFIG_HOME:-~/.config}/artium-axi`.
Access tokens last one hour, with 12-hour local or 8-hour SSO CLI families; password changes revoke sessions.

Requests, bounded tool input and uploads travel to the server; enabled tools contact their upstream services using server-held identities.
See [SSH reads](#ssh-reads) for host-specific identity and access requirements.
Audit excludes injected credentials, request bodies, stdin, uploaded contents and output streams; see [upload audit metadata](admin-guide.md#audit-screen-and-api) for retained file metadata.
Technitium authenticated reads store only the package's redacted projection for JSON reads; native text, CSV and ZIP downloads keep their bytes in private per-call files and bounded process memory.
Native write response bytes use that private file and memory custody, including issued tokens and settings secrets; public output contains native protocol metadata and an expiring result reference.
Their one-time result references require the same user, operation and current credential revision, with current access checked again at retrieval.
Only the result identifier, operation, byte count and SHA-256 enter the result audit event; confidential bytes never enter logs or audit.
See [result retention and limits](runbook.md#retention-and-export).
Failed-run diagnostics use separate administrator-only storage; see [diagnostic storage and retention](runbook.md#scripted-administrator-sessions) for limits, exclusions and backup handling.
The runner scans known secret encodings and discards output on a match; unknown upstream-minted tokens cannot be identified by exact-value scanning.
Its restricted environment, private directories and process limits are not a complete sandbox; descendants starting a new session can escape process-group termination.
