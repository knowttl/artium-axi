# Administrator guide

Contents:

- [Set up a host](#set-up-a-host)
- [Deploy a server with your agent](#deploy-a-server-with-your-agent)
- [Browser administration](#browser-administration)
- [Key Vaults](#key-vaults)
- [Sign-in settings](#sign-in-settings)
- [Access migration](#access-migration)
- [Access change previews](#access-change-previews)
- [Audit screen and API](#audit-screen-and-api)
- [Server settings and custody](#server-settings-and-custody)
- [Security and acceptance boundaries](#security-and-acceptance-boundaries)

Deploy and administer the managed tools server.
For daily client use, see the [README](../README.md); for recovery and upgrades, see the [runbook](runbook.md).

### Set up a host

Give the setup agent the Linux host access, intended HTTPS hostname, DNS and certificate provisioning method, private CA bundle if applicable, and the protected data and backup locations.
Also supply the first administrator's username and temporary password through protected input, a master-key custody decision, and credentials for each tool you want enabled from [Tool credentials](tool-credentials.md).
Upstream accounts are shared server-side service identities; users sign in with their own [artium accounts](admin-guide.md#sign-in-settings).

1. **Prepare the host.**
   Install Git and Docker with Compose and reserve HTTPS port 443 for the reverse proxy.
   The image supplies Node, Python and the pinned tools; see [Build from source](../CONTRIBUTING.md#build-from-source) for the source toolchain.
   Allow package and image downloads during the build and runtime access to the enabled tools' upstream APIs and identity endpoints.
   See [runbook prerequisites](runbook.md#scope-and-prerequisites) for the runtime limits, writable data directory and UID 10001 ownership, including rootless UID mapping.

2. **Obtain the source and build the image.**
   Run from the checkout root:

   ```sh
   git clone https://github.com/knowttl/artium-axi.git
   cd artium-axi
   docker compose -f compose.example.yaml build
   ```

   Record the resulting immutable image identity for backups and rollback as described in the [runbook](runbook.md#backup-restore-and-upgrade-rollback).

3. **Prepare the master key and bootstrap administrator before starting.**
   Create a protected `private` directory, generate the key with `openssl rand -out private/artium_master_key 32` under `umask 077`, and escrow an offline copy separately from database backups.
   Place the temporary administrator password at `private/artium_bootstrap_password` through protected input, with no added newline.
   Never send either secret through chat or command arguments.
   Use the [password rules](admin-guide.md#security-and-acceptance-boundaries) and [key custody guidance](runbook.md#backup-restore-and-upgrade-rollback).
   Follow the [secret ownership instructions](runbook.md#scope-and-prerequisites) so both files are readable by container UID 10001 and protected from other users.
   In [compose.example.yaml](../compose.example.yaml), uncomment both first-start environment settings and both bootstrap-password secret entries, replacing `synthetic-admin` with your chosen username.
   The master key alone cannot bootstrap a new store.
   See [first-administrator setup](runbook.md#first-administrator-and-offline-recovery) for the empty-store requirement and startup refusals.

4. **Configure HTTPS.**
   Follow the [runbook proxy example](runbook.md#proxy-and-certificate-trust), including its static proxy IP, matching `ARTIUM_AXI_TRUSTED_PROXIES`, TLS mounts and forwarding-header replacement.
   Save your Compose override as `compose.proxy.yaml` and provision its nginx configuration and certificates before starting.
   Keep the HTTP listener inaccessible to clients and select an unused proxy subnet.

5. **Start and check the server.**
   With that override prepared, run:

   ```sh
   docker compose -f compose.example.yaml -f compose.proxy.yaml config --quiet
   docker compose -f compose.example.yaml -f compose.proxy.yaml up -d
   docker compose -f compose.example.yaml -f compose.proxy.yaml ps
   ```

   Require a healthy Artium service, then set `ARTIUM_AXI_URL` to the trusted HTTPS origin and run the [HTTPS liveness and readiness checks](runbook.md#roles-credentials-and-health).
   Both checks must return `status: ok`; they check the local server, not upstream credentials.
   If startup fails, inspect service logs and resolve the reported configuration or store error before continuing.

6. **Complete the first login.**
   Open `https://<your-artium-host>/login`, enter the bootstrap account, change its temporary password at `/password`, and sign in again.
   Remove the first-start environment settings and bootstrap-password secret entries from Compose after the administrator is created, remove the bootstrap-password file from its provisioning location, and recreate the service with the same `up -d` command.
   Keep the master-key file and persistent data volume for subsequent starts.
   Startup also saves the key beside the database, so protect the entire data volume as explained in [server custody](admin-guide.md#server-settings-and-custody).

7. **Configure tools and user access.**
   Follow [Tool credentials](tool-credentials.md) to save and test each credential, then follow the [activation requirements](admin-guide.md#browser-administration) before enabling the tool at `/admin/tools`.
   Create a role at `/admin/roles`, configure its access, create local users at `/admin/users`, and assign that role to them as described under [Browser administration](#browser-administration).
   Assign a tool role to your administrator too if that account will run CLI calls; administrator capability alone grants no tool access.
   Finish with [Download and first call](client-reference.md#verified-client) and [Skill installation](../README.md#use-with-your-agent) on each agent host.

Recovery, rotation, backups, retention and upgrades remain in the [operations runbook](runbook.md).

### Deploy a server with your agent

Give this prompt to the agent helping you administer the server:

> Deploy artium-axi on my Linux host.
> Check Docker/Compose, host capacity, ports, DNS and the HTTPS/TLS plan first.
> Use the repository's Compose file to build the server, or a published image only after verifying its release digest and provenance as described in the runbook.
> Generate an exactly 32-byte random master key into a protected file, make it readable by container UID 10001, and keep an offline escrow copy separate from database backups.
> Create the first administrator through the documented first-start password-file bootstrap, change its temporary password and remove bootstrap inputs.
> Configure tool credentials through the administrator UI, test each credential, enable the intended tools and grant roles.
> Run liveness, readiness and a permitted read for each enabled tool; report results and remaining limits without secrets.
> Never ask me to paste passwords, tokens or keys into chat or command arguments.
> Use hidden prompts, protected stdin or files with safe permissions for secrets.
> Follow docs/admin-guide.md, docs/tool-credentials.md and docs/runbook.md for the exact steps.

For manual deployment, follow the [administrator guide](admin-guide.md#set-up-a-host).

### Browser administration

Open `/login` through the trusted HTTPS proxy.
Temporary passwords open `/password` and require a new login after changing them.
Administrators land on the Overview at `/admin`; ordinary users land on `/account` for tool access, CLI setup and session management.
Administration pages share a left sidebar grouped into Access, Tools and Security; your account and sign-out are in the menu at its foot, and each page's help opens from **Learn** in the top bar.

| Screen | Purpose |
| --- | --- |
| `/admin` | Overview: enabled tools, health, people with access and write state; items that need attention, each with the action that fixes it; the setup checklist; enabled tools and recent administration changes. Older `/admin?…` users-list links redirect to `/admin/users`. |
| `/admin/users` | People: search and filter by sign-in, status or role; add local users from the Add user sheet (`?sheet=add-user` opens it without JavaScript; submission requires JavaScript). |
| `/admin/users/:id` | Person detail: edit profile and role assignments, review effective access and sessions, and check whether the person can make a call. The **…** menu resets local passwords, signs out everywhere and sets break-glass designation. Unlock appears while locked. Disable and archive are in the danger zone. |
| `/admin/invitations` | Prepare and resend SSO invitations from sheets (`?sheet=new-invitation` opens creation without JavaScript; submission requires JavaScript); revoke from the table; a banner explains when no enabled provider can accept claims; see [Sign-in settings](admin-guide.md#sign-in-settings). |
| `/account` | Review your roles and tools, set up the CLI, manage temporary access tokens and sessions, and change your local-account password. |
| `/admin/tools` | Review installed tools in a table with instance count, state, enablement, write state, the roles that reach each tool under the deciding access model and last checked time. Filter by name or show All, Enabled or Needs attention. The server-wide trusted CA bundle appears as a read-only card at the bottom. |
| `/admin/tools/:tool` | Header with state, write badges and an **Enabled** switch, a setup strip and the same tabs on every tool: Instances, Access, Safety limits and Advanced. Instances manages each named connection. For SSH the tab is Hosts (see [SSH setup](tool-credentials.md#ssh)). In a paused trial the roles column counts by the old model, with what the roles give beside it. Access is a read-only grid of roles by instances with a fixed role column on wide layouts, showing what the role model gives after locks and limits, with a link to each role and a Check a call shortcut that asks which of the role's people to check. Beyond six instances it becomes a list per role of the instances that role reaches. Access is edited on the role page once the trial starts. In a paused trial the grid shows the role model and each person’s page shows what is enforced. In shadow, Access keeps the old role scopes and per-person grants with an After the move preview. Safety limits (`?tab=limits`) holds write permissions, Raw API and the tool-wide session or operation lists. The old `?tab=writes` and `?tab=raw-api` addresses open Safety limits. |
| `/admin/tools/:tool/instances/:name` | Instance detail: header with status, writes, **Test connection** and an **Enabled** switch for this instance, a setup strip, the Connection editor, Trusted certificates and a danger zone that deletes the instance after its name is typed. |
| `/admin/ssh` | Redirects to the SSH tool page, `/admin/tools/ssh-axi`, where hosts, host-key trust and accounts are managed. See [SSH setup](tool-credentials.md#ssh). |
| `/admin/ssh/credentials` | Save, replace or delete dedicated encrypted SSH credentials; stored secrets are never shown. See [SSH setup](tool-credentials.md#ssh). |
| `/admin/ssh/audit` | Retained SSH executions with escaped output samples, recent connection events and denials, and a metadata-only export of the page. |
| `/admin/credentials` | Redirect to the merged tools index. |
| `/admin/roles` | List roles with their tools, member and SSO rule counts, search them by name, and create a role. |
| `/admin/roles/:id` | Configure access, review members and rename or delete a role. See the role editor guidance below. |
| `/admin/access-migration` | Review and move between access models. See [Access migration](#access-migration). |
| `/admin/audit` | Filter, page through and export authentication, administration and tool-call records, and open one in a detail panel. |
| `/admin/tokens` | Enable or disable token creation, set the lifetime cap and SSO sign-in window, review temporary access tokens, and revoke individual tokens or all tokens; see [delegated sessions](safety.md#delegated-sessions). |
| `/admin/settings/sign-in` | Review the sign-in mode, break-glass readiness and pending invitations, and add providers; see [Sign-in settings](admin-guide.md#sign-in-settings). |
| `/admin/settings/sign-in/:id` | Provider Setup checklist, Credential, Role rules and Settings tabs, and the Enable sign-in control. |
| `/admin/settings/sign-in/:id/matches/:ruleId` | Who matches a role rule, from saved sign-in claims. |
| `/device` | Approve or deny a CLI sign-in or identity confirmation code. |
| `/admin/secret-intake` | Enter the secrets an administrator's CLI requested with `--browser-secret-intake`; see [Browser secret intake](#browser-secret-intake). |

People, Roles, Tools, Audit and the role Access and People tabs use a shared filter row.
Select **Apply** to submit filters before scripts load.
Once interactive, dropdown changes apply automatically and the role Access tab filters its rows as you type.
For Audit's **Custom** range, use **Apply** to submit the UTC date fields.
On Tools, press Enter in **Filter tools** to search within the current **Show** view.
Interactive filter submissions omit empty fields from the URL.

Tool State reflects cached instance health even while the tool is disabled; Enabled is shown separately, with its switch on the tool detail page.
See the [health aggregation rules](runbook.md#backup-restore-and-upgrade-rollback).
The Needs attention filter includes Failing and Needs credential states.
SSH uses the **Changes allowed** tool badge, with each host’s command lock shown separately.

For users granted Hybrid Analysis, Check Point, Microsoft Graph or BeyondTrust, `/account` also shows artifact warnings, CLI save guidance for [Hybrid Analysis archives](client-reference.md#hybrid-analysis-archive-saving), [Check Point emails and attachments](client-reference.md#check-point-email-and-attachment-saving), [Microsoft Graph mail](client-reference.md#microsoft-graph-mail-saving) and [BeyondTrust endpoint content](client-reference.md#beyondtrust-pm-cloud), and metadata for their latest 20 transfers, including delivery and client-save receipts.
The browser receives no artifact bytes and never saves, renders, opens or executes an artifact.
See the [capability boundary](safety.md) for current availability.

Administrator capability is separate from tool grants.
Role changes apply on the next call, including calls using existing tokens.
Choose **New role**, enter a name and select **Create role** to open the new role's detail page and choose its tools.
The roles list marks disabled tools with a grey dot.
While in shadow, use the tool grant checkboxes and **Rename role** on the original role detail page.
Select **After the move** to see the new read-only role editor.
In shadow, user detail combines grants from every assigned role and links each tool to its granting roles.
In shadow, user detail and role membership pages distinguish **Direct** assignments made by an administrator from rule grants, labelled **SSO rule**.
Saving a user's roles replaces direct assignments and preserves grants originating from SSO rules.
The identity schema supports SSO users, providers, rules and invitations; see [Sign-in settings](admin-guide.md#sign-in-settings) for the available provider editor and current SSO limits.
SSO accounts cannot be given a local password.
Enter temporary passwords manually in Add user and Reset password; the fields keep them masked.
In shadow, disabled and archived users remain listed as role members and must have that role removed before it can be deleted.
Archived user detail is read-only and displays retained roles, grant provenance and change history.
In shadow the API allows retained direct assignments to be removed without restoring sign-in and refuses new direct assignments, including reassigning a removed direct grant.
See [Sign-in settings](admin-guide.md#sign-in-settings) for removing rule-origin grants.
Remove or retarget a role's SSO rules in **Sign-in & SSO** before deleting the role.
In shadow any invitation referencing the role prevents deletion, including expired, revoked or claimed invitations.
Once the trial starts, move all unarchived members off the role and revoke any invitations that reference it and can still be claimed or resent (including expired invitations).
Deletion then removes retained archived memberships and preserves claimed or revoked invitation role names as text.
Deletion removes the role's access settings and records an audit event.

Once the trial starts, each person has at most one role, and access changes are made from the new role editor even when the trial is paused.
On the role's **Access** tab, set a tool's instances together or choose **No access**, **Read only** or **Read/write** for each instance.
Use **Instances added later** to set the level copied to newly added instances.
SSH hosts have **No access** or **Read/write**, with a separate sudo selection when the host has a sudo account, and each new host must be granted explicitly.
Read/write remains subject to instance locks, tool enablement and, while the tool's **Restrict commands** setting applies, Safety limits.
Choose **Review and save** in the save bar to review who gains or loses access before saving the role.
Leaving with unsaved changes prompts you to discard them or keep editing.
On **People**, search or page through members, select **Add people** to move people from their existing roles after seeing their gains and losses, or remove a member.
On **History**, review saved access versions, who saved them and what changed.
**Restore this version** loads the previous access as a draft for review and saving.
For SSO role mapping restrictions, see [Sign-in settings](#sign-in-settings).

Once the trial starts, use **Change role** (or **Assign a role**) on a person's detail page to choose a role and preview changes in access.
The effective-access table shows the person's usable levels and reasons, and offers the option to show denied targets.
In shadow the table previews the new model.
During a paused trial it shows the old model's answers alongside the role's access where they differ.
Use **Check a call** to query the current authorization decision for a tool instance or SSH host, including a kind of call, an exact command or a raw request where applicable.
See [Check a call](#check-a-call) for the meaning of the answers.
Account also shows the current user's effective access and, after shadow, their role.
User search matches literal text anywhere in a username or display name, ignoring case.
The People and role members tables show matching totals; pagination retains the current filters.
See the [shared API contracts](../src/shared/api.ts) for user filters, detail responses, role membership pagination and role deletion inputs.
The last enabled administrator cannot be disabled, demoted or archived.
Profile, role and archive changes use revision checks; reload stale forms rather than overwriting newer changes.
Session revocation and administration changes commit with their audit records.
After 15 minutes without identity confirmation, administration mutations require reauthentication.
See [credential certificate trust](runbook.md#trusting-one-tool-from-the-administration-ui) for the administration UI's inspection, trust modes, rotation and network-path warning.
Administration screens share a sidebar; ordinary users get a top bar only.
Signed-in dashboard screens have an account menu showing identity and sign-in source, with links to your account and sign-out.
Signed-in authentication cards instead show your identity and a sign-out control below the card.
The administration and Account top bars show "Changes unlocked" with the minutes left, or "Changes locked".
The status refreshes every 30 seconds while the page is active and updates after successful confirmation.
At 767px and narrower, open the header's **Navigation** or **Menu** disclosure to find that status and the System, Light and Dark theme switch.
When confirmation expires, the form opens an identity confirmation dialog and resumes the pending action after successful confirmation.
For a local account, enter your password and select **Confirm and continue**.
If the password is rejected, you can retry in the dialog.
For SSO, select **Confirm and continue** to open the popup, then select **Confirm with your provider** to start a fresh sign-in.
For Entra, configure `auth_time` as an optional ID-token claim in the application registration, following [Microsoft's optional-claims instructions](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims).
Confirmation is refused if that claim is absent or stale.
After signing in with the same identity, select **Continue to Artium** on the **One more step** screen to resume the pending action in the original window.
Keep the original window open while you confirm.
Your draft, including credential fields in the original form, stays in that window.
Allow popups for artium if the browser blocks the confirmation window.
If you close the popup before confirmation completes, use **Confirm and continue** to try again.
Select **Cancel** or press Escape to keep the original draft without submitting the change.
Cancelling clears any password entered in the confirmation dialog.
SSO sign-out optionally also visits the provider's discovered end-session endpoint, when supported.
Select **Also sign out of your identity provider** in the account menu or below a signed-in authentication card to request it; the checkbox starts unchecked.
After signing out of artium, choose **Continue to provider sign-out** to finish that optional step.
The artium session is revoked first; if provider sign-out cannot be started, the page explains that the provider session may still be active.
Register the artium `/login` URL as an allowed post-logout return URI in the provider before using that option.
Confirmation dialogs are titled with the action and explain its consequence before the change; removing an SSO role rule also requires typing its claim value.
Outside shadow, a change that can alter access, such as adding or disabling a person, turning an instance or tool on or off, or saving Safety limits, first asks the server for its preview.
The confirmation then lists the people affected and what each of them gains or loses, or says that nobody's access changes, and Confirm stays unavailable until the preview has loaded.
If the people or access it affects change before you confirm, nothing is saved and the same dialog shows the new effect to confirm again.
While the trial is paused, the preview is labelled as what the role gives.
For scripted administration, see [Access change previews](#access-change-previews).
While the page is loading or when JavaScript is disabled, session and token revocations and user unlock use a server confirmation page.
Adding an SSO role rule has that fallback in shadow.
Outside shadow, access-changing forms that fetch their preview require JavaScript.
After a successful server-confirmed action, the browser returns to Account or Administration; revoking the current session signs you out.
Other React administration forms keep their fields and submit buttons disabled until the forms become interactive.
If you see **Page script required**, the server made no change.
With JavaScript enabled, reload the page, wait for it to finish loading and submit again.
The server checks each typed name against the target and binds the confirmation to that name.
A confirmation older than 30 minutes is refused; for a scripted request, if it still matches the session, method, path and target and the typed name is correct, the page replaces it once and resends the same request without reloading or losing the draft.
Other scripted confirmation failures do not receive a replacement; reload the page and try again.
Archiving a person requires typing their exact username before the **Archive** confirmation button becomes available.
Role creation and rename save without an additional action confirmation dialog.
In shadow, saving tool grants requires confirmation.
Deleting an eligible role requires typing its exact name.
The role's deletion control is disabled while blockers remain and lists their counts.
Successful changes show a short confirmation, and a change that another administrator made first shows **Reload latest**.
Recent identity confirmation still applies to these actions; each screen also has expandable help.
Timestamps initially display as ISO values, then use the browser's locale and time zone with a medium date and short time once the page hydrates.
Hover over a timestamp to see its original UTC value.

User detail and Account list active browser sessions and CLI token families.
Revoke ends one whole family, including its access and refresh tokens; Sign out everywhere ends all sessions while allowing a new sign-in.
Revoking your current browser session signs you out immediately.
Account session management requires a normal browser sign-in and CSRF protection, without administrator capability or the [recent confirmation required for administration](admin-guide.md#browser-administration).

Temporary access tokens are managed separately on Account.
When creation is enabled, select tool-wide access, exact commands, or both.
Choose read-only or writable access, a date or duration within the administrator's lifetime cap, and whether the token can be reused.
API, raw, native and passthrough commands selected in the browser receive read grants.
The Account and Admin token tables mark stored API write selections as **API write grant**.
See [delegated token commands](client-reference.md#delegated-tokens) to create an API write grant.
For each shared-credential tool, choose instances for all its selections or leave them unselected to allow every instance you can use; see [delegated sessions](safety.md#delegated-sessions) for overlapping grants and the SSH boundary.
Creation requires recent identity confirmation.
Copy the token from the **Copy your token now** dialog before selecting **Done**, pressing Escape or leaving the page, since Account displays the value only once.
Account lists your tokens and lets you revoke them; administrators can review everyone's tokens and revoke individual tokens or all tokens on `/admin/tokens`.
Revoking a token also ends its exchanged sessions.
Set the SSO sign-in window on `/admin/tokens`; Account and the administrator token list show when tokens are paused awaiting the creator's SSO sign-in.
See [delegated sessions](safety.md#delegated-sessions) for the SSO pause and recovery rules and scope boundaries.

Users with temporary passwords must change them first.
Archiving disables sign-in, revokes all sessions and hides the user from the users table while retaining identity, role membership and audit history.
Archived users cannot be enabled through the UI or API; use Disable for temporary loss of access.

Each tool holds named instances.
An instance is one credential with a permanent name, a description that agents read, an enabled switch and a read-only setting.
The **Instances** tab (`?tab=instances`, the default) lists them with description or endpoint, status, lock and roles with access.
Use **Test** where available, **Edit**, or the **…** menu to lock, unlock, disable, enable or delete.
**Add instance** opens a sheet with the name, description, the roles that get the new instance and at what level, and a **Connection details** disclosure containing the credential editor, except for AWX as described below.
The name is 1 to 32 lowercase letters, digits and hyphens, never starts with a hyphen, never changes and is what agents type after `--instance`.
New instances start enabled and read-only.
Instance-selecting calls that omit `--instance` fail with `INSTANCE_REQUIRED` when more than one enabled, configured instance is granted to the caller; handle-based commands use their existing handle instead, as described in the [command reference](commands.md).
For AWX, save the controller address in the sheet, then open the instance to inspect its certificate, save credentials and edit its description.
**Edit** changes the description and the read-only setting.
The instance's **Read-only** setting blocks writes, including passthrough writes.
See [Raw API access](safety.md#raw-api-access) for the additional requirements for raw calls.
Open an instance to change its connection, test it, inspect and trust its certificates, enable or disable it, or delete it.
Certificate trust is per instance because it belongs to the instance's credential.
Deleting needs the instance name typed and removes its credential, certificate trust and health; audit history is kept.
The tools list shows each tool's instance count, and a note such as "1 of 3 failing" under the state when only some instances fail.
SSH hosts appear as instances in these listings and are managed on the Hosts tab of the SSH tool page. SSH has no instance detail page.

Shared-credential editors pre-fill non-secret values and never return stored secrets.
For SSH, follow [dedicated host setup](tool-credentials.md#ssh) instead of the editor and connection-test flow below.
Field labels use schema titles when available, then plain labels for known fields, falling back to the property name; help uses schema descriptions before tool-specific fallback guidance and displays any declared schema default.
Vectra and Graph use schema-generated fields and validation from their published [AXI credential standard](credential-standard.md) profile schemas.
Enter secret values themselves, not SecretRefs; leave unused fields blank and enter object fields as advanced JSON and string lists one value per line.
TLS trust uses structured fields instead of JSON.
**Connect via IP address** is available for UniFi, and **Certificate name to verify** is available for Technitium and Kubernetes; other tools explain that these overrides are unsupported.
See the [certificate trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui) for Kubernetes managed name requirements.
Saved certificates and SHA-256 fingerprints are read-only, and editing other fields retains trust for the same endpoint.
Paste PEM contents, not a server file path, or upload a PEM file in the certificate entry disclosure to enter or replace credential trust; UniFi requires the certificate and fingerprint together.
Remove optional credential trust with its removal control and save; Kubernetes requires a CA and permits replacement only.
For endpoint trust, shared field setup, inspection and certificate name changes, see the [certificate trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui).
Certificate verification and identity confirmation remain required.
Profile-backed credential saves normalize safe differences only when the schema rejects the original value; already valid values, including secrets, remain byte for byte unchanged.
Rejected strings can have surrounding whitespace removed, including nested object and list values; secret interior whitespace is preserved.
For Vectra, `origin` accepts surrounding whitespace, a trailing slash, uppercase scheme or host and an explicit default port, saving a canonical HTTPS origin.
Paths, queries, fragments, embedded credentials and HTTP origins remain invalid.
Rejected profile input returns `INVALID_INPUT` with field names and failing schema constraints, including string lengths, array bounds, uniqueness and unsupported fields, without echoing submitted values.
When the authentication branch is identifiable, guidance reports its failures and conflicting field names without instructions from other branches; independent errors are reported together.
Ambiguous alternatives receive field-combination guidance.
See [Vectra credential setup](tool-credentials.md#vectra) for private CA input and shared trust.
The form exposes the schema's full requirements, including conditional requirements for the chosen authentication kind.
Azure uses guided source-identity fields because the host brokers resource tokens separately.
Azure and Graph certificate editors accept one PEM file containing one certificate and its matching unencrypted private key and calculate the fingerprint automatically.
See the [hosted contract](credential-standard.md#9-hosted-contract-artium-axi) for profile injection.
Falcon has guided fields; see its [current credential handling](credential-standard.md#per-tool-host-facing-schemas).
Browser saves keep native settings and retain blank stored secrets for the same identity.
In shadow, complete credential replacement keeps saved per-person grants for each supplied policy, ignoring supplied grant maps.
Omitting a policy removes it and its grants.
Instance credential create, replace and save do not change shared tool settings.
Identity changes require new secrets as defined by the [credential-save contract](../src/shared/api.ts) (`adminToolRoutes.save`).
**Test after saving** is on by default in the credential-bearing Add instance sheet and the instance's Connection card.
Clear it to save without testing.
When selected, it runs a harmless credential check after the save and shows the result on the reloaded tool page for Add instance or on the reloaded instance page for the Connection card.
After saving, the page reports applied normalizations and reloads stored non-secret values; secret notices name only the field and change, never the value.
See the [credential-save contract](../src/shared/api.ts) (`adminToolRoutes.save`) for API inputs and complete replacement semantics.
See [credential rotation](runbook.md#roles-credentials-and-health).
The **Safety limits** tab on a tool page starts with the **Restrict commands** switch.
**Read only** and **Read/write** on each role are the recommended way to control what agents can run, and the limits below the switch are an optional extra that narrows them.
With the switch off, the vendor's own permissions decide, and commands that handle credentials stay limited, as [Restrict commands](safety.md#restrict-commands) describes.
The tab then shows only what still applies, under **Limits that still apply**: the commands that handle credentials, the commands that read a stored setting, the commands still refused and the ones whose answer depends on the request.
The write settings stay editable there when the tool has commands that handle credentials or read a stored setting, and the Raw API settings stay editable too.
The limits that no longer decide anything are hidden but kept.
The Tools list, the Overview page and the tool header then say **Restrict commands off** in place of the write state, for a tool the switch changes something for.
Turning the switch off or on asks for confirmation and records an `admin-change` audit event.
The confirmation previews whose access changes, the commands that become allowed or refused, the ones whose answer depends on the request, and the ones that keep their answer while a setting they need changes.
For reads it names the roles that hold Read only or Read/write, and for writes the roles that hold Read/write, each with how many active people they reach.
In shadow and in a paused trial the switch has no effect yet, and the tab says why.
Kubernetes has no switch, because it keeps its limits, and neither has a tool the setting changes nothing for, such as LDAP.
With the switch off, a command that only sets a password or key, such as creating a user with a password, is allowed for Read/write and follows the vendor's permissions.
A tool whose commands can return or show a secret also has a **Show secrets** switch, as [Show secrets](safety.md#show-secrets) describes.
It opens those commands only while Restrict commands is off, and the tab says so next to it while Restrict commands is on.
The tab names the commands it opens and says whether the installed tool version can show the values it otherwise hides.
Turning it on or off asks for confirmation, previews the commands that open and the roles that hold them, and records an `admin-change` audit event.
The Advanced settings editor refuses `showSecrets`, and every other settings save keeps it.
Use the limits on the tab to change writes without replacing other native settings.
Write permissions governed by **Allow writes** default to off.
Fixed read-only tools show the reason in place of the setting.
See the [Falcon capability boundary](safety.md#azure-falcon-and-vectra-reads) for writes outside this setting.
Review the current grant, actions enabled by the setting and actions that always stay blocked.
For AWX named writes, use **Allow writes**, **Allow destructive deletes** and **Allow security administration**, each off by default; raw `api` writes need none of them and follow [Raw API access](safety.md#raw-api-access). Review the [AWX write boundary](safety.md#write-gates-by-tool) for its scope, preview requirements, legacy settings and operations awaiting support.
For tools with an operations allow-list, select supported operations from the pinned catalogue, grouped by resource with a search box and All, Selected and Deletes filters; turning writes on requires at least one selection, and Save says so next to the operations before any confirmation.
Once the picker is interactive, search and view changes apply live and open matching groups while a filter is active.
If **Apply** is still visible, it reloads the page with the search and view you entered.
In the interactive picker, the **Allowed operations** card and each group have **Select all** and **Clear all** controls that affect only operations matching the current filters, including deletes when shown.
The card-level controls include collapsed groups, and the selection counts update as you go.
See the [UniFi capability boundary](safety.md#network-appliance-reads) for required operation and variant grants.
See the [Falcon capability boundary](safety.md#write-gates-by-tool) for exact lifecycle grants and the independent RTR profile opt-in and command restriction.
For BeyondTrust, the separate **Allow deletes** toggle can be saved while writes are off; see the [delete gates](safety.md#beyondtrust-endpoint-privilege-management) before enabling it.
Check Point name-only event actions use exact `event.action.<name>` entries added through native settings or the write-access API, based on `event show`; no wildcard is accepted.
Check Point email/attachment downloads are separately selected and use [host-owned CLI confirmation](client-reference.md#check-point-email-and-attachment-saving), while mutations retain their native gates.
See the [Vectra supported boundary and native write gates](safety.md) before selecting operations.
Review the Vectra grant warnings: host/account close closes every active detection with no single inverse, assignment resolve is permanent, group deletion orphans triage rule references, syslog/Kafka redirects detection exports, and Match enablement changes cause a reboot.
Tenable `raw write` and the Vectra and Hybrid Analysis API writes follow [Raw API access](safety.md#raw-api-access).
See the [upgrade runbook](runbook.md#backup-restore-and-upgrade-rollback) for retired Tenable write selections.
Choose **Save** in the save bar that appears after a change and confirm it, completing identity confirmation if requested.
See [write-access audit events](#audit-screen-and-api) to review saved changes.
The **Advanced** tab (`?tab=advanced`) shows the saved write settings.
**Replace settings** replaces native settings subject to the per-person grant rules below.
Omitting write settings disables the permissions those settings control.
The editor shows whether the saved settings are a valid JSON object when the page opens and updates the status as you type once the editor is interactive.
The server validates the tool's native settings on save, including when replacing its single credential.
The optional Kubernetes `allowedSessionKinds` and Shodan `allowedOperations` are tool-wide native settings governed by the [native settings schemas](../src/shared/api.ts).
Review these lists on **Safety limits** and edit them on **Advanced**.
The [access migration](#access-migration) review establishes their initial values when the trial starts.
Each save records an `admin-change` audit event; changes to Kubernetes session grants or Shodan scan, stream, write and export grants include a field-level list shown as **Settings changes** in the audit record details; see [the audit screen](#audit-screen-and-api).
In shadow, per-person grants stay per person and can be managed as follows.
On the **Access** tab of Kubernetes and Shodan, each grant policy lists the people granted operations.
Choose **Grant a person** to pick an enabled, unarchived person and the operations to allow, or **Edit** to change one person's operations; clearing every operation removes the person, including disabled or departed people.
Existing grants for disabled or departed people can be partially or fully removed; adding operations requires an enabled, unarchived person.
Existing operations outside the current catalogue remain selected when editing and may be retained or removed; new operations must be in the catalogue.
A save that leaves grants unchanged preserves tool and credential revisions.
A save replaces only that person's grants, keeps ceilings and other settings, and records an `update-tool-user-grants` audit event with the same **Settings changes** list.
Kubernetes session grants need no ceilings.
A Shodan policy must have its ceilings saved in **Advanced** before people can be granted here.
The **Advanced** editor shows policy settings without per-person grants, which are managed on **Access**.
Omitting a policy in **Advanced** turns it off and removes its grants, with the removal recorded in **Settings changes**.
See the runbook's [background health schedule](runbook.md#roles-credentials-and-health) for automatic checks after configuration changes, pending status, recovery retries and concurrency limits.
Use **Test connection** on an instance, or **Test** in its row, for a current fixed read before enabling a configured tool; it asks for no confirmation dialog but still needs recent identity confirmation.
**Test connection** updates the result and any failure details in place.
Choose it again after correcting a connection problem to check the saved connection without losing unsaved edits.
New check times are shown in your browser's locale and time zone.
For failed tests, follow the [credential diagnostic guidance](runbook.md#scripted-administrator-sessions) and the [error reference](errors.md).
Graph tests read at most one user through `entra user list --limit 1`.
For a new installation, follow [Graph credential setup](tool-credentials.md#microsoft-graph), verify the required permissions against your intended operations and obtain maintainer approval before enabling Graph on a running installation.

### Browser secret intake

`artium-axi admin` commands run with `--browser-secret-intake` print a URL and an eight-character code.
Open the URL, sign in as the same administrator who ran the command, confirm your identity if asked, check the operation, target and requesting IP address, and submit the secrets.
The values go directly to the server, are stored by the same routes the other administration pages use, and are never returned to the CLI.
Never enter a secret for a code someone sent you.

An intake lasts five minutes and can be submitted once.
A rejected value keeps the intake open for up to five attempts.
A change to the record after the command ran fails the intake and saves nothing.
Outside shadow, a change that can alter access, such as creating a user or an instance, is previewed first.
When it affects someone, the page lists the people and what changes for them, and nothing is saved until you choose **Confirm and save**.
If what it affects changes before you confirm, nothing is saved and the page shows the new effect to confirm again.
Pending intakes are held in memory, so a server restart discards them and the CLI reports that the intake expired.
Run the command again to start a new one.
Another user who opens the code is refused and audited.
Creating intakes and entering codes are rate limited per IP address, and the server holds at most 50 pending intakes.

### Key Vaults

Artium reads tool secrets from Azure Key Vault only as an app identity: a service principal with a tenant ID, client ID and either a client secret or a certificate.
Managed identity, workload identity, Azure CLI, browser and device code sign-in are not supported.

Grant the service principal the `Key Vault Secrets User` role on each vault, as described in the [Key Vault RBAC guide](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide).
Vault URLs must be `https://<vault>.vault.azure.net`, and the server needs outbound HTTPS to that host and to `login.microsoftonline.com`.

Open **Security > Key Vaults** to add, edit, check and remove vaults, or use the setup command on the server.
`set`, `set-default` and `remove` need the server stopped; `check` and `list` can run while it serves.
Secrets are read from files, never from arguments.

```sh
artium-axi-server key-vault set main --url https://<vault>.vault.azure.net --tenant <tenant-id> --client <client-id> --client-secret-file /run/secrets/client_secret
artium-axi-server key-vault set reports --url https://<vault>.vault.azure.net --tenant <tenant-id> --client <client-id> --certificate-file /run/secrets/identity.pem --certificate-password-file /run/secrets/identity_password
artium-axi-server key-vault check main
artium-axi-server key-vault set-default reports
artium-axi-server key-vault list
artium-axi-server key-vault remove reports
```

The certificate file holds one certificate and its matching RSA private key in PEM form; the password is needed only for an encrypted key.
The first vault becomes the default, and `--default` moves it.
`--cache-seconds` takes 0 to 300 and defaults to 300; 0 disables caching.
Rerunning `set` with the same settings reports `unchanged`, and omitted flags keep their stored values for the same tenant, client and method.

Check authenticates as the app identity and reads a probe secret that does not need to exist.
It reports success or the cause: wrong tenant or client ID, rejected secret or certificate, missing role, blocking firewall or unreachable service.
It confirms vault-level access, so an identity granted only on individual secrets reports denied access.

Client secrets and private keys are encrypted with the master key like other credentials, so [backup, restore](runbook.md#backup-restore-and-upgrade-rollback) and [key rotation](runbook.md#offline-master-key-rotation) cover them.
Point tool secrets at a vault with [Key Vault secret references](tool-credentials.md#azure-key-vault-secret-references).

The same operations are available to scripts as `GET` and `PUT /v1/admin/key-vaults`, `DELETE /v1/admin/key-vaults/:name` and `POST /v1/admin/key-vaults/:name/check`, using a [scripted administrator session](runbook.md#scripted-administrator-sessions).

### Sign-in settings

Open **Sign-in & SSO** at `/admin/settings/sign-in` and choose **Add provider**.
Once the chooser is enabled, pick **Microsoft Entra ID** and select **Continue** to add a single-tenant provider using its name and directory tenant UUID.
Open the provider's **Credential** tab to save its application client UUID and credential.
Certificate authentication is preferred: paste or upload one PEM containing the certificate and matching unencrypted private key; Artium calculates the SHA-256 fingerprint.
The application's public certificate registration is an owner setup step; saving here does not contact the provider.
A client secret is also accepted, with an in-page warning recommending certificates.

For another OpenID Connect provider, choose **Add provider**, pick **OpenID Connect** and enter its name and exact HTTPS issuer URL.
Discovery reads the issuer's OpenID configuration over verified TLS and rejects redirects and mismatched issuers.
Register the provider page's exact callback URI in a confidential web application, then save its client ID and RSA certificate (`private_key_jwt`) or client secret (`client_secret_post` or `client_secret_basic`, selected from discovery with POST preferred).
If discovery omits the supported client-authentication methods, secret authentication defaults to Basic.
The provider must support authorization code with PKCE S256, RS256 ID tokens and scopes `openid profile`.
Configure `preferred_username` for invitation claims and `auth_time` for fresh browser confirmation and CLI approval; generic confirmation requests use `prompt=login` and `max_age=0`.
Generic identities bind to exact issuer and `sub`; Entra continues to bind to `tid` + `oid`.
Multiple enabled providers appear on both the sign-in page and CLI approval page, each with its own callback and state binding.
Assign generic-provider users roles for tool access.
In shadow, you can also configure claim rules.
Generic rules accept any exact top-level claim name, such as `groups` or `custom.claim`, and match a string or a string in an array against the case-sensitive rule value.
Dots are literal claim-name characters, not nested paths; numbers, booleans and objects do not match.

Provider credentials use the encrypted store; their secrets are never returned in pages, API metadata or audit records.
Non-secret fields are pre-filled; leave secrets blank to keep them for the same tenant, client and authentication method.
Changing client or authentication requires a new secret; changing the provider tenant or issuer removes the old credential.
Settings and credential saves require administrator capability and the [confirmation described under browser administration](admin-guide.md#browser-administration), check revisions, and are audited.
The [provider and role-rule API contracts](../src/shared/api.ts) own the request and response fields.

Providers start disabled.
The provider's **Setup** tab is a checklist that ticks the steps Artium can verify (issuer or tenant saved, credential saved, break-glass administrator ready, enabled), with copy buttons for redirect and post-logout URIs.
**Enable sign-in** in the provider header is an audited activation control requiring recent authentication; until setup is ready it stays disabled and the Setup tab lists what is missing.
Activation requires a locally valid matching credential and an enabled, unlocked, unarchived break-glass local administrator with a permanent password.
Test that emergency account in a separate browser before enabling SSO, then test an invitation claim and provider sign-in while keeping break-glass access open.
Local checks cannot prove provider credential acceptance or access-policy configuration.
Saving provider settings or credentials disables that provider; review and enable it again afterwards.
Disabling all providers restores ordinary local password sign-in; existing artium sessions remain active.
Local sign-in continues to work while all providers are disabled.
On a local administrator's user detail page, use **Make break-glass admin…** to prepare emergency password access.
Designation requires recent identity confirmation, checks the user revision and is audited.
The users table and signed-in account menu identify designated accounts.
Removing designation revokes that account's browser and CLI sessions; demotion also clears designation, and claiming an SSO link removes it.
When any SSO provider is enabled, only designated local administrators may use password sign-in, password confirmation or password changes, through either browser or bearer routes.
Fresh installations designate no accounts automatically and keep providers disabled.
In shadow, use an Entra provider's **Role rules** tab to add, edit or remove role rules mapping an exact, case-sensitive Entra `roles` claim value to an artium role.
Generic providers offer the same rule editor with a claim-name field.
Each rule's match-count link opens the enabled, unarchived users whose last successful sign-in claims match that provider, issuer, claim name and value.
Counts refresh on page reload and include matches for new rules before the next role sync.
These saved claims are not a live directory query; users without recorded sign-in claims are unknown.
The target role supplies tool access; rules never grant administrator capability.
Create roles and grant their tools on **Roles** first.
Every rule change requires the [confirmation described under browser administration](admin-guide.md#browser-administration) and is audited atomically; stale edits require reloading the page.
In shadow, at each SSO sign-in, matching rules add role grants and unmatched rules remove their grants for that provider.
Direct grants and other-provider grants stay unchanged.
User details identify the provider rule that supplied each rule grant; see [browser administration](#browser-administration) for grant labels and assignment behavior.
Deleting a rule or changing its provider, claim name, claim value or target role immediately removes that rule's grants, including those retained by archived users.
In the role model, the change removes roles set by that rule.
SSO role mapping is deferred in the new access model.
While `access_model` is `shadow`, role rules and invitation roles work as described above.
In `trial`, `trial-paused` and `final`, neither SSO sign-in nor claiming an invitation grants a role or adds tool access.
A previously assigned role is preserved.
Assign a role on the person page to grant a new person access.
The **Sign-in & SSO** list, each provider page including its **Role rules** tab, each rule's matches page and the **New invitation** sheet show the notice "Role mapping is not yet supported in the new access model" in those states.
Choose **New invitation** on Invitations, or **Invite with SSO** on People, to prepare an invitation with an Entra ID or OpenID Connect provider, display name, exact expected `preferred_username` (the Entra ID sign-in name or the OpenID Connect username), and an expiry of 1 to 30 days (default 7).
Direct role selections grant access only in shadow.
To prepare a link for an existing enabled local account, open that user's detail page and choose **Link to SSO**.
Preparing a link preserves the account, password, sessions and grants; nothing changes until claim.
Creating an invitation, resending one or preparing a link for an existing account displays the new bearer link once.
Use **Copy** or copy the field manually, then send the link securely yourself.
Choose **Done** or press **Escape** to close the dialog and reload the same page with the updated invitation details.
Artium does not send email and stores only the link token's hash.
Invitations display their status and recorded expiry, including after claim or revocation.
Resend replaces the old link and starts a new expiry period, including for expired invitations.
**Revoke invitation** prevents claiming; claimed or revoked invitations cannot be resent.
Every mutation requires administrator capability and the [confirmation described under browser administration](admin-guide.md#browser-administration), checks revisions where applicable, and commits with an `invite-create`, `invite-resend` or `invite-revoke` audit event identifying the invitation.
Lists never return link tokens or hashes; expiry is evaluated when read.
The [invitation API contracts](../src/shared/api.ts) own the request and response fields.
When a provider is enabled, its invitation link starts browser sign-in and requires an exact, case-sensitive match of the expected username.
Claiming atomically binds the immutable provider identity and consumes the invitation.
In shadow it also adds the invitation's direct roles and synchronizes that provider's rule roles.
Linking preserves the existing user id, username, display name, administrator flag and history, removes the local password and revokes prior browser and CLI sessions.
An existing identity or username is never automatically linked; expired, revoked, replaced or claimed links cannot grant access.
Claim, link, role-sync and sign-in audit events commit with the account and session changes.
For CLI SSO, set `ARTIUM_AXI_URL` to this server and run `artium-axi login --sso`.
Open the displayed `/device` URL in any browser, enter the terminal code, choose an enabled provider and complete a fresh sign-in, then review the requesting IP and time before choosing **Approve**.
Approve only a request you started on a device you control, with a code that matches your terminal; never approve a code someone sends you.
Choose **This wasn't me** to deny an unexpected request.
Codes expire after 10 minutes and can grant access only once.
The CLI waits for approval, retries transient polling limits at the returned interval until code expiry, and stores the usual private artium tokens; run `artium-axi login --sso` again after its 8-hour family ends.
No identity-provider public-client or device-code grant configuration is required; this is artium's own approval flow.
Restarting artium invalidates pending approvals; run `login --sso` again.
For bearer SSO reauthentication, send `POST /v1/auth/reauth` with your access token and JSON `{}`.
Approve the returned code through `/device` after a fresh provider sign-in as the same user.
Poll `/v1/auth/reauth` with the same access token and JSON `{ "deviceCode": "<deviceCode>" }`, waiting the returned `intervalMs` milliseconds between polls, until it returns a recent-auth `ticket` and `expiresAt` instead of `status: pending`.
Send the ticket in `x-artium-reauth-ticket` on administration requests; it authorizes only the initiating CLI family and cannot extend its lifetime.
Denial, expiry or revocation prevents ticket issuance; approval codes are single use.

### Access migration

`/admin/access-migration` moves the server from the old access model to roles with one level per instance.
The move has four states.

- **Shadow** (`shadow`) measures differences and leaves authorization with the old access model.
- **Trial** (`trial`) enforces the role model and maintains a checked copy of its access in the old model's records.
- **Trial paused** (`trial-paused`) enforces that copy, which can give less access than the role model. Access changes continue through the new model and maintain the copy.
- **Finished** (`final`) enforces the role model permanently.

There is no way back to shadow after starting the trial, and finishing the trial prevents further moves.
In shadow it shows the gains, losses and later-only differences of the comparison report, one card per Kubernetes or Shodan operation that people hold per person today, the losses per person and the report export.
Nothing is chosen for you: each card stays on "Needs your decision" until you accept its loss or turn it on for everyone, which needs the operation name typed.
Start the trial stays disabled, with the reason beside it, until every card is decided, nobody gains access you did not choose and the backup directory meets the [runbook requirements](runbook.md#backup-restore-and-upgrade-rollback).
During a running or paused trial a bar on every admin page states the mode and links back to this page.
Open Kubernetes sessions, Proxmox streams and SSH connections recheck access every second and on subsequent calls.
A session, stream or connection that no longer passes its access checks is stopped.
Open a new one once access is restored.
**Go back** pauses the trial.
**Resume the trial** switches enforcement back to the role model.
**Finish** completes the migration.
Each opens a sheet with the server's preview, listing who loses or gets back access, and the confirmation sends that preview's fingerprint.
See the [runbook](runbook.md#backup-restore-and-upgrade-rollback) for backups taken at the start and finish.
`/admin/access-migration/needs-review` lists generated roles with the roles they were built from and their people until the people are moved to an existing role, which is offered once the trial runs.
`/admin/access-restore` opens the [restore review](runbook.md#backup-restore-and-upgrade-rollback).

### Access change previews

For scripted administration, the [access change route list](../src/shared/access-change-routes.ts) owns which routes have a preview twin.
Send the same mutation body to `POST <route>/preview/<lowercase-http-method>`, for example `POST /v1/admin/roles/<role-id>/access/preview/put` to preview a role save.
Previewing measures the effects without saving the change.
Review those effects and include the returned `fingerprint` as `accessFingerprint` in the original mutation body.
Outside shadow, the listed routes require this fingerprint, except for routes allowing a save that changes none of the inputs to effective access.
If the mutation returns `ACCESS_PREVIEW_STALE`, review the new `accessEffect` before resubmitting with its fingerprint.
Legacy role, instance-scope and per-person grant mutations return `ACCESS_ROUTE_REPLACED` after shadow.
Use the role and person access routes defined in the [shared API contract](../src/shared/api.ts) instead.

### Check a call

The **Check a call** panel on a person's detail page and `POST /v1/admin/access-check` answer whether a person may make a call on a tool target, without running or contacting anything.
The API requires an administrator session and the same identity confirmation and CSRF protection as other administration requests.
The [access check contract](../src/shared/api.ts) owns the request and response fields.
Send `userId`, `tool`, `target` (the instance or SSH host ID) and a `call`.
A call is one of:
- a kind: `read`, `change`, `raw-read` or `raw-change`, or for SSH `list`, `connect`, `command` or `sudo-command`
- a complete request: the exact `command`, `args` and optional `input` the runner would receive
- a Raw API request: an HTTP `method` and `path`

The answer is one of four:
- **Denied** names the gate that decided, such as the role, an instance lock, a Safety limit, a tool or instance that is off, or a disabled person, with the refusal message and next step.
- **Allowed** is given only for a complete request or a Raw API request, with the command, its effect and its route.
- **Allowed for listed actions** or **Allowed for listed routes** is given for a change kind or a Raw API kind, with a link to the tool's Safety limits.
- **Depends on the request** is given when the answer needs the request itself, and says what it depends on.

A read kind always depends on the request, because the command decides whether it reads.
A Raw API kind depends on the request when no routes are listed.
A change, as a kind or a complete request, depends on the request for tools whose Safety limits are checked when the call is prepared: the AWX dry run for deletes, bulk host operations and security administration, the Azure and Azure DevOps instance **Allow writes** setting, confirmed Kubernetes requests, nested Proxmox operations and the REST instance allow and deny patterns.
A GitHub change depends on the confirmation value its preview returns.
A complete REST request also depends on the request, because its method and route are checked when it is prepared.
SSH kinds answer **Allowed** or **Denied**, because SSH access does not depend on the command.

The check reuses the runner's own authorization steps, so a complete request gets the same answer as a real call.
The response's `accessModel` and `answeredBy` say which model answered:
- In `shadow`, the old model answers.
- In `trial` and `final`, the role model and its Safety limits answer.
- In `trial-paused`, the old model answers and `roleGives` shows what the role model would answer.
  A denial that the role model would allow is marked as decided by `trial-paused`.

The check records no audit event and no shadow mismatch.

### Audit screen and API

Audit supports exact request ID, token ID, user, tool, credential instance, exact event, exact outcome, exact error code and inclusive UTC From/To filters, plus **Failed runs only**.
The screen provides request ID, Token ID, User, Tool, Instance, Event and Outcome filters and the **Runs** selector, which includes **Failed runs only**.
The Instance column shows `default/unknown` for historic rows.
Set an exact error code with `errorCode=<code>` in the page URL to display the Error code selector.
The **Time** filter's **Last 24 h** and **Last 7 days** set From to that long before each page request and clear To.
**Custom** shows the inclusive UTC From and To fields, and **Any time** removes the time bounds.
Use `requestId=<id>` to correlate a call's records.
Use `failed=1` to select only `run-terminal` records with a non-zero or missing exit code, or an outcome other than `completed`; omit it or use `failed=0` to disable this restriction.
This filter does not change stored outcomes: a non-zero tool exit can still have outcome `completed`.
When a normal managed run exits non-zero, its terminal record retains an accepted failure code in `error_code` from the tool output, including reviewed diagnostic codes and runtime transport codes.
Audit records exclude failure messages, help text and tool output; an unrecognized code leaves `error_code` empty while keeping the exit code.
Records contain actor, UTC time, event, outcome, request ID, redacted arguments and safe execution metadata.
Each upload accepted by command input validation emits an `upload` event before credential preparation and tool execution, except for the protected inputs below.
Its `arguments` contains the redacted command and file metadata: uploaded leaf name, decoded byte size and server-computed SHA-256, never the original local path or file contents.
UniFi JSON bodies and Gitea protected secret inputs emit no upload event, so their file names, sizes and digests are excluded from audit.
An upload event's `success` outcome records input acceptance, not successful tool execution or a completed upstream write.
Select a record in the table to open its detail panel, which shows its key fields and every persisted field.
The `/admin/audit?record=<id>` link opens a retained record without JavaScript, even if it is outside the current list filters; an absent or expired record shows **Record not found**.
A terminal record's panel can also show a separately retained failure diagnostic; see [diagnostic storage and retention](runbook.md#scripted-administrator-sessions).
Audit pagination works without JavaScript and retains filters; starting a new search includes records inserted after the previous search began.

`GET /v1/admin/audit` exposes the same records; [the API contract](../src/shared/api.ts) owns the accepted filters (`auditFiltersSchema`) and pagination parameters (`adminAuditQuerySchema`).
Pages default to 50 records and accept 1 to 100; pass `nextCursor` with the same filters until it is null.
Apply filters, then choose **CSV** or **JSON lines** from **Export** to export every matching retained record, across all pages.
`GET /v1/admin/audit/export?format=csv` (or `format=jsonl`) accepts the same filters, excluding `limit` and `cursor`.
Exports are newest first and exclude records inserted after the download begins.
Both formats contain the same safe persisted fields as `ARTIUM_AXI_AUDIT_STDOUT`, never credentials, tokens or tool output.
Delegated calls include the creator's user ID and `delegation_id`; the screen, API and exports accept the `delegationId` filter.
See [delegated capability boundaries](safety.md#delegated-sessions) for creation settings and their effect on existing tokens, and [token API usage](client-reference.md#delegated-tokens) for administrator listing and revocation.
CSV quotes non-null values and leaves null fields empty; JSON lines preserves JSON types and nulls.
The [API contracts](../src/shared/api.ts) own the persisted field definitions (`adminAuditRecordSchema`) and transfer evidence rules (`transferAuditSchema` and `transferEvidenceSchema`).
The `credential_id` and `instance` fields identify the credential and its name snapshot on attributable administrator changes, credential tests and health checks, denials, run lifecycle, credential-issue, protected-result, protected-result-take and upload events.
They remain null on records predating attribution and when an instance cannot be identified; the Instance column displays `default/unknown` for null names.
Protected-result retrieval attempts emit `protected-result-take` records for success and refusal; Shodan session and scan-collection refusals emit `denial` records.
The instance filter matches the stored name exactly across tools and excludes null names; exports preserve the stored fields and nulls.
For hosted download availability, see the [supported capability boundaries](safety.md).
An empty result produces a CSV header or an empty JSON-lines file.
Browser reads require administrator capability; bearer reads also require a session-bound recent-reauthentication ticket.
There is no audit mutation or deletion route.
Filter by event `tool-write-access` to review changes to effective write enablement, BeyondTrust delete permission or an operations allow-list, including changes made through the Advanced tab or complete credential replacement.
These events identify the administrator and tool and record the new write policy without credentials or unrelated native settings; the [API contract](../src/shared/api.ts) owns the audit argument fields and treatment of unsupported legacy operation names.
No-op write-access requests emit no change event.
A grant change adds `{"settings": [...]}` to the `arguments` of its `admin-change` event with action `update-tool-user-grants`.
An Advanced-tab save or complete credential replacement adds the same field to its `admin-change` event when omitting a Kubernetes session or Shodan scan, stream, write or export policy removes grants.
Each changed setting has one entry with its `path`.
An entry for an added or removed empty object or list carries `before` and `after`, with `null` meaning unset; other list changes carry the `added` and `removed` members, since list order is not a change.
Objects are compared field by field.
Other native settings are excluded from this diff.
A save that changes none of these settings records no `arguments`.
Successful local password confirmations and SSO browser and bearer confirmations emit `reauth` events.
Successful local sign-in, password confirmation and password-change records include `authentication_method` as `local` or `break-glass`.
These events are flagged as `break-glass` for designated accounts, even before SSO activation; Audit highlights them and includes the same field in its exports and JSON stdout stream.
SSO reauthentication events include the authentication method, provider and validated subject.
Device approval and refusal emit `device-approve` and `device-deny` events, with the requesting IP in `arguments.requestingAddress` and the approving or denying browser's IP in `client_address`.

| Tool or call | `run-terminal` action classification |
| --- | --- |
| Azure, Graph and Vectra | `write` when the native tool journal contains valid JSON object records for that run. A successful read without journal records reports `read`. Missing evidence on failure or malformed or unreadable evidence reports `unknown`. Journal activity includes mutation intents and does not guarantee a remote change succeeded. |
| LDAP | `read` from its inventory's read-only declaration. |
| Falcon | Passive calls and write previews report `read`. Write executions with valid native journal activity report `write`, including traffic exclusion removals. Missing or invalid journal evidence leaves the action `unknown`. Search and MalQuery submissions have no native journal, so their audit action remains `unknown` even when a job or request ID is returned. |
| ADO, AWX, UniFi, Technitium, Gitea and ordinary Kubernetes calls | Reads report `read`, successful named writes report `write`, and failed or interrupted writes report `unknown`. |
| Home Assistant | Reads and previews report `read`. Dedicated writes report `write` when completed and `unknown` otherwise. Raw `api` and `ws` writes follow the open passthrough classification below. |
| Technitium | Previews and reconciliation are read-classified; retained completed-mutation metadata and native audit IDs follow the [recovery guidance](runbook.md#retention-and-export). |
| UniFi | Previews, receipt inspection and reconciliation are classified as reads; see its [native write boundary](safety.md#network-appliance-reads). |
| Gitea | Previews and reconciliation calls are classified as reads; see its [native write boundary](safety.md#gitea-reads). |
| Kubernetes | Preparation, saved previews and server dry runs report `read`. |
| GitHub | Uses host classification; see its [supported boundary](safety.md). |
| Tenable, Hybrid Analysis and Check Point | Named writes use shared native journals with invocation-specific attribution. See the [retention and export runbook](runbook.md#retention-and-export). |
| Open passthrough writes through the tool runner | The action is `unknown` without native journal evidence, including after a successful call. |
| BeyondTrust | Executed writes report `write` when their isolated native intent is present, otherwise `unknown`; `native_audit_id` carries the native intent ID or the durable host fallback ID. |
| All tools | Recovered interrupted runs report `unknown`. |

Kubernetes byte sessions instead emit `run-start` and `run-terminal` records with the operation kind, exit code and output byte counts, without a read/write `action` classification.
Workspace and session controls emit `admin-change` records with `kubernetes-workspace-*` or `kubernetes-session-*` actions and the owned handle as `target_id`; refused workspace or session requests emit `denial` records.
Every identifiable raw API call on any tool emits a `raw-api` decision record, allowed or refused; the [API contract](../src/shared/api.ts) owns its argument fields.
Its arguments carry the method, normalized path (null when no safe path exists), query parameter names with SHA-256 hashes of their values, the decision, the matched route pattern (null when none applied), and the SHA-256 and byte length of the request body.
The decision is `allowed` immediately before runner admission or `refused` on validation, policy or credential refusal.
The record identifies the authenticated user when available.
The `run-terminal` record captures the execution outcome separately.
When a native passthrough failure is classified as `UNKNOWN_OUTCOME`, the terminal record retains its original diagnostic in `error_code`.
A call that reached the tool also emits a `raw-api-result` record.
Its outcome reflects the native exit code, and it carries the upstream HTTP status when Artium extracts one from the structured output (null otherwise).
Home Assistant WebSocket decisions have a null path and record `GET` for reviewed read types or `POST` for other types.
Body text and query values are never included in this decision journal, and audit persistence failure prevents forwarding.
Records written before this change use the event name `ado-api` and cover only raw ADO mutations.
See [GitHub setup](tool-credentials.md#github) for device connection, token lifecycle and reconnect guidance, and its [certificate trust exception](runbook.md#trusting-one-tool-from-the-administration-ui).
See [BeyondTrust intent storage and reconciliation](runbook.md#retention-and-export) before interpreting an interrupted write.
Check Point download evidence is host-owned and leaves native journal fields empty.
See the [API contract](../src/shared/api.ts) and [retention and export runbook](runbook.md#retention-and-export).

### Server settings and custody

| Variable | Meaning |
| --- | --- |
| `ARTIUM_AXI_DATABASE_FILE` | SQLite database path; default `/data/artium.db`. |
| `ARTIUM_AXI_MASTER_KEY_FILE` | Initial or explicit master-key file containing exactly 32 raw bytes; takes precedence over other key sources. |
| `ARTIUM_AXI_MASTER_KEY` | Alternative canonical base64 encoding of exactly 32 key bytes. |
| `ARTIUM_AXI_EXTRA_CA_FILE` | Optional readable PEM bundle of public CA certificates for upstream TLS, including TLS inspection; mounted read-only. Loaded at startup; see the [private CA runbook](runbook.md#tls-inspection-and-private-upstream-cas). |
| `ARTIUM_AXI_ADMIN_USERNAME` | First-start local administrator username. |
| `ARTIUM_AXI_ADMIN_PASSWORD_FILE` | UTF-8 file containing the exact first-start password, without an added newline. |
| `ARTIUM_AXI_TRUSTED_PROXIES` | Comma-separated verified proxy source IP addresses; default trusts none. |
| `ARTIUM_AXI_AUDIT_STDOUT` | `1` streams committed audit records as JSON lines; SQLite remains authoritative. |
| `ARTIUM_AXI_ADO_API_WRITE_PATHS` | Deprecated. Read once at startup to seed the Azure DevOps write routes described below; ignored afterwards. |

Raw API access has two administrator settings, both separate from enabling a tool, granting it to a role or enabling Allow writes.
For tools with raw API routes, set **Raw API mode** on the tool's **Safety limits** tab to Off, Read, or Read and writes.
Allow raw calls for a role using **Allow raw API calls** on the role editor's Access tab.
In shadow, use the **Raw API access** card on the original role page, which saves together with tool grants and dedicated write access.
Both settings must permit a call.
See [Raw API access](safety.md#raw-api-access) for the access model and each tool's write gates.
Changes are recorded as `admin-change` audit events, with actions such as `set-tool-raw-api-read` and `replace-role-access` (`grant-role-raw-api` for a legacy raw API role grant in shadow).

Each tool with raw API routes also has route patterns, set under **Route patterns** on **Safety limits**.
They are never accepted from a client or forwarded to the tool, and each change is an `admin-change` event with action `set-tool-raw-api-routes` listing the added and removed patterns.
The route patterns card shows whether write routes are optional for the tool.
Tools whose raw routes can only read show GET routes only.
Each write route is a method and a relative path, such as `PATCH _apis/wit/workitems/*`; the method is `POST`, `PATCH`, `PUT` or `DELETE`.
GET routes are optional relative paths; with none, raw reads may use any path, and with some, a raw read must match one.
A pattern matches the complete normalized relative path, case sensitively; a whole segment `*` matches exactly one nonempty segment, and a final `**` segment matches the named prefix and anything below it.
Other segments match literally after canonical percent encoding.
A path that cannot be normalized matches nothing, so it is refused whenever the applicable list is nonempty.
Empty segments, dot segments, encoded traversal, nested percent encodings, backslashes, controls, query strings and fragments cannot be normalized.
Azure absolute URLs match by their path, Gitea paths match with their `api/v1/` prefix, and Kubernetes native reads match as `resource/name` for the first `--` command, without subcommand words such as `history` in `rollout history`.
Hybrid Analysis write routes include the selected API root, such as `POST api/v2/search/terms` or `DELETE api/labs/hunting/yara-rules/*` with `--labs`.
Home Assistant REST routes include the `api/` prefix, such as `POST api/services/**`.
See the [Home Assistant boundary](safety.md#home-assistant) for how route lists affect WebSocket calls.
Kubernetes `native -- delete --raw=<path>` can match configured `DELETE` write routes.
Native writes without a resolvable HTTP path cannot match a configured write route.
Vectra write routes match the versioned path for the selected instance.
For example, `detections/42/notes` on a QUX instance matches `api/v2.5/detections/42/notes`, and on a RUX instance it matches `api/v3.4/detections/42/notes`.
A Kubernetes call naming more than one `TYPE/NAME` argument has no normalized path.
On the first start after upgrading, a valid `ARTIUM_AXI_ADO_API_WRITE_PATHS` value seeds the Azure DevOps write routes as `METHOD pattern` entries, only if the tool has never had routes saved, and the migration is journaled as `migrate-tool-raw-api-routes`.
Entries that never authorized a path are dropped, and later changes to the variable have no effect.
The migration also drops any entry longer than 256 characters and every entry after the first 50, the limits of the write route list; review the migrated routes after upgrading if the variable held more.
The **Raw API** column on the Tools list shows each tool's mode.
See the [command reference](commands.md) for path scope, body syntax and size limits, and [supported write gates](safety.md#write-gates-by-tool) for administrator enablement.

The server listens on HTTP port 8080 behind a trusted HTTPS reverse proxy.
The [Compose example](../compose.example.yaml) publishes only on host loopback and supplies a master-key secret, not bootstrap credentials.
Follow the [first-administrator runbook](runbook.md#first-administrator-and-offline-recovery) before starting a new store.
All tools start disabled until configured.
The proxy must replace incoming forwarding headers, and clients must not reach the HTTP listener directly.
Public `/health/live` checks liveness; `/health/ready` checks local migration-table access, not upstream services.

Startup validates the store's key binding and every encrypted credential before listening.
It saves the plaintext master key as canonical base64 in an owner-only `.env` beside the database, even when the key came from a mounted file.
**The data volume therefore contains both the encrypted database and its decryption key.**
Protect the whole volume and keep key escrow separate from database backups.
With no explicit key source, later starts and maintenance commands read the saved key; no key is generated or uploaded.
Invalid or mismatched keys fail startup.
See [backup, restore, rotation and rollback](runbook.md#backup-restore-and-upgrade-rollback) for matching-key recovery, backup retention and unresolved owner custody choices.

### Security and acceptance boundaries

Development and verification use only fakes, synthetic identities and canary credentials.
Fake-service results do not establish live platform permissions or production readiness.
Never put tokens or keys in arguments, source files, images or logs.
The server refuses the removed development-authentication settings `ARTIUM_AXI_DEV` and `ARTIUM_AXI_DEV_TOKEN_FILE`.

Local passwords use Argon2id and accept any non-empty password of at most 512 UTF-8 bytes, preserving spaces and Unicode.
The byte cap bounds input to native hashing; there are no minimum-length, character-count or common-password rules.
Access tokens last one hour within an 8-hour SSO CLI family or a 12-hour local CLI family; refresh-token reuse revokes the family.
Password changes revoke existing CLI tokens and browser sessions.
See [browser administration](admin-guide.md#browser-administration) for session management and user archival.
Sign-in limits and persistent account lockout are enforced by the [attempt boundary](../src/server/auth/attempts.ts) and [configured defaults](../src/server/config.ts).
Successful login and reauthentication do not consume the per-username failed-attempt budget; the per-address budget still counts successful and failed attempts.
Rate-limit refusals produce a `sign-in` audit record with outcome `AUTH_RATE_LIMITED` and no user identity.
Browser sessions use Secure, HttpOnly, SameSite=Strict cookies and expire after 30 minutes idle or 12 hours overall; temporary-password sessions last 10 minutes.
Browser mutations require same-origin requests and CSRF tokens.

The [access policy check](../scripts/access-policy.ts) runs in `pnpm test:gate` and `pnpm lint`.
It fails when code outside a listed owner queries the access tables or the `read_only` columns, writes to them or to `users.role_id` and `role_rule_id`, or reads the tool write allow-list outside the Safety limits wrapper, the policy module and the adapters.
It also fails when code outside a listed owner queries the stored settings columns `native_settings`, `raw_api_mode`, `raw_api_routes` and `restrict_commands`, by name in a query or as a property or destructured name of a fetched row.
Every other reader takes the settings that apply from `toolSettings`, which honours "Restrict commands" and keeps protected commands on the stored settings.
It fails when code outside a listed reader calls `storedToolSettings` or `withStoredSettings`, which skip "Restrict commands".
The listed readers are the screens and migrations that describe the stored settings, the held step and the health checks and connection tests that Artium starts itself.
The check does not see a column name built from parts, a name read through a computed key, or code that reaches the settings without naming them.
At run time, adapter code that reads the settings of a tool with "Restrict commands" off outside a call fails with `INTERNAL_ERROR` instead of using the stored settings.
Each owner is listed with a reason, and the readers of the old model are listed exceptions to remove when the old model is retired.
The check also refuses shared-submission form builders outside `actionForm`, which derives preview URLs from the [access change routes](../src/shared/access-change-routes.ts).

Credentials are encrypted with AES-256-GCM and retrieved only after authorization and audited admission.
Tools use shared credentials; external secret sources and per-user credentials are unsupported.
See [instance administration](runbook.md#backup-restore-and-upgrade-rollback) for named instance and command execution limitations.
See [credential instance boundaries](safety.md#credential-instances) for shared identities and selection limits.
SSH uses [dedicated host accounts and access to each host](safety.md#ssh-reads).
Audit excludes injected credentials, request bodies, stdin, uploaded contents and output streams, and redacts Azure query arguments, including positional KQL.
Failure to persist admission prevents execution; failure to persist the terminal event withholds the result.
Startup recovery records interrupted calls without replay.
Native write journals complement Artium audit and isolate concurrent calls so reads do not inherit another call's write tag.
See the [retention and export runbook](runbook.md#retention-and-export) for journal locations, formats and cleanup.

The runner uses argument arrays without a shell, a restricted child environment, private per-call directories and bounded concurrency, runtime and output.
Reusable SSH transports have a separate [connection lifetime boundary](safety.md#ssh-reads).
See [runner admission](runbook.md#runner-admission) for capacity, queue waits and cancellation behavior.
Known injected secrets are scanned in raw, JSON-escaped, base64, base64url and URL-encoded output, including beyond capture limits; a match discards both streams.
Proxmox uses a bounded structured protocol that separates generated receipt metadata from scanned provider content; see its [output boundary](safety.md#network-appliance-reads).
Exact-value scanning cannot identify unknown tokens minted upstream.
Heap and address-space limits are not complete process isolation: descendants starting a new session escape the runner's process group.
