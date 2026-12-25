# Tool credentials

Give each role **Read only** or **Read/write** on a tool to control what agents can run, and let the vendor's own permissions on the saved credential decide the rest.
The write settings named below are Safety limits, an optional extra that applies while the tool's **Restrict commands** setting is on.
See [Restrict commands](safety.md#restrict-commands) for what still applies with it off.

## BeyondTrust PM Cloud

The package profile schema captured in the [reviewed inventory](../tools/inventories/beyondtrust-axi.json) owns the managed fields; [tools/package.json](../tools/package.json) owns the exact package pin.
Create an Endpoint Privilege Management API account and grant only the required API areas.
Save host (in the documented `<organization>-services.pm.beyondtrustcloud.com` form), clientId and clientSecret through the administrator credential form.
The host must be lowercase DNS ending in .beyondtrustcloud.com, without scheme, port, path or userinfo; requests use verified HTTPS.
The secret is encrypted at rest and supplied through a private environment reference, never argv.
The credential test runs doctor with a bounded About read.
For a token 404, the upstream tool reports `AUTH_ENDPOINT_NOT_FOUND` and hints at the documented -services host form; the tool never switches hosts automatically.
See [credential diagnostic guidance](runbook.md#scripted-administrator-sessions) for the hosted test's category and stage.

Enable exact writes.operations through [Safety limits](admin-guide.md#browser-administration) and review the [supported capability boundary](safety.md#beyondtrust-endpoint-privilege-management) before enabling writes or deletes.
The advanced settings editor accepts the same writes object; downloads.allow is host-owned and cannot enable ordinary downloads.
See [BeyondTrust client usage](client-reference.md#beyondtrust-pm-cloud) for authenticated downloads.
Live authentication, permissions and every API operation remain subject to owner commissioning after offline build.


Contents:

- [Azure Key Vault secret references](#azure-key-vault-secret-references)
- [Check Point Email Security](#check-point-email-security)
- [Tenable One](#tenable-one)
- [Falcon](#falcon)
- [Vectra](#vectra)
- [Entra application registration for Azure and Graph](#entra-application-registration-for-azure-and-graph)
- [Azure](#azure)
- [Microsoft Graph](#microsoft-graph)
- [LDAP](#ldap)
- [Azure DevOps](#azure-devops)
- [GitHub](#github)
- [AWX](#awx)
- [Hybrid Analysis](#hybrid-analysis)
- [UniFi](#unifi)
- [Proxmox](#proxmox)
- [Technitium DNS](#technitium-dns)
- [Home Assistant](#home-assistant)
- [Shodan](#shodan)
- [Gitea](#gitea)
- [Kubernetes](#kubernetes)
- [SSH](#ssh)

Configure only the tools you intend to use.
For tools with a shared credential, at `/admin/tools`, open the tool, add an instance on the **Instances** tab, then use **Test connection** on the instance and follow the [activation requirements](admin-guide.md#browser-administration) before enabling it.
SSH uses [dedicated host bindings](#ssh).

The tool sections below apply to each instance; see [instance administration](admin-guide.md#browser-administration) for creation, selection and write controls.
The [credential standard](credential-standard.md#9-hosted-contract-artium-axi) owns profile injection and secret handling; [browser administration](admin-guide.md#browser-administration) explains editor inputs, saving and health behavior.

| Tool | Information to obtain | Fixed Artium credential test |
| --- | --- | --- |
| Falcon (`falcon-axi`) | Falcon API client ID, client secret, cloud region, optional Flight Control member CID. | `auth status`. |
| Vectra (`vectra-axi`) | HTTPS origin, QUX/RUX deployment kind and API version, personal token or OAuth client ID and secret, optional private CA PEM. | `health list`; grant access to health reads as well as your intended data. |
| Azure (`az-axi`) | Entra tenant ID, application client ID, client secret or certificate private key and SHA-256 thumbprint, subscription IDs and optional workspace mapping. | `account list`; data-plane roles need their own permitted reads. |
| Microsoft Graph (`mg-axi`) | Entra tenant ID, application client ID, client secret or certificate private key and SHA-256 thumbprint, administrator-consented Entra Graph permissions; optional scoped Exchange mail roles. | `entra user list --limit 1`; cannot check mail permissions or Exchange scope. |
| LDAP (`ldap-axi`) | Verified LDAPS or StartTLS URL, read-only bind identity and password, optional search base and private CA PEM. | `auth status`; binds once and reports the selected identity. |
| Azure DevOps (`ado-axi`) | Organization, optional default project and either a PAT or tenant ID, client ID and client secret. | `project list --limit 1`. |
| GitHub (`gh-axi`) | GitHub HTTPS origin and one shared PAT, device-flow OAuth token or GitHub App installation credential. | `api /rate_limit`. |
| AWX (`awx-axi`) | Controller HTTPS origin and either an existing personal access token or a username and password used once to mint one. | `job list --limit 1`; job read permissions are required. |
| Tenable One (`tenable-axi`) | Access key and secret key; the origin is fixed to `https://cloud.tenable.com`. | `tag category list --limit 1`; needs only a valid key pair, with no Tenable One license or Exposure Management privilege. |
| Check Point Email Security (`checkpoint-axi`) | Region, client ID, client secret, optional SaaS and scope. | `doctor`; regional authentication and one bounded email search. |
| Hybrid Analysis (`hybrid-axi`) | See [Hybrid Analysis setup](#hybrid-analysis). | `quota`. |
| BeyondTrust PM Cloud (`beyondtrust-axi`) | See [BeyondTrust PM Cloud setup](#beyondtrust-pm-cloud). | `doctor`; authentication and one bounded About read. |
| UniFi (`unifi-axi`) | See [UniFi setup](#unifi). | `info`. |
| Proxmox (`proxmox-axi`) | See [Proxmox setup](#proxmox). | `get /version`. |
| Technitium DNS (`technitium-axi`) | See [Technitium setup](#technitium-dns). | `user session get`. |
| Home Assistant (`ha-axi`) | See [Home Assistant setup](#home-assistant). | `doctor`; one authenticated `GET /api/config`. |
| Shodan (`shodan-axi`) | See [Shodan setup](#shodan). | `info`, only when explicitly requested; see [health behavior](runbook.md#roles-credentials-and-health). |
| Gitea (`gitea-axi`) | See [Gitea setup](#gitea). | `doctor`. |
| Kubernetes (`kubernetes-axi`) | See [Kubernetes setup](#kubernetes). | `get pods`. |
| SSH (`ssh-axi`) | See [SSH setup](#ssh). | No shared credential test; check each granted host through the signed-in CLI. |

#### UniFi

At `/admin/tools/unifi-axi`, enter the Network application's HTTPS origin without a path and its API key.
Use an identity authorized for the intended application, inventory and policy reads.
The [reviewed UniFi inventory](../tools/inventories/unifi-axi.json) owns the pinned profile schema; the [host profile restrictions](../src/server/adapters/credential-profile.ts) require an explicit key and canonical HTTPS origin.
Enter optional site and contract settings through the schema-backed editor.
The certificate verification section accepts trusted certificate PEM and the peer SHA-256 fingerprint in separate fields, with PEM paste or upload; enter both together when adding or replacing trust.
Its optional `connectAddress` selects the connection IP while certificate identity remains bound to the origin, including when the origin is an IP literal.
Certificate chain, validity, identity and fingerprint verification remain required.
See the [certificate trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui) for inspection and administrator-confirmed trust.
After saving, testing, enabling and granting the tool, use `artium-axi unifi-axi info` for the first managed read.
For writes, use an API key authorized for the intended vendor operations.
While [Restrict commands](safety.md#restrict-commands) is on, and for commands that return a secret unless [Show secrets](safety.md#show-secrets) opens them, enable **Allow writes** and select the exact operation and management/action variant grants on **Safety limits**.
For example, unmanaged network creation needs both `createNetwork` and `createNetwork:UNMANAGED`.
Preview first with a private JSON `--body-file`, then execute the identical request with `--execute --confirm <digest> --request-id <stable-id>`.
Changing credentials or write settings requires a new preview.
See [write safety and recovery](safety.md#network-appliance-reads) before enabling writes.

#### SSH

SSH uses a dedicated encrypted credential store and per-host accounts, an ordinary one and an optional sudo one.
The generic tenant credential editor cannot configure SSH.
Manage hosts and their accounts on the Hosts tab of the SSH tool page, `/admin/tools/ssh-axi`.
At `/admin/ssh/credentials`, choose **Use a private key** with an optional passphrase, or **Use a password**.
Enter the username in the host's **Accounts** sheet under its More menu.
The sheet displays each saved account, its encrypted credential ID and revision.
Keys, passphrases and passwords are write-only and never displayed after saving; replacement requires the complete new credential.
Short passwords can cause executions to fail; see the [SSH capability boundary](safety.md#ssh-reads) for password scanning guidance.
For scripted password authentication, send `POST /v1/admin/ssh/credential` with `id`, `expectedRevision`, `confirm: true` and `password` in the JSON body.
Use revision `0` for a new credential and the current revision for replacement; the API accepts a password or a private key with an optional passphrase, not both.
Supply secrets through protected input, never command arguments, and follow the [administrator API authentication requirements](runbook.md#scripted-administrator-sessions).
Use **Add host** to register a host with independently verified exact server public keys, approved literal addresses and a verification reference in **Connection details**.
New hosts start turned off and locked by default.
At most two server keys may overlap during rotation; every resolved address must remain in the approved address set.
Choose an ordinary account and credential, enable the host, then grant access through the [SSH access boundary](safety.md#ssh-reads).
Give a host in the role editor of the person's role.
Sudo bindings require a different account and credential and never substitute for an ordinary binding.
All changes require administrator identity, recent confirmation and the displayed current revision; reload after each save before another edit.
Host and credential changes are audited without secret content.
See [SSH rotation](runbook.md#ssh-rotation) for credential replacement, server-key overlap and deletion.
After an approved binding is available, use `artium-axi ssh-axi host list`, `host show <host>` and `doctor <host>`.
The host’s More menu contains Lock and Unlock controls.
See the [SSH access boundary](safety.md#ssh-reads) for the effect of the host lock on command execution.
For sudo, select the separate sudo permission and configure its account and credential.
See [SSH command usage](commands.md#ssh), the [capability boundary](safety.md#ssh-reads) and [execution recovery](runbook.md#ssh-execution-recovery-and-retention).

#### Kubernetes

At `/admin/tools/kubernetes-axi`, enter the HTTPS cluster `origin`, `certificateAuthority` issuing CA PEM and optional default `namespace`.
When the connection address differs from the certificate DNS name, use **Certificate name to verify** (`tlsServerName`) in the shared Certificate verification fields.
See the [certificate trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui) for the required pin, supported operations and managed trust projection.
Choose token authentication and enter the token itself, or certificate authentication with `clientCertificate` PEM and its matching private key.
Artium stores secret values encrypted and supplies private SecretRefs to the pinned tool; callers cannot supply credentials or local kubeconfig files.
Changing the cluster origin, authentication type or client certificate requires replacement secrets.
Test, enable and grant the tool, then run `artium-axi kubernetes-axi get pods`.
The connection test performs that authenticated pod read; `doctor` and `auth status` only describe local profile resolution.
The [reviewed inventory](../tools/inventories/kubernetes-axi.json) owns the supported kubectl/server version matrix and command boundary.
The saved identity needs Kubernetes RBAC permission for each intended operation and for reading its exact targets; Artium does not bypass cluster authorization.
See the [Kubernetes capability boundary](safety.md#kubernetes-reads) for administrator write settings, supported operations and restrictions.

#### Gitea

At `/admin/tools/gitea-axi`, enter the HTTPS `origin`, the identical `tokenOrigin`, and the token itself.
Both origins must be canonical origins without paths, user information or query strings.
Changing either identity field requires a new token.
Artium stores the token encrypted and supplies it privately through a SecretRef.
Use the existing certificate controls for private CA or certificate-pin trust.
After testing, enabling and granting the tool, run `artium-axi gitea-axi doctor`, then `artium-axi gitea-axi issue view 42 --repo OWNER/NAME` for an existing item.
See the [Gitea capability boundary](safety.md#gitea-reads) for supported operations and restrictions.
See [write-permission administration](admin-guide.md#browser-administration) to grant the required native operations.
Credentials and SecretRefs never belong in command arguments.
Protected Gitea secret values enter through private `--input` uploads or explicit stdin, while variable values are non-secret.
While [Restrict commands](safety.md#restrict-commands) is on, grant each attachment download operation separately; uploads retain native operation grants and preview/confirmation.

#### Proxmox

At `/admin/tools/proxmox-axi`, enter the HTTPS origin without a path and store one managed credential.
API-token authentication is preferred: supply the full token identity and token secret.
Alternatively, select password authentication and supply the Proxmox username including its realm and the password.
Use an identity authorized for the intended cluster and virtual machine reads.
The [reviewed Proxmox inventory](../tools/inventories/proxmox-axi.json) owns the pinned profile schema; the [host profile restrictions](../src/server/adapters/credential-profile.ts) permit only API-token or password credentials to be stored.
Authorized Artium users have no separate Proxmox sign-in step; stored passwords sign in automatically.
See the [custody amendment](credential-standard.md#proxmox-memory-authentication-and-protected-result-amendment) for ticket caching, password handling and authentication failure rules.
TFA-enabled accounts cannot use automatic password sign-in; configure an API token instead.
The token-forbidden password and TFA management operations require the stored username/password branch and its upstream privileges.
The connection editor displays saved `caBundle` PEM and `certificatePin` fingerprints read-only and retains them when editing other fields for the same endpoint.
Use the certificate and fingerprint controls to replace or remove credential trust; pins remain bound to their exact origin and cannot be combined with a CA bundle.
For a fingerprint pin, **Use fingerprint instead of hostname verification** permits a certificate that cannot match the endpoint hostname; enable it only when needed.
This intentional Proxmox-only exception skips only hostname comparison; the exact leaf fingerprint remains mandatory on every connection, including when endpoint CA trust is also saved.
See the [certificate trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui) for inspection and administrator-confirmed trust.
After saving, testing, enabling and granting the tool, use `artium-axi proxmox-axi get /version` for the first managed read.
While [Restrict commands](safety.md#restrict-commands) is on, JSON writes and stream writes require exact operation IDs in native `writes.operations` and the independent host grant list controlled by **Safety limits**.
The operations that return a secret or touch the account Artium signs in with require them then too.
For example, starting a virtual machine then requires `OP-POST-f879c7c9f8` in both lists and the host **Allow writes** switch enabled.
Set native `writes.operations` on **Advanced**; selecting host grants does not silently grant native permission.
Use `create /nodes/{node}/qemu/{vmid}/status/start --api-node <node> --api-vmid <id> --preview`, then repeat the identical command with the exact returned `--confirm` instead of `--preview`.
Native batches then also require explicit native and host grants for their node-relative read children; ordinary reads do not require write grants.
For sensitive operation fields, follow the [private Proxmox stdin contract](client-reference.md#command-surface-and-subcommands).
These values exist for one invocation and are removed with its private inputs; authentication credentials still come only from the managed profile.
Secret-producing JSON writes deliver one-time private results; follow the [private result retrieval contract](client-reference.md#proxmox-private-results).
Managed read transfers use the same credential and work with writes off.
Uploads, SPICE setup and duplex follow the same native and host operation grants; use the [managed stream CLI](client-reference.md#proxmox-managed-streams) with native preview and confirmation.
Supplied tickets, caller-managed sign-in, server-file selection and arbitrary forwarding remain unavailable.
See [write safety and recovery](safety.md#network-appliance-reads) before enabling writes.

#### Check Point Email Security

At `/admin/tools/checkpoint-axi`, enter `region`, `clientId` and the secret value in `clientSecret`.
Regions are `us`, `eu`, `ca`, `au`, `uk`, `uae` and `in`; the pinned package owns their fixed HTTPS origins.
The credential schema captured in the [reviewed inventory](../tools/inventories/checkpoint-axi.json) supplies the managed form and validation; Artium injects the encrypted secret through a private environment SecretRef.
No credentials belong in arguments or output.
The optional `saas` is one tenant SaaS application name, defaults to `office365_emails` and rejects values containing `/`, including URLs.
Obtain the exact application name and any download `scope` from your tenant administrator or Check Point support.
Scope accepts printable ASCII with no spaces (characters `!` through `~`); comma-separated values are sent verbatim, and omitting it leaves it unset.
Hosted email downloads require the stored `scope` as the `scopes` header; attachment downloads send it as the `scope` query when set and omit that query when unset.
Hosted transfers have no per-download scope override.
The `downloads` profile field defaults to `{"allow":false}`; Artium manages download permissions as described below, so this field does not enable hosted downloads.
Tenant scope authorization and the relationship between these selectors remain unverified; do not guess a value.
Each hosted invocation exchanges a token again because its private XDG directory is removed after execution.

Save the credential, test it, enable the tool and grant it to a role.
The credential test runs `doctor`, which authenticates and performs one bounded email search without printing tenant data.
Local fake-only evidence does not establish live permissions or response contracts.
The owner commissions all capabilities together through Artium after the build, including token shape/lifetime, permissions, scopes and email/ZIP hash availability.
`AUTH_SHAPE_UNVERIFIED` requires owner commissioning; it is not an empty result or a successful credential test.

See the [Check Point command reference](commands.md#check-point-email-security) for detail expansion and bounded task waiting.

While [Restrict commands](safety.md#restrict-commands) is on, every write and download needs the administrator write switch and its exact entry in the operation allow-list.
The [reviewed inventory](../tools/inventories/checkpoint-axi.json) owns static operation IDs.
For an event action offered by `event show`, add its exact `event.action.<name>` entry through native settings or the write-access API; wildcards are refused.
See [Restrict commands](safety.md#restrict-commands) for how stored event actions are handled with the switch off.
Parameterized event actions remain unverified.
Email and exception writes retain native preview, `--execute`, exact `--confirm`, durable intent and read-back reconciliation.
Exception create/update uploads a private JSON file with `--input`; updates replace documented fields, and stdin/server paths are unavailable.
Malware, URL and DLP remove/clear and click-time clear remain unavailable pending endpoint commissioning, regardless of administrator settings.
Unknown outcomes require read-only reconciliation rather than replay.

When configuring those limits for [hosted saving](client-reference.md#check-point-email-and-attachment-saving), select `email.download`, `attachment.download` and `attachment.download-all` independently.
The adapter enables native `downloads.allow` only for an authenticated transfer after current policy checks; a stored profile field cannot enable ordinary tool-run downloads.
Downloads use host-owned confirmation and evidence because the published native downloader has no preview or write journal.
Missing or mismatched upstream SHA-256 fails closed; attachment ZIP HTTP 200 can contain only some attachments.

#### Tenable One

At `/admin/tools/tenable-axi`, enter `accessKey` and `secretKey` in the secret fields.
The origin is fixed to `https://cloud.tenable.com`; both keys are stored encrypted and injected as private SecretRefs.
The credential test runs `tag category list --limit 1`, which verifies the key pair without requiring a Tenable One license or Exposure Management privilege.
Investigation commands such as `card list` need the corresponding upstream licenses and permissions, for example exposure-view read access.
See the [named write gates](safety.md#write-gates-by-tool) for business writes and export-job creation, and [Raw API access](safety.md#raw-api-access) for `raw write`.
For an uncertain named write, reconcile using its native audit ID and read-back guidance.
For uncertain raw writes, follow the [remote state check](runbook.md#troubleshoot-a-failed-tool-call).
See [client input handling](client-reference.md#command-surface-and-subcommands) for Tenable uploads and explicit stdin.
Server paths, local configuration, hooks and export downloads are blocked.
Export-job status remains available through the managed CLI.

#### Falcon

In the Falcon console, open **Support and resources > API clients and keys** and create a dedicated API client.
Copy its client ID and secret and record its cloud region: `us-1`, `us-2`, `eu-1` or `us-gov-1`.
At `/admin/tools/falcon-axi`, enter `clientId`, `clientSecret` and `region`, with `memberCid` only when targeting a Flight Control member tenant.
Grant `Alerts:read` for detection reads, including the first-call example.
Grant additional scopes only for the domains you use, following `artium-axi falcon-axi scopes`, which lists the permissions for the admitted commands.
For example, account reads need `Assets:read`, while CVE reads need `Vulnerabilities (Falcon Intelligence):read`, distinct from Spotlight vulnerability access.
Identity Protection directory/timeline queries require `Identity Protection GraphQL:write` plus the documented read scopes, even though those queries read data.
These are optional domain requirements and do not justify granting other write or response scopes.
See the [Falcon capability boundary](safety.md#write-gates-by-tool) for admitted reads, exact write grants and native execution gates.
Search creation/stopping and search-backed commands require `NGSIEM:write`; MalQuery submissions require `MalQuery:write`.
RTR additionally needs native profile `rtr.enabled: true`, an optional narrower `rtr.commands` subset and the published `Real time response:read` permission.
Set this opt-in in managed native settings, preserving the existing writes selection when replacing its JSON.
MalQuery metadata, quota and request-status reads require `MalQuery:read`.
Falcon's `auth status` test authenticates the saved client against its selected cloud.
Also run `artium-axi falcon-axi detection list --limit 1` after enabling and granting the tool to verify access to the intended data.

#### Vectra

Obtain the deployment's HTTPS origin; see [credential editor guidance](admin-guide.md#browser-administration) for accepted input.
For QUX, select `kind=qux`, `apiVersion=2.5` and either `auth=token` with `token`, or `auth=oauth` with `clientId` and `clientSecret`.
QUX OAuth requires appliance release 9.1 or later; `applianceRelease` is optional release metadata.
For RUX, select `kind=rux`, `apiVersion=3.4`, `auth=oauth`, `clientId` and `clientSecret`; leave `applianceRelease` blank.
Create a QUX personal token under **My Profile** using a local account, or have a Vectra administrator create an OAuth API client under **Manage > API Clients** and record the displayed ID and secret.
Tokens inherit their user's rights and clients inherit their assigned role; grant read access to health and the Hosts, Accounts, Detections or other areas you need.
See [Vectra's credential issuance guidance](https://github.com/vectranetworks/vectraautomatedresponse#getting-a-vectra-api-token-for-vectra-detect-api-v2) and the pinned [Vectra configuration contract](https://github.com/knowttl/vectra-axi/tree/v0.2.2#configuration) for deployment-specific requirements.
Saved credential-specific `caBundle` PEM is displayed read-only and retained on edits for the same endpoint; use the certificate controls to replace or remove it.
For shared trust across tools, follow the [private CA runbook](runbook.md#tls-inspection-and-private-upstream-cas).
Enable the instance's **Read-only** switch for read-only use.
Named writes require the native operation allowlist and upstream permissions.
Raw API writes require a writable instance, upstream permissions and [Raw API access](safety.md#raw-api-access), including a match to any configured write route.
Save, run **Test connection**, enable and grant the tool, then run `artium-axi vectra-axi detection list --limit 1` to check the intended read domain.

#### Entra application registration for Azure and Graph

In the [Entra admin center](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app), open **App registrations > New registration** and register an application in your organization directory.
Record the **Directory (tenant) ID** as `tenantId` and **Application (client) ID** as `clientId` from Overview.
Under **Certificates & secrets**, create a client secret and copy its **Value**, not its secret ID, before leaving the page.
Alternatively upload a public certificate and retain its matching PEM private key and 64-hex-digit SHA-256 certificate thumbprint.
No interactive user login or redirect URI is needed for these hosted application credentials.
Azure RBAC roles and Graph API application permissions are separate grants; configuring one does not grant the other.
You can use separate app registrations for the two tools or enter the same approved application identity separately in each editor.

#### Azure

In the Azure portal, select each subscription or narrower resource scope, open **Access control (IAM) > Add role assignment**, select the role, and assign it to the registered application's service principal.
Have an administrator authorized to assign roles perform this step.

| Role | Use |
| --- | --- |
| `Reader` | ARM inventory and metadata at the intended subscription/resource scope. |
| `Log Analytics Reader` | Workspace query access when granting workspace-specific log reads. |
| `Storage Blob Data Reader` | Blob data-plane reads; ARM `Reader` and `Contributor` alone do not supply these. |
| `Key Vault Reader` | Secret, key and certificate metadata on RBAC-mode vaults, without secret values. |
| `AcrPull` | Registry pull/catalogue access on RBAC-only registries. Not honored on ABAC-enabled registries. |
| `Container Registry Repository Catalog Lister` | Catalogue listing on ABAC-enabled registries; lists all repositories and does not support ABAC conditions. |
| `Container Registry Repository Reader` | Image, tag and metadata reads on ABAC-enabled registries; optional ABAC conditions restrict repositories. Does not grant catalogue listing. |
| `Contributor` | Optional ARM writes at the intended scope, only when writes are wanted; this does not assign roles or grant blob/vault data-plane writes. |

Check the registry's **Settings > Properties > Role assignment permissions mode** before choosing registry roles; see [Microsoft's registry permission guidance](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-rbac-abac-repository-permissions).
On ABAC-enabled registries, ARM `Reader` and `Contributor` grant control-plane access only, so assign the catalogue and repository roles above for the reads you need.
Access-policy-mode vaults require corresponding vault access policies instead of the RBAC-mode role.

At `/admin/tools/az-axi`, choose authentication and enter the source identity in the guided credential fields.
Save subscriptions and write settings separately in the Advanced tab.
The equivalent complete replacement API input has this shape, replacing every placeholder:

```json
{
  "auth": "secret",
  "tenantId": "<directory-tenant-UUID>",
  "clientId": "<application-client-UUID>",
  "clientSecret": "<client-secret-value>",
  "subscriptions": ["<subscription-UUID>"],
  "allowWrites": false
}
```

For certificate authentication, set `auth` to `certificate` and replace `clientSecret` with `privateKey` and `thumbprintSha256`.
Optionally add `workspaces` as a JSON object mapping friendly names to Log Analytics workspace customer-ID UUIDs, obtained from the workspace Overview page; these are not ARM resource IDs.
Artium mints and injects resource-specific tokens, so supply the source identity rather than an access token or upstream token-profile JSON.
Save, run **Test connection**, enable and grant the tool, then run `artium-axi az-axi account list`.
Test each needed data-plane read separately using the enabled tool's help; a successful subscription list proves no blob, vault or registry access.
For registry catalogue access, run `artium-axi az-axi acr repository list --name <registry>`; test any needed image, tag or metadata reads separately because catalogue listing does not grant repository reads on ABAC-enabled registries.
While [Restrict commands](safety.md#restrict-commands) is on, named writes need `allowWrites: true` and a `subscriptions` list.
Keep `allowWrites` false there unless named writes are needed and the corresponding Azure roles are approved.
With the setting off, leave `subscriptions` out to let the Azure roles decide which scopes a named write may change, or keep a list to limit named writes to those subscriptions.
An empty list is refused, and **Test connection** reports it.
ARM API calls follow the separate [Raw API access boundary](safety.md#raw-api-access).

#### Microsoft Graph

On the app registration, open **API permissions > Add a permission > Microsoft Graph > Application permissions**.
Add `User.Read.All` for Artium's credential test and first user read, then have an authorized administrator [grant tenant-wide admin consent](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent).
For command families other than mail, add only the application permissions you intend to use, and grant admin consent again after changes.
Mailbox authorization uses the scoped Exchange roles below instead of Entra mail application grants.
Delegated permissions and interactive `User.Read` consent do not authorize this application flow.

| Optional read area | Graph application permissions |
| --- | --- |
| Groups and memberships | `GroupMember.Read.All`; `Group.Read.All` for richer group properties, `Member.Read.Hidden` for hidden memberships. |
| Applications, service principals and application consent | `Application.Read.All` |
| Devices | `Device.Read.All` |
| Organization metadata | `Organization.Read.All` |
| Directory roles | `RoleManagement.Read.Directory` |
| Conditional Access and policy reads | `Policy.Read.All` |
| Sign-ins, directory audits and authentication registration reports | `AuditLog.Read.All`; provisioning logs also need `Directory.Read.All`. |
| Risky users and service principals | `IdentityRiskyUser.Read.All`, `IdentityRiskyServicePrincipal.Read.All`, according to the command. |
| Risk detections and sign-in correlation | `IdentityRiskEvent.Read.All`; correlation also needs `AuditLog.Read.All` and Entra ID P1/P2. |
| Entitlement management | `EntitlementManagement.Read.All` |
| User authentication methods | `UserAuthenticationMethod.Read.All` |
| Access reviews | `AccessReview.Read.All` |
| Directory role eligibility and assignment schedules | `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.Read.Directory` |
| Privileged group eligibility | `PrivilegedEligibilitySchedule.Read.AzureADGroup` |
| Cross-tenant information | `CrossTenantInformation.ReadBasic.All` |
| Certificate authentication PKI | `PublicKeyInfrastructure.Read.All` |
| Multitenant organization | `MultiTenantOrganization.ReadBasic.All` or `MultiTenantOrganization.Read.All`, according to the operation |
| Identity providers | `IdentityProvider.Read.All` |
| Lifecycle workflows | `LifecycleWorkflows.Read.All` |

For other domains, use the pinned [Graph access and licence guidance](https://github.com/knowttl/mg-axi/blob/v0.1.21/docs/graph-coverage.md) and the command's permission requirements rather than granting every permission.

For mailbox opt-in, supported reads and writes, and mailbox selectors, see the [managed capability boundary](safety.md).
Grant no `Mail.*` or `MailboxSettings.*` application permissions in Entra: those grants combine with Exchange permissions and bypass the mailbox scope.
Keep `User.Read.All` for the credential test, which cannot verify mail authorization or scope.

| Mail operations | Scoped Exchange RBAC role |
| --- | --- |
| Folders, message lists, search, filters, conversations | Application Mail.ReadBasic |
| Message bodies, headers, attachment metadata, attachment saving and MIME export | Application Mail.Read |
| Mailbox settings, inbox rules and master categories | Application MailboxSettings.Read |
| Message and folder writes | Application Mail.ReadWrite |
| Rule and category writes | Application MailboxSettings.ReadWrite |

An Exchange administrator registers the application's service principal in Exchange Online, creates a management scope whose `MemberOfGroup` filter selects an owner-chosen mail-enabled group, then assigns only the required application roles to that service principal with that resource scope.
Use `New-ServicePrincipal`, `New-ManagementScope` and `New-ManagementRoleAssignment` following Microsoft's [RBAC for Applications procedure](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac).
Use the Enterprise application's service-principal object ID when registering it in Exchange, and confirm the group contains only the intended mailboxes.
Check an included and an excluded synthetic mailbox with `Test-ServicePrincipalAuthorization`; it bypasses the authorization cache, while runtime permission changes may take 30 minutes to two hours.
Do not create Application Access Policies, which RBAC for Applications replaces.
Live authorization and scope acceptance remain unverified by offline checks.
Licences still apply: PIM and risk/governance features can fail despite consent, and some commands support only delegated identities.
Do not add `User.Export.All` just to make a read-only setup pass; data-policy export is a write-class permission.

In the Graph credential form, choose `mode=application`, `cloud=commercial`, `auth=client-secret`, then enter `tenantId`, `clientId` and the secret value in `clientSecret`.
Profiles without `entra` are refused so existing Entra reads and credential tests remain available; see the [managed capability boundary](safety.md) for pack selection and Defender XDR hunting.
The app registration used by Artium requires `ThreatHunting.Read.All` with administrator consent; tenant acceptance remains unverified.
For a certificate, choose `auth=certificate`, enter the PEM in `privateKey` and its SHA-256 thumbprint in `thumbprintSha256`, leaving `clientSecret` blank.
Leave `allowDeviceCode`, `preview`, `sensitiveAreas` and `writes` at their defaults for the initial read-only setup.
Save, run **Test connection**, follow the [activation requirements](admin-guide.md#browser-administration), enable and grant the tool, then run `artium-axi mg-axi entra user list --limit 1`.
Credential setup does not establish acceptance for every upstream operation.
Hosted application mode acquires tokens silently; do not run upstream `auth login` or supply `--scopes` through Artium.

#### LDAP

Artium uses the [pinned npm release](../tools/package.json) of `@knowttl/ldap-axi` with stored simple-bind credentials, encrypted by the same credential store as the other tools.
The user's ambient Kerberos ticket belongs to their local login and is unavailable inside Artium's server-side isolated runner.
Artium therefore requires `auth=simple`; it does not accept a keytab or manage Kerberos ticket acquisition and renewal.
This keeps the directory identity explicit and its password rotation within the existing credential replacement flow.
The native Kerberos provider and its installation script are unnecessary for this authentication mode and remain disabled.

Obtain a dedicated directory identity with read access only, its bind DN and password, and a directory URL whose certificate can be verified.
At `/admin/tools/ldap-axi`, enter `url`, choose `auth=simple`, and enter `bindDn` and the password value in `bindPassword`.
Use `ldaps://<directory-host>:636` with `startTls` left at the default (unset) or explicitly `false`, or `ldap://<directory-host>:389` with `startTls=true`.
Saving an `ldaps://` URL with `startTls=true` is rejected with `INVALID_INPUT` and the message `startTls must be false for this URL.`
Plaintext simple bind, anonymous authentication, disabled certificate verification and caller-supplied connection or credential overrides are refused.
Saved credential-specific `caFile` PEM is displayed read-only and retained on edits for the same endpoint; use the certificate controls to replace or remove it.
For shared trust across tools, follow the [private CA runbook](runbook.md#tls-inspection-and-private-upstream-cas).
Stored `caFile` PEM preserves newlines through saving and private CA file materialization for each call.
Artium's CLI has no credential-save command.
Optional `base` limits the search context; otherwise the pinned tool discovers the directory's default naming context.
Optional `pageSize` is an integer from 1 to 1000, and `tlsMaxVersion=1.2` supports TLS 1.2-only endpoints while retaining verification.

Enter the password itself in the form, never a SecretRef or password-file path.
Save, run **Test connection**, enable the tool, grant it to a role, then run `artium-axi ldap-axi user list --limit 1` to check directory read permissions.
**Test connection** runs `auth status`, which performs one bind; failed credentials can count toward directory account lockout limits.
LDAP is read-only by design and has no editable native write settings.
The [pinned LDAP release](../tools/package.json) includes `computer list`, `computer show <identifier-or-dn>` and `server` reads through the same managed identity.
Computer reads use AD machine accounts or the upstream's stated LDAPv3 device fallback; `server` reports advertised rootDSE capabilities and limits.
The [LDAP inventory](../tools/inventories/ldap-axi.json) owns the supported commands, blocked overrides and resource requirements.
Local fake-directory and offline profile checks do not establish live directory acceptance.

#### Azure DevOps

Artium uses the [pinned](../tools/package.json) `@knowttl/ado-axi` fork without local package modifications.
See the [capability boundary](safety.md#write-gates-by-tool) for supported mutations, the host-managed native write switch and unsupported transfers.
At `/admin/tools/ado-axi`, enter `org`, optional `project`, choose `auth=pat`, and paste the PAT itself into `token`.
Organization-root URLs such as `https://dev.azure.com/<org>` and `https://<org>.visualstudio.com` normalize to the organization name.
Artium encrypts the PAT in its credential store and injects it through a private per-call profile and environment variable.
Do not enter a SecretRef or environment-variable name.
Create a dedicated PAT scoped to the organization with Work Items, Code and Build read permissions as needed for the commands you use.
Grant corresponding read-write permissions only for intended mutations; a write switch never grants Azure DevOps permissions.
For service principal authentication, choose `auth=client-secret` and enter `tenantId`, `clientId` and `clientSecret` instead of `token`.
Add the service principal as a user in the Azure DevOps organization, in the organization's Entra tenant, and grant the required project permissions before testing.
Artium acquires and caches an Azure DevOps access token with client credentials and supplies it through a restricted per-call `az` stand-in.
The stand-in answers only the pinned tool's Azure DevOps token request; no Azure CLI sign-in or device flow is used.
Save, run **Test connection**, enable the tool, grant it to a role, then run `artium-axi ado-axi project list --limit 1`.

While [Restrict commands](safety.md#restrict-commands) is on, named writes need **Allow writes**.
See [write-access administration](runbook.md#roles-credentials-and-health).
Artium classifies every command using the reviewed [ADO inventory](../tools/inventories/ado-axi.json), which binds the routing review to upstream source digests.
Artium manages `--org`, `--profile` and `--config`; those overrides and the top-level `config` and `update` commands are refused.
Use `--project` to select another project within the managed organization.
See the [raw API command reference](commands.md) for read and mutation syntax, body restrictions and server allow-list setup.
All commands refuse repeated flags, stdin and files.
Use `pipeline watch --timeout 50` or less to stay within the runner's call timeout.
See [audit action classification](admin-guide.md#audit-screen-and-api) and [write recovery](runbook.md#troubleshoot-a-failed-tool-call).
Local fake-service checks do not establish live organization acceptance.

#### GitHub

Artium bundles unmodified published gh-axi and GitHub CLI releases, pinned in [tools/package.json](../tools/package.json) and [gh-source.json](../tools/gh-source.json).
At `/admin/tools/gh-axi`, set `origin` to `https://github.com`, your `https://SUBDOMAIN.ghe.com` origin or your GHES HTTPS origin, choose `auth=token`, and paste the PAT into `token`.
One encrypted, admin-set credential is shared by every user granted this tool; upstream attribution and rate limits belong to that identity.
Use a dedicated machine account and follow the [credential rotation procedure](runbook.md#roles-credentials-and-health) when replacing its PAT.
Tokens only reach children through private environment injection and are scanned for output disclosure.
The admin API never returns the token.

Classic PAT setup uses `repo`, `read:org`, `gist`, `workflow` and `project` scopes for the supported operation set.
Classic `repo` scope grants upstream write access; review the separate [Artium write boundary](safety.md#write-gates-by-tool) before granting it.
Prefer a fine-grained PAT restricted to selected repositories and the corresponding contents, issues, pull requests, actions, discussions and projects permissions.
Fine-grained tokens cannot access every classic-token feature; permission failures are errors, never empty results.
Organization approval, SSO authorization and GHES token support depend on upstream policy and version.
See GitHub's [PAT guidance](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens).

For a shared bot identity, choose `auth=github-app` instead, enter your numeric `appId` and `installationId`, and paste the App's RSA PEM `privateKey`.
Register and install your own GitHub App on the managed host, selecting only the repositories and permissions it needs.
The key is encrypted in the credential store and never returned by the admin API or passed to gh; the output secret scanner covers both the key and minted tokens.
Artium signs a short-lived RS256 JWT and requests an [installation access token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) before a call.
Concurrent calls share an in-memory token cache keyed by credential identity, revision, grant selection and trust; cached tokens are reused until five minutes before the provider expiry or the one-hour lifetime cap, whichever comes first.
Saving or rotating the credential discards cached tokens; no installation token is persisted.
Optional `repositories` (repository names, up to 500) and `permissions` (a JSON map such as `{"contents":"read","issues":"read"}`) narrow the installation grant, never expand it.
GitHub rejects requests for repositories or permissions outside that installation; Artium never retries with a broader grant or another authentication method.
Omitting those fields uses the installation's existing selection and permissions.
For the planned read/write operation set, configure the App's corresponding contents, issues, pull requests, actions, discussions, projects and workflows permissions, with organization members read access where needed.
Artium's exact-operation write policy still applies even when the App has upstream write permissions.
Installation tokens act as the App bot and cannot use gists or user-only endpoints such as notifications; not every gh command supports installation authentication.
Those commands fail rather than falling back to a PAT.
To rotate, save a newly generated private key for the same App, test the credential, then revoke the old key in the App settings.
Changing the App or installation ID requires entering its key again.

Save, run **Test connection**, enable the tool and grant it to a role.
Try `artium-axi gh-axi repo list --limit 1`, then `artium-axi gh-axi issue list -R OWNER/NAME --limit 10`.
See the [supported GitHub boundary](safety.md) for repository selection, dashboard limitations and blocked operations.
The [reviewed inventory](../tools/inventories/gh-axi.json) owns the command allow-list, write tiers and upstream source digests.
Every upstream subcommand in a listed group must be admitted or blocked, and a test fails otherwise.
That test guards only the groups listed in [scripts/gh-inventory.mjs](../scripts/gh-inventory.mjs).
When regenerating the inventory for a new pinned gh-axi release, review the upstream command groups and add any new group to that list.
`api` accepts `[GET] <relative-path>` with optional output shaping; GraphQL, other methods, request fields, headers and input bodies are refused.

While [Restrict commands](safety.md#restrict-commands) is on, a GitHub write runs only when an administrator selected its exact operation.
The selection is made on **Safety limits** and persisted as `{"writes":{"allowWrites":true,"operations":["issue comment"]}}` in native settings.
The collaboration and repository tiers describe capabilities; selecting one operation never enables its siblings.
For exact operation names and tier membership, use the `effect: "write"` command entries and their `tier` fields in the [reviewed inventory](../tools/inventories/gh-axi.json).

Issue lock/unlock is unsupported because the pinned gh-axi requests the `locked` issue field, which the pinned GitHub CLI does not export.
A compatible published upstream release is required before these operations can be enabled.
Repository creation requires an explicit `OWNER/NAME`; unqualified and host-qualified names are refused.
Repository visibility changes are unavailable.
PR merge uses `--method merge|squash|rebase`.
Every project write requires `--owner OWNER`, or `--source-owner` and `--target-owner` for `project copy`, so recovery checks inspect the intended user's or organization's projects.
Project visibility changes are unavailable.
After an uncertain `project edit`, the recovery check `project view` shows the title and short description but not the README.
No admitted read exposes a project README: pinned gh-axi omits it from `project view`, the Projects REST resource has no README field and GraphQL is refused.
Confirm an uncertain README change in the GitHub web interface before repeating the write.
`issue subissue add|remove` accept numeric issue numbers within one repository.
For `project item-edit`, Artium uses this owner for confirmation and recovery; the mutation itself selects the item by ID.

Artium owns write preview and confirmation because upstream gh-axi has neither.
Run the intended command without `--confirm` to obtain a preview without starting gh-axi or minting an installation token.
Review the request, then repeat its exact arguments and stdin with `--confirm <returned-value>`.
Confirmation binds normalized arguments, recovery scope, input, credential identity/revision and write settings; changing any requires a fresh preview.
For example, preview `artium-axi gh-axi issue comment 42 -R OWNER/NAME --body "Reviewed comment"`, then repeat it with the returned confirmation.
Keep the command before its flags.
PR creation requires explicit title, body, base and head branches; local git sources remain unavailable.
Release creation accepts no asset paths.
`release upload TAG FILE...` reads each file on the client and sends it with the request, so it never reads server paths.
It accepts at most 8 distinct files, 1 MiB each and 4 MiB in total, rejects `#` labels and never replaces an existing asset.
Repeat the same files when confirming; their contents are part of the confirmation.
Gist creation requires `--public` or `--secret`, a `--filename` and piped content; a secret gist is unlisted, not private.
Gist edits accept inline descriptions or piped replacement content with `--filename`; local paths and file removal stay blocked.
Workflow `--field name=value` supports literal values; `@file` values are refused.
Deletes, `secret set`, `pr merge --admin`, `--delete-branch` and `api` non-GET remain refused for everyone.
An interrupted write or an ambiguous command failure, including a failed post-write read-back, returns `UNKNOWN_OUTCOME` with a scoped read-back command and is never automatically retried.
Known pre-mutation refusals retain their ordinary errors.
After `UNKNOWN_OUTCOME`, never retry blindly: execute the provided read-back command, inspect all relevant pages and reconcile GitHub audit evidence.
For project item edits, identify the project from the returned owner-scoped project list, then inspect its item list with the same owner; absence from a limited page does not establish failure.
For audit classification, see the [audit guide](admin-guide.md#audit-screen-and-api).
GitHub audit arguments redact titles, bodies, field values, search queries and confirmation values while retaining the command, repository and resource number.

GitHub.com and `*.ghe.com` use `GH_TOKEN`; GHES uses `GH_ENTERPRISE_TOKEN`, always with the managed host.
Callers cannot override the host or credential.
GitHub CLI telemetry, prompts and update notifications are disabled.
For private CAs, follow the [GitHub certificate trust exception](runbook.md#trusting-one-tool-from-the-administration-ui).

See the [supported GitHub boundary](safety.md) for why SSH keys are out of scope.
To add an instance with device flow, open the `gh-axi` **Instances** tab, enter the instance name and GitHub HTTPS origin, and choose **Connect with GitHub** in the **Add an instance with GitHub** card.
To connect an existing instance, open its detail page and choose **Connect with GitHub** or **Reconnect with GitHub**.
Approve the action and confirm your administrator identity if prompted.
Artium uses GitHub CLI's public OAuth client ID `178c6fc778ccc68e1d6a`, without a client secret or app registration, and requests `repo read:org gist workflow project`.
Enter only the code displayed by your own connection at the displayed GitHub verification URL.
The page shows the countdown, honours GitHub's polling interval and `slow_down`, and reloads after it saves the approved connection.
To stop a pending attempt, choose **Cancel connection**.
If the page says cancellation could not be confirmed, reload and check which credential is saved before trying again.
Denied, expired or unsupported flows require a new connection; GHES must support device flow for its GitHub CLI app, otherwise use a PAT or GitHub App.
Pending codes live only in server memory and disappear on restart; leaving the page stops polling.
Starting another connection replaces the deployment's pending connection.
The previous saved credential remains until authorization succeeds; concurrent credential or settings changes prevent stale approval from overwriting them.
On success Artium verifies the connected account, replaces the encrypted credential as a new revision, records a credential change without secrets, and requests the [post-connection health check](runbook.md#roles-credentials-and-health).
The connected account login is displayed, and the token is never returned to the browser or accepted through the ordinary credential editor.

These are **non-expiring OAuth tokens** appearing as **GitHub CLI** in GitHub Settings, Applications, Authorized OAuth Apps and organization OAuth policies.
Organizations restricting OAuth apps must approve GitHub CLI.
The broad scopes permit upstream writes even while Artium writes are off.
Use a dedicated machine account: these tokens share GitHub CLI's per-user/app/scope token budget with that account's other CLI logins, and GitHub can revoke old or inactive tokens.
Store and rotate them like every other secret: open the instance, choose **Reconnect with GitHub**, test the replacement, and revoke the old authorization in the account's GitHub settings when it is no longer needed.
Revoking GitHub CLI's authorization can affect that account's other CLI sessions too.
No refresh token is stored and no refresh code runs.
If a provider returns `expires_in`, Artium records the expiry and refuses calls at that time with `CREDENTIAL_EXPIRED`.
Revoked device-token authentication failures also return `CREDENTIAL_EXPIRED`; credential checks record this error and the instance page asks the administrator to reconnect.
Permission failures remain permission errors rather than expired-credential errors.
See GitHub's [device-flow protocol](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#device-flow).

#### AWX

Artium bundles the [pinned](../tools/package.json) `@knowttl/awx-axi` package without upstream modifications.
At `/admin/tools/awx-axi`, add an instance with the controller HTTPS `origin`, then open it.
Paste an existing personal access token into `token`, or choose password sign-in and enter a username and password.
Follow the [runbook password sign-in flow](runbook.md#roles-credentials-and-health).
See the [hosted credential contract](credential-standard.md#per-tool-host-facing-schemas) for token exchange, password handling and authentication failure guidance.
Enter the token itself, never a SecretRef, environment-variable name or file path.
Artium encrypts the token and injects a SecretRef through its private per-call profile.
Save, run **Test connection**, enable the tool and grant it to a role, then run `artium-axi awx-axi job list --limit 1`.
**Test connection** reads one job using the managed token and reports structured authentication, network and TLS diagnostics.
For private certificates and rotation, follow the [credential trust runbook](runbook.md#trusting-one-tool-from-the-administration-ui).
HTTP and TLS-verification bypasses are refused.

See the [AWX write boundary](safety.md#write-gates-by-tool) for write, destructive delete and security administration controls, required permissions and supported operations.
Use [browser administration](admin-guide.md#browser-administration) to change the controls and the [command reference](commands.md) for preview and confirmation behavior.
Artium manages origin, TLS and credential selectors, and refuses standalone auth login/logout, setup, config, profile and update commands.
See [client input handling](client-reference.md#command-surface-and-subcommands) for AWX structured values, protected local files and supported stdin forms.
See the [command reference](commands.md) for bounded waits and resuming with `job watch`.
For an interrupted write, inspect current state using the returned read-back guidance before retrying.
Local fake-service checks do not establish live controller acceptance.

#### Technitium DNS

The [reviewed Technitium inventory](../tools/inventories/technitium-axi.json) owns the pinned profile schema and command boundary; [tools/package.json](../tools/package.json) owns the package pin.
Enter a canonical HTTPS `origin`, `auth: token`, the token's actual `tokenKind` (`api`, `session` or `single-use`) and the token value in the managed credential editor.
Artium encrypts the value and supplies a private SecretRef for each invocation.
Changing the origin, authentication or token kind requires a replacement secret.
Saved `caFile` PEM is displayed read-only; use the certificate controls to replace or remove it.
**Certificate name to verify** edits `tlsServerName`, which selects the name verified by native calls, manual preflight and certificate inspection.
For writes while [Restrict commands](safety.md#restrict-commands) is on, and for writes that [Show secrets](safety.md#show-secrets) lists as limited or does not open, configure native `writes: {"allowWrites":true,"operations":["OP-057"]}` and separately enable Write permission with the exact host operation grants.
See the [write boundary](safety.md#technitium-dns).
The connection test uses authenticated `user session get`; the unauthenticated `status` read alone does not validate a token.

See [Technitium commands and result retrieval](commands.md#technitium-dns), the [supported capability boundary](safety.md#technitium-dns) and [result retention](runbook.md#retention-and-export).
Local fake-service checks do not establish live server acceptance.

#### Home Assistant

See the [reviewed Home Assistant inventory](../tools/inventories/ha-axi.json) for the pinned credential schema.
Enter a canonical HTTPS `origin` and the long-lived access token of a Home Assistant administrator account in the managed credential editor.
Artium encrypts the token and supplies a private SecretRef for each invocation.
To use a private CA, configure the server's [trusted CA bundle](runbook.md#tls-inspection-and-private-upstream-cas).
While [Restrict commands](safety.md#restrict-commands) is on, dedicated writes need the native settings `writes.allowWrites` and `writes.operations`, configured on the tool's **Safety limits** tab (or `PATCH /v1/admin/tools/ha-axi/write-access`) with the reviewed grant IDs from the inventory.
Set the selected instance to **Read/write** in the role editor.
Raw `api` and `ws` writes follow [Raw API access](safety.md#raw-api-access).

See [Home Assistant commands](commands.md#home-assistant) and the [supported capability boundary](safety.md#home-assistant).

#### Shodan

In the managed credential editor, set `auth: api-key`, `origin: https://api.shodan.io` and enter the API key in `apiKey`.
Artium encrypts the key and supplies an isolated private profile containing an environment SecretRef; callers do not configure local profiles or environment keys.
The hosted schema requires that fixed origin and API key authentication; `streamOrigin` is unavailable.
Configure the optional `sessions`, `scans`, `writes` and `exports` policy ceilings on the tool's Advanced tab.
With **Restrict commands** on, set the tool-wide native `allowedOperations` lists (`streams`, `scans`, `writes` and `exports`) with exact operation IDs from the reviewed inventory.
With it off, a configured policy block admits the reviewed operations in its category within its ceilings.
The [notifier credential grants](safety.md#restrict-commands) still use the stored write list.
The role model permits enabled stream operations at either **Read only** or **Read/write** and requires **Read/write** for scans, confirmed writes and exports, subject to instance locks and policy ceilings.
The [session policy schema](../src/shared/shodan-stream.ts) owns required quota fields and allowed ranges for concurrency, events, bytes, retention and leases.
The optional `scans` native setting sets `maxScanCredits` and `maxRequests` ceilings.
With **Restrict commands** on, targeted collection needs both operation IDs listed in the [scan command reference](commands.md#shodan) in their respective categories.
The optional `queries` native setting sets a `maxQueryCredits` ceiling on the `--query-credit-budget` of ordinary `search` and `domain` reads.
A call above the ceiling is refused with `INVALID_INPUT` and a denial audit row.
The initial check happens before the credential is read, and a second check before process start enforces changes made while the call waits.
Without the setting, only the upstream budget rules apply.
Set `maxQueryCredits` and `maxRequests` in the `writes` policy.
Use the operation IDs in the [confirmed write command table](commands.md#shodan-confirmed-writes) when configuring the stored write list.
For the `exports` list, use command IDs `CLI-005` (`download`) and `CLI-020` (`alert download`), kept distinct from the ordinary search operation `OP-003`, and in the `exports` setting set `maxQueryCredits`, `maxRequests`, `maxRecords`, `maxBytes` and `retentionSeconds` ceilings.
The [policy schema](../src/shared/shodan-stream.ts) owns the required fields and allowed ranges.
Each block is independent of `scans` and `sessions`, and its policy binding refuses a read-only instance or a missing effective operation permission.
The `exports` setting enables retained export jobs under its ceilings and retention; see the [write boundary](safety.md#shodan) for confirmed writes.
The [reviewed inventory](../tools/inventories/shodan-axi.json) owns the pinned upstream schema and command boundary; [hosted profile validation](../src/server/adapters/credential-profile.ts) owns these additional restrictions.
See [commands](commands.md#shodan), the [capability boundary](safety.md#shodan) and [explicit connection testing](runbook.md#roles-credentials-and-health).
Local fake-service evidence does not establish owner live acceptance.

#### Hybrid Analysis

Artium bundles `@knowttl/hybrid-axi` at the [reviewed package pin](../tools/package.json).
At `/admin/tools/hybrid-axi`, enter the API key itself into `apiKey`, never a SecretRef or file path.
The origin is fixed to `https://hybrid-analysis.com`; the published CLI sends the secret only in its `api-key` header.
Artium encrypts the key and supplies an environment SecretRef through its private per-call profile.
Save, run **Test connection**, enable the tool and grant it to a role, then run `artium-axi hybrid-axi quota`.
The credential test reads key level and submission quota; it does not prove permission for other resources.
Structured 403 failures preserve upstream key-level guidance and never become empty results.

Review the [Hybrid Analysis capability boundary](safety.md) before enabling operations.
The [inventory](../tools/inventories/hybrid-axi.json) owns supported operation names and reviewed command/source digests.
See [client input handling](client-reference.md#command-surface-and-subcommands) for local uploads and explicit JSON stdin, and the [shared API contract](../src/shared/api.ts) for bounded input.
Local fake-service checks do not establish live service acceptance.

## Azure Key Vault secret references

Any tool secret or API key saved through a tool's credential form or credential API can name a Key Vault secret instead of holding a local value.
This includes the secret fields inside `rest-axi` authentication.
SSH host credentials and sign-in provider credentials are separate stores and do not accept references.

| Reference | Meaning |
|---|---|
| `keyvault:secret-name` | Latest version in the default vault |
| `keyvault:vault/secret-name` | Latest version in the named vault |
| `keyvault:vault/secret-name#version` | One 32-character secret version |

`vault` is the name given to the vault entry in Artium, not necessarily the Azure resource name.
A value that starts with `keyvault:` in a secret field is always treated as a reference.
Values that do not start with it stay local and behave as before.
For certificate fields such as `privateKey`, store the PEM private key as the Key Vault secret, set the reference through the credential API and supply the matching thumbprint.
Set up vaults first as described in [Key Vaults](admin-guide.md#key-vaults).

Artium reads the value when a call needs it and keeps it in memory for at most the vault's cache time, five minutes by default.
Nothing fetched is written to disk.
Some tools need a value in a short-lived file, such as a Kubernetes client key, so fetched values are only used when `/tmp` is a `tmpfs` or `ramfs` mount.
The production container already mounts one as described in the [runbook](runbook.md#scope-and-prerequisites), with swap disabled.
On disk-backed temporary storage a call that needs a reference fails with `KEY_VAULT_FAILED` and the vault is not contacted, while local values keep working.
Tokens that an adapter already derived from a value keep their own lifetime.
When the vault is unreachable, authentication fails or access is denied, the call fails with `KEY_VAULT_FAILED` naming the vault and secret.
Artium never substitutes another value.

