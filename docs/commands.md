# Commands

This table follows the [CLI help registry](../src/cli/help.ts).
Tool reference links describe upstream commands; Artium controls availability, credentials and permissions.
See [client input handling](client-reference.md#command-surface-and-subcommands) for local file uploads and stdin selection.

| Command | Purpose |
| --- | --- |
| `artium-axi` | Show identity and available tools, with roles for full sessions or a delegation label for delegated sessions. |
| `artium-axi --help [<command>]` | Show client or tool-entry help; delegated home, tool and download discovery require authentication. |
| `artium-axi --version`, `-v`, `-V` | Print only the client package version without configuration or sign-in. |
| `artium-axi login --username <username> [--password-stdin | --password-file <path>]` | Sign in with a local account using protected password input. |
| `artium-axi login --sso` | Sign in through browser approval of the terminal code. |
| `artium-axi login --token-stdin` | Exchange a delegated token using protected stdin. |
| `artium-axi token create\|list\|revoke` | Manage delegated tokens. See [delegated tokens](client-reference.md#delegated-tokens) and [capability boundaries](safety.md#delegated-sessions). |
| `artium-axi passwd [--password-stdin | --password-file <path>]` | Change the account password, then sign in again. |
| `artium-axi logout` | Remove local tokens and attempt server-session revocation. |
| `artium-axi whoami` | Show identity, session expiry and server, with roles for full sessions or a delegation label for delegated sessions. |
| `artium-axi tools` | List granted enabled tools with status, pinned versions and the number of instances you can use. |
| `artium-axi tools show <tool>` | Show one available tool, its instances with status, read-only state and description, vetted upstream help and a first call using `--instance <name>` where supported; delegated sessions receive their permitted command list and an example. |
| `artium-axi tools show <tool> --json` | Print the tool and a `commandEffects` list of `{command, readOnly, destructive?}`, plus the permitted command list for delegated sessions. The text form adds a `neverWrites` line, and a `destructive` line where the inventory states that effect. See [command effects](#command-effects). |
| `artium-axi doctor` | Check the server, certificate, token, client version and cached tool health, including the server's category for each failed tool. |
| `artium-axi update` | Download and verify the server client, replace this file and retain a .bak backup; npm installs use npm instead. |
| `artium-axi download --operation <operation> --selector <selector> --type <type> --destination <absolute-new-path> [--transfer <id> --execute --confirm <exact-confirm>] [--sso]` | Preview or explicitly verify and save artifacts; see the [supported capability boundaries](safety.md) and `artium-axi download --help` for operations and guards. |
| `artium-axi setup --host <claude\|codex\|opencode\|pi> [--hook] [--force]` | Install skills for the signed-in account's granted tools and optional ambient context for Claude Code, Codex or OpenCode on Linux. |
| `artium-axi session-context` | Emit current tool grants without session identity, including instance selection guidance when needed, or an explicit unavailable diagnostic; exits 0 so hosts can deliver failure context. |
| `artium-axi unifi-axi [<args>]` | Read UniFi data and preview native writes; execute with exact confirmation and a stable request ID. |
| `artium-axi proxmox-axi [<args>]` | Use managed authentication for reads and JSON writes, with independent grants, native confirmation, private results and durable recovery. |
| `artium-axi proxmox-axi result take <operation> <id>` | Retrieve a one-time private result through `PROXMOX_AXI_RESULT_FD`; follow the [private delivery contract](client-reference.md#proxmox-private-results). |
| `artium-axi proxmox-axi stream limits` | Inspect authenticated host byte, staging, deadline and concurrency limits. |
| `artium-axi proxmox-axi stream -- transfer\|duplex <native arguments>` | Use [private managed byte channels](client-reference.md#proxmox-managed-streams) for reviewed transfers and console/migration operations. |
| `artium-axi technitium-axi [<args>]` | Read Technitium DNS data and use native confirmed writes with managed credentials and private result retrieval. |
| `artium-axi ha-axi [<args>]` | Read and administer Home Assistant (diagnostics, states, actions, events, automations, scripts, scenes, registries, helpers, dashboards) and send `api` and `ws` passthrough requests under [Raw API access](safety.md#raw-api-access); see [usage](#home-assistant). |
| `artium-axi shodan-axi [<args>]` | Read Shodan data, run a bounded stream session or perform confirmed writes with managed credentials; see [usage](#shodan). |
| `artium-axi gitea-axi [<args>]` | Read Gitea metadata, perform native writes with preview, confirmation and reconciliation, and send API passthrough writes under [Raw API access](safety.md#raw-api-access). |
| `artium-axi kubernetes-axi [<args>]` | Read Kubernetes resources, send [native passthrough writes](safety.md#kubernetes-reads) or use administrator-enabled [mutation and bounded byte workflows](safety.md#kubernetes-reads), caller-owned workspaces and managed credentials with pinned kubectl. |
| `artium-axi ssh-axi [<args>]` | Discover granted SSH hosts, check authentication and run [confirmed managed commands](#ssh). |
| `artium-axi --managed-session <command> [<args>]` | Supply and persist caller-owned sessions through private pipes; see `artium-axi --managed-session --help`. |
| `artium-axi --instance <name> <tool> [<args>]` | Select one named instance of a tool for this run, before the tool name; refused for `ssh-axi`, `rest-axi` (which takes the instance name as a positional argument), Proxmox `result`, Kubernetes `tunnel`, `credential` and workspace or session commands other than `workspace create` and `session start`, Shodan `radar` and stream session commands other than `preview` and `start`, and against servers that predate instances. |
| `artium-axi falcon-axi [<args>]` | Run Falcon commands with managed credentials; [tool reference](https://github.com/knowttl/falcon-axi#readme). |
| `artium-axi vectra-axi [<args>]` | Run Vectra commands with managed credentials and send API passthrough writes under [Raw API access](safety.md#raw-api-access); [tool reference](https://www.npmjs.com/package/@knowttl/vectra-axi). |
| `artium-axi az-axi [<args>]` | Run Azure commands with the managed identity; [tool reference](https://www.npmjs.com/package/@knowttl/az-axi). |
| `artium-axi mg-axi [<args>]` | Run Microsoft Graph commands with the managed identity; [tool reference](https://www.npmjs.com/package/@knowttl/mg-axi). |
| `artium-axi ldap-axi [<args>]` | Read directory data with the managed LDAP bind identity; [tool reference](https://www.npmjs.com/package/@knowttl/ldap-axi). |
| `artium-axi ado-axi [<args>]` | Run Azure DevOps commands with managed credentials; [tool reference](https://www.npmjs.com/package/@knowttl/ado-axi). |
| `artium-axi awx-axi [<args>]` | Inspect AWX automation with managed credentials; [tool reference](https://www.npmjs.com/package/awx-axi). |
| `artium-axi tenable-axi [<args>]` | Investigate Tenable One with managed API keys and send `raw write` passthrough writes under [Raw API access](safety.md#raw-api-access); [tool reference](https://www.npmjs.com/package/@knowttl/tenable-axi). |
| `artium-axi hybrid-axi [<args>]` | Investigate Hybrid Analysis with a managed API key and send API passthrough writes under [Raw API access](safety.md#raw-api-access); [tool reference](https://www.npmjs.com/package/@knowttl/hybrid-axi). |
| `artium-axi beyondtrust-axi [<args>]` | Inspect BeyondTrust PM Cloud Endpoint Privilege Management with managed credentials; [tool reference](https://www.npmjs.com/package/@knowttl/beyondtrust-axi). |
| `artium-axi checkpoint-axi [<args>]` | Investigate Check Point Email Security with managed regional credentials; [tool reference](https://www.npmjs.com/package/@knowttl/checkpoint-axi). |
| `artium-axi gh-axi [<args>]` | Read and update GitHub data with managed credentials; [tool reference](https://www.npmjs.com/package/gh-axi). |

The leading `--instance` selects the server-side credential instance and is not forwarded to the tool.
Flags after the tool name belong to the tool, including `mg-axi`'s native `--instance` flag.
With managed sessions, put `--instance <name>` after `--managed-session` and before the tool name.
If an older server rejects the instance field, upgrade the server to a version that supports named tool instances.

For a bodyless Kubernetes API DELETE, use `artium-axi kubernetes-axi native -- delete --raw=<path>` with an absolute API path such as one starting with `/api/`.
See the [Kubernetes native write boundary](safety.md#kubernetes-reads) for route restrictions and guarded alternatives.

Kubernetes workspace and byte-session commands have local help through `artium-axi kubernetes-axi workspace --help` and `session --help`.
Use the leading `--instance <name>` with `workspace create` or `session start` to select a cluster; later commands use the returned ID.
Use `workspace create <directory>` to upload a regular file tree with immutable byte counts and digests.
Use `session start exec -- exec <pod> -- <command>` for bounded execution, or add `--workspace <id>` and use `workspace:<path>` in a native file argument.
Mutation starts return a native preview; inspect it and run `session confirm <id> --digest <exact-digest>` without adding a second generic confirmation.
Read sessions start immediately: use `session start logs -- logs <pod> --follow` or `session start watch -- get pods --watch-only` without confirmation.
`session show <id> --wait` reports the final remote exit code, while `session output <id> --after <sequence> --wait` retrieves bounded stdout/stderr chunks with sequence and byte offsets.
Use `--stdin-file <file>` for at most 512 KiB of inline input, or `--input-workspace <id> --input-path <path>` for a staged input artifact up to 100 MiB.
For copy, use `session start cp --workspace <id> -- cp workspace:<path> <pod>:/absolute/path` or `session start cp -- cp <pod>:/absolute/path artifact:<path>`, then confirm the returned digest.
Copy requires `tar` in the container.
For forwarding use `session start port-forward -- port-forward <pod> 0:<remote-port>`, inspect the preview and confirm its exact digest.
Use `session show <id> --ready` to await native readiness, then `tunnel <id> --port <remote-port>` to bind a local 127.0.0.1 listener.
The tunnel prints each remote port and its assigned local port; connect to that local port.
Repeat `--port` for up to eight distinct approved remote ports; Ctrl+C closes local listeners without replaying the remote operation.
Cancel the session explicitly when finished.
With administrator Allow writes and `acquireCredential: true`, use `prepare -- create token <service-account> --duration 600s`, preview and exact-digest confirmation to obtain a protected result reference.
Use `credential <result-id> --credential-fd <fd>` with an already open private writable pipe or socket numbered 5 or higher.
Only that pipe receives token bytes; public output reports metadata.
References bind the issuing sign-in family and can be consumed once; see the [retention runbook](runbook.md#retention-and-export) for expiry and uncertain issuance or delivery recovery.
`session artifact <id> <path> --output <absolute-file>` and `workspace download <id> <path> --output <absolute-file>` save exact bytes with verified hashes into a new file in a private directory.
See the [Kubernetes capability boundary](safety.md#kubernetes-reads) for workspace access and session grants, and the [delegated scope rules](safety.md#delegated-sessions) when selecting these commands for a temporary token.
Use `session list` to recover a lost start reply and identify its instance, `session cancel <id> --confirm` to stop work and discard results, and `workspace delete <id>` to remove staged files.
No command automatically reconnects, replays an uncertain operation or resumes after a server restart.

Preview Falcon traffic inspection exclusion removal with `artium-axi falcon-axi identity traffic-exclusion remove 192.0.2.10,192.0.2.11`.
After reviewing the preview, repeat the command with `--execute --confirm '<confirm>'` using the exact value it returned.
Run a caller-written Identity Protection mutation with `artium-axi falcon-axi identity graphql --query @mutation.graphql --variables '<json>'`.
Use `artium-axi falcon-axi raw write --help` for the raw request flags.
See the [Falcon capability boundary](safety.md#azure-falcon-and-vectra-reads) for grants, dispatch and result interpretation.

For Azure DevOps, the [reviewed ADO inventory](../tools/inventories/ado-axi.json) owns accepted commands, aliases and flags; see the [capability boundary](safety.md#write-gates-by-tool) for permissions and unsupported transfers.
Use `artium-axi ado-axi query run <saved-query-id-or-path>` for saved queries, and `area list` or `iteration list` for classification paths.
`artium-axi ado-axi work-item list --fields id,title,Custom.EventSeverity` selects aliases and field reference names; its count reports items shown, not an exhaustive match total.
`artium-axi ado-axi work-item get 42 --full` includes non-System fields keyed by reference name under `fields`; extra text fields remain truncated at 1200 characters.
Read the current revision with `work-item get 42` before `work-item delete 42 --if-rev <rev>` or `work-item link remove 42 --index <index> --if-rev <rev>`; obtain relation indexes from `work-item link list 42`.
Deletion moves the item to the recycle bin unless `--destroy --confirm-destroy` is also supplied.
The deletion revision check is a preflight read, not an atomic compare-and-swap; another writer can change the item before DELETE.
Run commands with `--help` for pipeline, repository, policy and audit-read selectors and native confirmation flags.
Duplicate flags, missing flag values, invalid boolean values, extra positionals and incorrect API path counts return `INVALID_INPUT` with a reason and a usage hint.
See [Azure DevOps pipeline artifacts](#azure-devops-pipeline-artifacts) for listing and retrieving run artifacts.

`artium-axi ado-axi wiki list` and `artium-axi ado-axi wiki page get --wiki <id|name> --path <page>` read wikis and pages.
`wiki page create` and `wiki page update` take page text only through `--content`; `--file` is refused.

Sending a raw API request requires the separate [Raw API permission](safety.md#raw-api-access).
`artium-axi ado-axi api <relative-path>` defaults to GET without a body; add `--paginate` on GET to follow continuation tokens for JSON responses, without `--raw`.
Use `--fields` with a JSON response to select comma-separated fields, for example `artium-axi ado-axi api _apis/projects --no-project --fields id,name`.
Field selection applies to each item in an array or a `value` collection, or to the response object for a single resource.
A `value` collection keeps its surrounding metadata.
Use `--fields` without `--raw`.
An unknown raw GET route can return `NOT_FOUND` after an HTTP 404 or when Azure DevOps serves a sign-in page despite a working credential.
The path hint checks the organization-level REST API with `_apis/projects --no-project`, bypassing both the default project and any `--project` override from the failing request.
When the instance is known, the hint includes its selector, as in `artium-axi --instance <instance> ado-axi api _apis/projects --no-project`.
For a write, use `artium-axi ado-axi api _apis/wit/workitems/42 -X PATCH --content-type json-patch --body '[{"op":"add","path":"/fields/System.Title","value":"Synthetic title"}]' --no-project`.
Select POST, PATCH, PUT or DELETE with `-X <method>`, `--method <method>` or a positional method before the path; if both forms are supplied, they must agree.
Writes require [Raw API access](safety.md#raw-api-access) in `read-writes` mode but not administrator Allow writes, and must match an administrator [write route pattern](admin-guide.md#server-settings-and-custody) when any are configured.
The path is relative to the managed organization and selected project, or organization only with `--no-project`.
Writes refuse `--host` and `--query`; use `--api-version` for the REST version.
The required `--body` must be valid JSON within [the adapter's `ADO_API_BODY_MAX_BYTES` limit](../src/server/adapters/ado-api.ts), measured in UTF-8 bytes including whitespace, and the [shared argument limit](client-reference.md#command-surface-and-subcommands) also applies.
If you use `--body=<json>`, the `--body=` prefix counts toward the argument limit.
A malformed JSON body returns `INVALID_INPUT` before any Azure DevOps request and reports a zero-based UTF-16 offset and one-based line and column without printing the body.
`artium-axi ado-axi api <METHOD> <path> --help` shows managed API usage without requiring a body.
The gateway returns native ADO help for the same tool arguments.
See [Raw API access](safety.md#raw-api-access) for help permissions.
`--content-type` accepts `json`, `json-patch` or `merge-patch`, or their media types `application/json`, `application/json-patch+json` or `application/merge-patch+json`.
GET refuses `--body` and `--content-type`, and continues to accept `--host` and `--query`.
See [audit decision records](admin-guide.md#audit-screen-and-api) for mutation journaling.

Vectra and Hybrid Analysis use `api <post|put|patch|delete> <path>` with inline JSON in `--body` when needed.
Hybrid Analysis also accepts a JSON object in `--form` for form fields.
Tenable uses `raw write --method <method> --path <path>` and takes JSON bodies through `--body-file <file>` or `--body-file -` for caller stdin.
See [Raw API access](safety.md#raw-api-access) for permissions and the [route pattern guide](admin-guide.md#server-settings-and-custody) for path matching.

The [full client reference](client-reference.md#command-surface-and-subcommands) describes help, delegated discovery, forwarding and supported input.
GitHub PR details support field selection, for example `artium-axi gh-axi pr view 42 -R OWNER/NAME --fields number,title,mergeStateStatus,body`.
Managed GitHub writes reject upstream `--body-file` with `FLAG_BLOCKED`, including `--body-file -`.
Use inline `--body` for supported writes and `--notes` for release creation and edits.
The [reviewed GitHub inventory](../tools/inventories/gh-axi.json) owns the accepted command and flag boundary.

For AWX, the [generated parity matrix](awx-parity-matrix.md) compares pinned upstream commands and flags with the reviewed Artium boundary.
Under the [AWX write gates](safety.md#write-gates-by-tool), use `--dry-run` to preview a named configuration command, then `--confirm` to execute it.
Configuration commands without `--help`, `--dry-run` or `--confirm` are refused; operational commands without `--confirm` remain previews.
Named command previews are read-classified, and `--dry-run` takes precedence over `--confirm`.
Raw `api` writes have separate [permissions and preview rules](safety.md#raw-api-access).
Delegated read-only sessions refuse previews of commands classified as writes, including AWX configuration previews.
Run a command with `--help` for its reviewed flags and required AWX resource permissions.
AWX `--help` returns native help before private input handling; unused structured values are ignored and local input files are not read.
AWX `api post`, `put`, `patch` and `delete` send immediately and take no `--dry-run` or `--confirm`; for example, `artium-axi awx-axi api post jobs/42/cancel/` sends the request once under [Raw API access](safety.md#raw-api-access).
Supply any AWX raw request body through an uploaded `--body-file`.
Use `artium-axi awx-axi user token-create` for token issuance and protected delivery.
See its [scope and managed equivalents](awx-parity.md) for client-local exceptions and planned delivery slices, and the [write boundary](safety.md#write-gates-by-tool) for current permissions.

Host and group mutations use canonical inventory commands: `host-create`, `host-edit`, `group-create`, `group-edit`, `group-add-host`, `group-remove-host`, `group-add-child` and `group-remove-child`.
Use these spellings in place of upstream nested aliases such as `inventory group add host`.
Create a host with `artium-axi awx-axi inventory host-create synthetic-host --inventory 7 --variables @host.yml --dry-run`, then replace `--dry-run` with `--confirm`.
For inline JSON/YAML and `--variables @local-file` handling, see [AWX structured inputs](client-reference.md#command-surface-and-subcommands).
Associate a host with `artium-axi awx-axi inventory group-add-host 42 --host 43 --confirm`, or a child group with `artium-axi awx-axi inventory group-add-child 42 --child 44 --confirm`; the matching `group-remove-host` and `group-remove-child` commands remove membership while preserving the resources.
Inspect the resulting state with `host show`, `group show`, `inventory hosts` or `inventory groups`; these reads remain available when writes are disabled.

Inventory creation and editing use `inventory create` and `inventory edit` with private `--variables` input.
For sources, use canonical `inventory source-create` and `inventory source-edit` with `--source-vars`, `--source-project` and `--credential` as needed.
Both accept `--update-on-launch`; editing also accepts `--no-update-on-launch`.
For example, preview `artium-axi awx-axi inventory source-create synthetic-source --inventory 7 --source scm --source-project 8 --credential 9 --source-vars @source.json --dry-run`, then replace `--dry-run` with `--confirm`.
Use `inventory source-credential-add` or `inventory source-credential-remove` with `--credential` for credential associations.
Use `inventory source-notification-add` or `inventory source-notification-remove` with `--notification-template` and `--event started|success|error` for notification associations.
Delete resources with `inventory delete <id|name>` or `inventory source-delete <id|name>`, using the same preview and confirmation flow.
Inspect state with `inventory show`, `inventory sources`, `inventory-source list`, `inventory-source show` and `inventory updates`; these reads remain available with writes disabled.
`inventory-source show` includes redacted configuration and update history.
`inventory sync <source-id|name>` targets a source, supports preview and confirmation, and accepts `--wait` to wait for completion.

Create a project with `artium-axi awx-axi project create synthetic-project --organization 7 --scm-type git --scm-url https://scm.example/repo --scm-branch main --credential 9 --dry-run`, then replace `--dry-run` with `--confirm`.
Use `project edit <id|name>` with the same SCM flags to update it; see [client input handling](client-reference.md#command-surface-and-subcommands) for URL file input and the [AWX safety boundary](safety.md#write-gates-by-tool) for URL restrictions and credential guidance.
`project sync <id|name> --confirm` starts an update; add `--wait` to wait for completion.
Inspect it with `project updates <id|name>` and `job stdout <update-id> --type project-update`, optionally using `--tail` or `--lines`.
`job stdout <id> --download <name>` delivers the whole redacted log as a protected `result.path` in the decoded tool stdout; retrieve it with an authenticated GET under the [AWX result security boundary](safety.md#write-gates-by-tool).
The name only labels the result: use 1-64 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit.
Downloads cannot combine with `--tail`, `--lines`, `--full` or `--ansi`; see [result limits and recovery](runbook.md#retention-and-export) for oversized or unavailable logs.
The pinned `awx-axi` accepts `--fields` on 17 list commands, `--full` and `--ansi` on `job stdout`, and `--type` on `job events` but applies its fixed output, so Artium admits them as no-ops for parity.
Waits (`job watch`, and `--wait` on launch and sync commands) last at most 50 seconds within the runner lifetime; omit `--timeout` for that default, larger values are refused, and `job watch <id>` resumes a wait that ended early.
Project notification associations use `project notification-add|notification-remove <id|name> --notification-template <id|name> --event started|success|error` with the preview and confirmation flow.
`project copy <id|name> --name synthetic-copy` and `project delete <id|name>` use that flow too.
Project list/show and updates remain available with writes disabled; after an unknown write outcome, follow [AWX recovery guidance](runbook.md#retention-and-export) and reconcile list/show before retrying, including the new name after a rename.

Credential creation accepts a private JSON object of credential inputs: `artium-axi awx-axi credential create synthetic-machine --credential-type Machine --organization 7 --inputs-file machine.json --dry-run`.
Replace `--dry-run` with `--confirm` to create it; AWX validates the credential type and permissions.
Use `credential edit <id|name> --inputs-file machine.json --dry-run` to preview an input update, or `--inputs-file -` on credential create/edit to read bounded stdin.
Keep SSH keys and passwords in the protected file or stdin, never command arguments.
`team credential-create <team-id|name> --name synthetic-machine --credential-type Machine --inputs-file machine.json --dry-run` previews team credential creation using an uploaded file; this upstream command does not accept stdin.
`credential copy <id|name> --name synthetic-copy --dry-run` previews a controller-side copy without downloading its secrets.
For each preview, replace `--dry-run` with `--confirm` to execute under the [AWX write gates](safety.md#write-gates-by-tool).
For unknown outcomes, follow [AWX recovery guidance](runbook.md#retention-and-export).
Credential list/show remain available with writes disabled and return metadata without credential inputs.

Create or edit templates and workflows with `template create|edit` or `workflow create|edit`, using `--extra-vars @variables.yml` for private JSON/YAML variables.
Preview each change with `--dry-run`, then replace it with `--confirm`.
Templates support `credential-add|remove`, `label-add|remove`, `instance-group-add|remove` and `notification-add|remove` associations.
Workflows support label and notification associations; notification events are `started`, `success`, `error` and, for workflows, `approval`.
For example, attach a machine credential with `artium-axi awx-axi template credential-add 42 --credential 7 --confirm`, then launch the configured connectivity playbook with `artium-axi awx-axi template launch 42 --confirm`.

Manage editable workflow graphs with `workflow node-create`, `node-edit`, `node-link`, `node-unlink` and `node-add-approval`.
Node create/edit accept private `--extra-vars` plus template, inventory, limit, branch, job type, tags and verbosity inputs.
For example, preview `artium-axi awx-axi workflow node-create 42 --template 7 --inventory 8 --extra-vars @node.json --dry-run`.
Link nodes with `workflow node-link 51 --to 52 --on success --confirm`; `node-unlink` removes that edge, and `--on` also accepts `failure` or `always`.
Use `node-credential-add|remove`, `node-label-add|remove` and `node-instance-group-add|remove` for node associations.
`workflow node-add-approval 52 --name synthetic-approval --timeout 300 --dry-run` previews an approval template on an existing node.
Inspect editable graph state with `workflow template-nodes <workflow-id|name>` and `workflow template-node <node-id>`, including after an unknown write outcome; these reads remain available with writes disabled.
`workflow nodes` inspects nodes of an executed workflow run.

Create a schedule with `artium-axi awx-axi schedule create synthetic-daily --template 7 --rrule 'DTSTART:20270101T000000Z RRULE:FREQ=DAILY' --extra-vars @schedule.yml --dry-run`, then replace `--dry-run` with `--confirm`.
Schedule create/edit accept private JSON/YAML extra variables, `--inventory`, `--limit`, `--job-tags` and `--skip-tags` when the template permits the corresponding launch prompts.
See [structured input handling](client-reference.md#command-surface-and-subcommands) for protected local files and response redaction.
Use `schedule edit <id|name> --enabled|--disabled` with the same preview and confirmation flow to change its enabled state; omitting `--rrule` preserves the recurrence rule.
Schedules support `credential-add|remove`, `label-add|remove` and `instance-group-add|remove`, using `--credential <id|name>`, `--label <id>` and `--instance-group <id>` respectively.
Inspect timing and enabled state with `schedule show <id|name>` and `schedule list`; these reads remain available with writes disabled.
The pinned upstream show/list output does not expose extra variables or association membership.
After an unknown write outcome, follow [AWX recovery guidance](runbook.md#retention-and-export) and reconcile the schedule through list/show before another mutation.

Create an execution environment with `artium-axi awx-axi execution-environment create synthetic-runner --image registry.example/automation/runner:stable --dry-run`, then replace `--dry-run` with `--confirm`.
Create/edit accept `--name`, `--image`, `--description`, `--organization <id|name>`, `--pull <policy>` and `--credential <id|name>` for an existing AWX registry credential.
Registry passwords and tokens belong in AWX credentials, never in image references or command arguments.
Both ordinary image configuration and credential attachment follow the [AWX write boundary](safety.md#write-gates-by-tool).
Inspect images and associated templates with `execution-environment list` and `execution-environment show <id|name>`; reads remain available with writes disabled.
The pinned upstream read output does not expose the attached registry credential or pull policy.
After an unknown create or rename outcome, follow [AWX recovery guidance](runbook.md#retention-and-export).

Create or edit organizations with `organization create|edit`, using `--name`, `--description`, `--max-hosts` and `--default-environment <id|name>`.
Organization associations use `user-add|remove`, `admin-add|remove`, `team-add|remove`, `galaxy-credential-add|remove`, `instance-group-add|remove`, `execution-environment-add|remove` and `notification-template-add|remove` with the matching resource flag.
Admin associations use `--user`; Galaxy credential associations use `--credential`.
Use `organization notification-add|remove` with `--notification-template` and `--event started|success|error` for event-specific notifications.
For example, preview `artium-axi awx-axi organization admin-add 42 --user 7 --dry-run`, then replace `--dry-run` with `--confirm`.

Create a notification template with `artium-axi awx-axi notification-template create synthetic-webhook --organization 7 --notification-type webhook --configuration-file configuration.json --messages-file messages.json --dry-run`, then replace `--dry-run` with `--confirm`.
Update it with `notification-template edit <id|name>` and the same configuration flags; `--config-file` is a synonym for `--configuration-file`.
Configuration and messages files must contain JSON objects and are uploaded privately; keep tokens, passwords and message secrets in protected local files, never command arguments.
Both preview and execution require the tenant writes switch; execution also requires AWX permission, confirmation and audit.
Use `notification-template test <id|name> --dry-run`, then `--confirm`, to send a test notification under the same switch.
Inspect templates and deliveries with `notification-template list|show` and `notification list|show`; reads remain available with writes disabled, and list commands retain `--limit`, `--all` and `--max-rows` pagination.
After an unknown create or rename outcome, follow [AWX recovery guidance](runbook.md#retention-and-export).

Create or edit teams with `team create|edit --name synthetic-team --organization <id|name> --description <text>`, supplying the existing team ID or name after `edit`.
Use `team user-add|remove <team-id|name> --user <id|name>` for membership.
Create users with `user create synthetic-person`, or edit them with `user edit <id|username>`.
Both accept `--username`, `--first-name`, `--last-name`, `--email`, `--is-superuser` and `--is-system-auditor`; editing also accepts `--no-superuser` and `--no-system-auditor` to remove those privileges.
Passwords use a protected local `--password-file password.txt` or bounded stdin with `--password-file -`, never command arguments.
Grant or revoke a role with `role grant|revoke <role-id|name> --user <id|username>` or `--team <id|name>`.
These writes, including membership removals and privilege changes, require the grants and `--dry-run` / `--confirm` flow described in the [AWX write boundary](safety.md#write-gates-by-tool).
Inspect current state with organization, user and team list/show commands, `team users`, `role users` and `role teams`; these reads remain available with writes disabled.
The pinned upstream organization read output does not enumerate association membership.
After an interrupted user rename, follow [AWX recovery guidance](runbook.md#retention-and-export).

Revoke an upstream PAT with `artium-axi awx-axi user token-revoke <numeric-token-id> --dry-run`, then replace `--dry-run` with `--confirm`.
This explicit revoke flow is the managed logout equivalent; raw `auth logout` directs callers to it.
See the [AWX security boundary](safety.md#write-gates-by-tool) for authorization and managed-account behavior, and [recovery guidance](runbook.md#retention-and-export) for token lookup limitations.

Create a PAT with `artium-axi awx-axi user token-create <user-id|username> --scope read|write --dry-run`, then replace `--dry-run` with `--confirm`.
AWX issues it for the account Artium signs in with, whatever user you name.
Confirmed creation returns token metadata and a protected `result.path` in the decoded tool stdout.
Save the result bytes through an authenticated GET to that path using the requesting caller's Artium bearer session, keeping authentication headers in protected input rather than process arguments.
Follow the [AWX security boundary](safety.md#write-gates-by-tool) for retrieval scope, expiry and one-time consumption, and [AWX recovery guidance](runbook.md#retention-and-export) if delivery fails.

Create hosts in bulk with `artium-axi awx-axi inventory host-bulk-create --inventory <id|name> --hosts-file hosts.json --dry-run`, where the file is a JSON array of host objects, then replace `--dry-run` with `--confirm`.
Each host requires a `name`; optional `variables` must be JSON/YAML text, not an object or array, for example `[{"name":"synthetic-host","variables":"{\"ansible_host\":\"192.0.2.10\"}"}]`.
Delete hosts in bulk with `artium-axi awx-axi inventory host-bulk-delete --hosts-file ids.json --dry-run`, where the file is a JSON array of numeric host IDs, then replace `--dry-run` with `--confirm`.
Both require the [AWX write and destructive delete controls](safety.md#write-gates-by-tool), and previews hide the file contents.
See [bulk outcome recovery](runbook.md#retention-and-export) for partial or interrupted operations and readback before retrying.

## Azure DevOps pipeline artifacts

Use `artium-axi ado-axi pipeline runs artifact list <run-id>` to find the artifact name.
Use `artium-axi ado-axi pipeline runs artifact download <run-id> --name <name>` to request its ZIP.
Download uses the configured default project or the project name or ID passed with `--project`.
The project must be one nonblank value without path separators or the special segments `.` and `..`.
The projection flags `--full` and `--fields` apply to `artifact list` only.
Send an authenticated GET to the protected `result.path` in the decoded tool stdout using the requesting caller's Artium bearer session.
See the [result security boundary](safety.md#write-gates-by-tool) and [recovery guidance](runbook.md#retention-and-export).

## Technitium DNS

Run `artium-axi tools show technitium-axi` for admitted commands and each command with `--help` for its required selectors.
For native write inputs, pass `--input-file <absolute-private-file>` containing the package's typed JSON envelope (`parameters`, optional `baseline`, `upload` and `encoding`).
The client uploads the file privately; native `upload.file` and app `parameters.config.file` paths refer to local private files whose bytes are uploaded with the envelope, never server paths.
Files must be owned regular files with mode 0600, without symlinks; limits are 1 MiB per file, 4 MiB total and eight files per request.
Operation secrets use explicit `TECHNITIUM_INPUT_*` environment SecretRefs or private local file SecretRefs; the client resolves them into the private envelope's `secrets` map, limited to 64 KiB total.
Direct API callers supply that map and uploaded logical asset names explicitly; the server never resolves caller-selected environment names or file paths.
With both exact grants enabled, preview `artium-axi technitium-axi allowed add --input-file <absolute-private-file> --json`, then repeat the same input with `--execute --confirm <preview.digest>`.
Keep the original input and confirmation for `--reconcile <audit-id> --confirm <original-digest>` where native reconciliation is supported; see [recovery and journal custody](runbook.md#retention-and-export).
`dns-client resolve` uses the same typed input and native preview/confirmation flow; only `parameters.import: true` requires the `OP-077.import` write grant.
Successful write executions return native response bytes through the same private result retrieval used by reads; preview receipts remain public protocol metadata.
Native boolean parameters take explicit `true` or `false` values; `--include-zones` also accepts the native empty selection.
Successful authenticated reads return their normal safe projection and an operation-bound `result` reference.
For JSON reads, result downloads contain only the package's redacted projection, encoded as JSON or TOON according to the invocation's `--json` flag; native text, CSV and ZIP downloads contain the exported bytes.
Retrieve `result.path` once with an authenticated GET to the Artium server using an Artium bearer token for the same user, with a current tool grant and the same credential revision.
This retrieval is separate from `artium-axi download`; the CLI does not automatically save the result.
Failed or incomplete reads remain failures; do not infer empty data.
If a write outcome is unknown, follow the [recovery guidance](runbook.md#retention-and-export).
For authentication or managed-configuration failures, ask an administrator to update the stored credential and connection settings.
See the [capability boundary](safety.md#technitium-dns) and [retention, limits and retrieval failures](runbook.md#retention-and-export).

## Home Assistant

Run `artium-axi ha-axi status` or `artium-axi ha-axi doctor` for a bounded check.
With a full session, `artium-axi ha-axi help` shows native help with effects for commands admitted by the hosted inventory.
With a delegated session, the CLI's global help lists the effective commands across the token's usable instances, including when `--instance` is supplied.
Run `artium-axi ha-axi <command> --help` from an admitted command to see native global help, filtered to the effective commands for the selected instance in a delegated session.
Managed reads cover diagnostics (`config check`, `logs list`, `repairs list`, `integrations list`, `template render`, `history get`, `logbook list`), states, actions, automations, scripts, scenes, registries, helpers and dashboards.
Dedicated writes (`states set`, `actions call`, `events fire`, `automations`, `scripts`, `scenes`, `registries`, `helpers` and `dashboards`) preview without `--execute`, then run with `--execute --confirm <digest>` and an optional `--request-id <id>` under the [write grants that apply](safety.md#restrict-commands) and the native intent journal.
Send a REST request with `artium-axi ha-axi api GET states` or `artium-axi ha-axi api POST services/light/turn_on --body-file ./body.json`.
Use a separate `--query 'name=value'` flag for each REST query parameter.
Send one WebSocket command with `artium-axi ha-axi ws get_states` or `artium-axi ha-axi ws call_service --payload-file ./payload.json`.
The client uploads the local body or payload file privately.
Stdin input is unavailable.
For an uncertain write, follow the [recovery guidance](runbook.md#troubleshoot-a-failed-tool-call).
For authentication or managed-configuration failures, ask an administrator to update the stored credential.
See the [capability boundary](safety.md#home-assistant).

## Shodan

Run `artium-axi shodan-axi info` for API plan and credit information or `artium-axi shodan-axi account profile` for the account profile.
The bare `artium-axi shodan-axi` also performs the account-information read.
These reads accept `--json` and `--help`; `--help` shows bounded hosted discovery without an account read.
For host investigation, counts, search and domain lookups:

```sh
artium-axi shodan-axi host 192.0.2.1 --json
artium-axi shodan-axi count 'port:443' --json
artium-axi shodan-axi search 'port:443' --allow-operation OP-003 --query-credit-budget 1 --json
artium-axi shodan-axi domain example.test --allow-operation OP-040 --query-credit-budget 1 --json
```

Use `artium-axi shodan-axi host --help` or `search --help` for command-specific flags.
See the [supported boundary](safety.md#shodan) for available read families and credit requirements.
Use `artium-axi shodan-axi version` to print the packaged version or `version --help` for help; `version` does not accept `--json`.
For a targeted scan, use `artium-axi shodan-axi scan submit --help` and ask an administrator to grant the required scan operations and budgets.
Preview with `artium-axi shodan-axi scan submit 192.0.2.1 --allow-operation OP-009 --scan-credit-budget 1 --max-requests 1 --json`.
Preview the exact arguments first, then repeat them with `--execute --confirm <token>`.
To collect, change the operation flag to `--allow-operation OP-009,OP-046` and add `--wait 30 --limit 10 --max-bytes 4096 --idle-timeout 10000 --accept-unknown-cost` to both preview and execution.
`--wait` is in seconds; `--idle-timeout` is in milliseconds.
Omitting `--wait` or setting it to zero submits without collection.
Collection opens the banner stream before submitting and applies the administrator's session quotas; see [scan and session grants](tool-credentials.md#shodan).
Reaching the requested wait bound, idle timeout or event limit after submission can return `completed` when collection and cleanup succeed without recorded loss.
Interrupted or failed submission, collection or cleanup, including expired or evicted unread records, partial records or reported upstream loss, returns `partial` and exits 1.
`completed` describes the local workflow; `vendorCompletion: unknown` does not establish upstream scan completion.
See the [collection attribution boundary](safety.md#shodan) and [result retention and uncertain-outcome recovery](runbook.md#retention-and-export).
For stream session access and quotas, ask an administrator to configure the [Shodan session policy](tool-credentials.md#shodan).
For example, `artium-axi shodan-axi stream session preview --operation OP-047 --selector --asn --value AS64496 --limit 10 --max-bytes 4096 --timeout 10000 --idle-timeout 5000 --accept-unknown-cost --json` validates a native plan without starting a stream.
Use `artium-axi shodan-axi stream session preview --help` for the full set of bounds.
When more than one instance is available, put `--instance <name>` before `shodan-axi` on `stream session preview`, the `scan submit` preview and the `download` or `alert download` preview.
The session, collection or export stays bound to the previewed instance; if `--instance` is supplied on execution, it must match the preview.
Later stream session `status`, `read`, `extend` and `stop` use the session ID without `--instance`.
The required `--accept-unknown-cost` acknowledges that cost cannot be determined; the response reports the selected operation, selector, bounds and effective limits with `status: preview` and `cost: unknown`.
Optional `--events`, `--bytes`, `--retention` and `--lease` values may lower administrator ceilings; retention and lease values are in seconds, while timeout values are in milliseconds.
The required `--limit`, `--max-bytes` and `--timeout` must fit the effective event, byte and lease limits.
To start, repeat the preview arguments with `start` and `--confirm` set to the returned confirmation.
The confirmation is single-use, expires after fifteen minutes and is replaced by a new preview from the same sign-in family; obtain a fresh preview after a failed start.
Use `artium-axi shodan-axi stream session status <id>`, `artium-axi shodan-axi stream session read <id>` and `artium-axi shodan-axi stream session stop <id>` to inspect, consume and stop the returned session ID.
Use `artium-axi shodan-axi radar --session <id>` to display retained locations interactively.
Start radar before any session reads: it consumes output using the same single-use continuation and cannot resume an existing reader's cursor.
Radar stops at `--max-events <count>` (1 to 10000, default 10000) or when the session is cleaned and no retained pages remain.
Press `q` or Ctrl+C to cancel interactively; SIGINT and SIGTERM also cancel, including in non-interactive mode.
On exit, radar attempts to stop the hosted session, including after reaching its event cap or encountering an error.
For non-interactive use, both `--max-events <count>` and `--output <absolute-new-path>` are required; interactive use also accepts `--output`.
Saving requires Linux and a new normalized absolute path in an existing directory owned by the current user with mode 0700 and no symlink components; the output file has mode 0600 and is never overwritten.
The saved JSON contains a 36-by-18 location grid, plotted and ignored point counts, consumed event count, loss reports and the last observed session state; it does not archive individual events.
Events without valid latitude and longitude count toward the event cap but are ignored in the grid.
With `--output`, radar attempts to save the accumulated summary on completion, cancellation and read failures before reporting errors; a failed session exits unsuccessfully.
If saving fails, choose a valid new destination for a new session; consumed output cannot be replayed.
Use `artium-axi shodan-axi radar --help` or `-h` for local help without contacting the server.
To extend a running lease, use `artium-axi shodan-axi stream session extend <id> --seconds <seconds>`.
The seconds are added to the current session deadline, rather than measured from the extension request.
Apply the preview with `artium-axi shodan-axi stream session extend <id> --confirm <token>`.
The resulting deadline must remain within the session's reserved lease limit from the preview time; event, byte and retention limits remain unchanged.
An extension confirmation is single-use, expires after fifteen minutes and is replaced by a new extension preview for that session.
Confirm before the current session deadline expires; an extension cannot restart an ended session.
If extension confirmation returns `INVALID_INPUT`, inspect the session status and obtain a fresh extension preview if it is still running.
The first read omits `--continuation`; each later read must pass the most recently returned token as `--continuation <token>`.
After a session is cleaned, continue reading while `hasMore` is true to consume all retained pages.
Reads consume output and rotate the continuation even when no items are returned, so save each response before reading again; consumed output cannot be replayed.
Read accepts `--limit` to bound returned items and `--wait` to wait for new output or session cleanup.
Responses report lost records and cumulative upstream loss; `complete: false` and `upstreamCompleteness: unverified` never establish complete upstream delivery, even after a clean stop.
All session actions accept `--json`; the default output is TOON.
The session's initial `expiresAt` deadline starts at admission and is bounded by `--timeout` and the effective lease.
See [session retention and recovery](runbook.md#retention-and-export) for output expiry, cleanup and capacity recovery.
Exceeding a ceiling returns `INVALID_INPUT`; exhausted preview or session capacity returns `TOO_MANY_CALLS`.
For a missing or expired start confirmation (`NOT_FOUND`), obtain a fresh preview; for changed start arguments (`INVALID_INPUT`), repeat the exact preview arguments with the new confirmation.
Search and alert results can be saved as retained gzip JSONL exports; ask an administrator for the `CLI-005` (`download`) or `CLI-020` (`alert download`) [export grant](tool-credentials.md#shodan).
Preview with `artium-axi shodan-axi download 'port:22' --limit 100 --max-bytes 1048576 --query-credit-budget 1 --max-requests 1 --output /home/me/shodan/ssh.json.gz --json`.
For an alert, use `artium-axi shodan-axi alert download --alert-id <id>` with the same bounds and `--output`.
All four bounds are required, and `--fields <a,b>` optionally limits the exported fields.
The preview reports the match total, query credits, bounds, retention and a single-use `confirm` token that expires after fifteen minutes.
Repeat the exact preview arguments with `--execute --confirm <token>` to start the export, wait for it to finish and save it.
Put `--instance <name>` before `shodan-axi` on the preview; the export stays bound to the previewed instance, and an `--instance` supplied on execution must match.
The CLI prints `export: <id>` on standard error while it waits, then the saved path, record `count`, upstream `total`, `complete`, byte size and SHA-256.
A complete export is saved at `--output` and exits 0.
An incomplete export, for example one that reached a bound, is saved at `--output` with a `.partial` suffix and exits 1; inspect `count` and `total` before relying on it.
Saving requires Linux and a new normalized absolute path in an existing directory owned by the current user with mode 0700 and no symlink components.
The `--output` path must not exist and is checked before the preview or any credits are spent.
An incomplete export replaces an existing regular file at the `.partial` path; symlinks and other entries there are refused.
The file has mode 0600, and the `--output` path is never overwritten.
The CLI saves only after the downloaded size and SHA-256 match the server's job result and response headers; otherwise it exits 1 without creating or replacing the destination.
The server releases the export after a single retrieval, so a failed save needs a new preview, confirmation and credit spend.
A failed export returns `TOOL_FAILED`; see [export retention and recovery](runbook.md#retention-and-export).
Use `artium-axi shodan-axi download --help` or `alert download --help` for local help without contacting the server.
For authentication failures, ask an administrator to replace the managed key using [Shodan credential setup](tool-credentials.md#shodan).
See [package recovery](runbook.md#roles-credentials-and-health) for inventory or package mismatches.

### Shodan confirmed writes

The confirmed-write commands call the `/v1/tools/shodan-axi/writes/preview` and `/v1/tools/shodan-axi/writes/execute` routes.
The server provides these routes for authorized owner sessions.
Alert, notifier and organization changes run only through confirmed writes; ordinary `shodan-axi` runs still refuse them.
The client uses an authenticated session, and the [write policy](tool-credentials.md#shodan) defines administrator grants for these operations.
Use `artium-axi shodan-axi alert create --help` for the command list without contacting the server.

| Command | Required `--allow-operation` | Notes |
| --- | --- | --- |
| `alert create <name> <networks>` | `OP-013` | `--expires <seconds>` is optional. |
| `alert update <id> <networks>` | `OP-016` | Replaces the monitored networks. |
| `alert remove <id>` | `OP-015` | |
| `alert enable <id> <trigger>`, `alert disable <id> <trigger>` | `OP-019`, `OP-020` | |
| `alert ignore <id> <trigger> <ip:port>` | `OP-021` | `--vulns CVE-...,CVE-...` ignores only those CVEs and requires `OP-070` instead. |
| `alert unignore <id> <trigger> <ip:port>` | `OP-022` | |
| `alert notifier add <id> <notifier>`, `alert notifier remove <id> <notifier>` | `OP-023`, `OP-024` | |
| `notifier create --body-file <path>`, `notifier update <id> --body-file <path>` | `OP-027`, `OP-030` | See notifier files below. |
| `notifier remove <id>` | `OP-028` | |
| `org add <email>`, `org remove <email>` | `OP-037`, `OP-038` | Add invites by email unless `--silent`; remove downgrades the member. |
| `alert clear` | `OP-015` | Bulk alert removal. |
| `alert domain <domain>` | `OP-040,OP-013,OP-019` | Accepts `--triggers <names>`. |
| `alert import <path>` | A subset of `OP-013,OP-019,OP-021,OP-023,OP-027` including `OP-013` | See import files below. |

Every command also needs `--query-credit-budget`, `--max-requests` and `--accept-unknown-cost`, because write cost cannot be determined.
The client accepts positive integer budgets up to 1000.
Preview first, for example:

```sh
artium-axi shodan-axi alert remove 1A2B3C --allow-operation OP-015 --query-credit-budget 1 --max-requests 3 --accept-unknown-cost --json
artium-axi shodan-axi alert remove 1A2B3C --allow-operation OP-015 --query-credit-budget 1 --max-requests 3 --accept-unknown-cost --execute --confirm <token> --json
```

The client sends a preview request by default and sends an execution request when given `--execute --confirm <token>`.
Repeat the preview arguments when executing, and put `--instance <name>` before `shodan-axi` on both calls when selecting an instance.
The client requires the confirmation token to be a UUID.
The native runner allows up to 8 hours 30 minutes for each bulk preview or execution; the CLI request deadline is 8 hours 31 minutes 30 seconds.
Confirmation expires at the earlier of 15 minutes after preview completion and the native token's expiry.

A result with any status other than `completed` exits 1.
`REFUSED` means Shodan answered the first write with HTTP 401 or 403 and changed nothing.
`NOT_SENT` means the named step never left Artium.
After either status the steps under `completed` did apply and the steps under `unsent` did not, so correct the cause before another preview.
Never retry blindly after `OUTCOME_UNKNOWN` or `READBACK_UNVERIFIED`.
Read the affected alert, notifier or organization first and follow the [uncertain-outcome recovery](runbook.md#retention-and-export).

Notifier files hold provider secrets such as webhook URLs and chat tokens.
`--body-file` is a local JSON file of the form `{"provider": "...", "description": "...", "args": {"<name>": "<value>"}}`; `provider` is required for create.
The CLI reads the file and sends its content; the server never receives or opens a path.
The file must be a non-empty regular file of at most 64 KiB, not a symbolic link, and inaccessible to group and other users on Linux and macOS (for example, mode 0600).
Because these files carry provider secrets, the CLI refuses unsafe permissions; run `chmod 600` on the file to make it private.
The CLI redacts notifier argument values embedded in `reason`, `message`, `detail` and `help` response fields, and exact matches in other response strings except identifier and recovery fields; response keys are preserved.
The CLI sanitizes notifier request errors.
If an execution request fails, inspect the notifier before retrying because the write may have changed state.
`alert import` reads a non-empty private file of at most 1 MiB the same way; its content can contain notifier secrets and may be gzip-compressed.

For `alert domain`, review `dnsMore` for omitted DNS results and `futureDnsTracking` for whether future DNS changes are tracked.

Review the preview before confirming, and ask an administrator about missing grants.

## Check Point Email Security

The [reviewed Check Point inventory](../tools/inventories/checkpoint-axi.json) owns accepted flags, their defaults and bounds.
Run each command with `--help` for selectors and limits.
`artium-axi checkpoint-axi email search --expand` and `artium-axi checkpoint-axi event list --expand` opt in to read-only show details on returned rows.
`--expand-limit` caps detail attempts; `--expand-requests` caps total HTTP requests including authentication, list pages, details and retries.
Both limits require `--expand`.
Expansion shares the native transport budgets with listing; inspect `expansion.complete` and `expansion.notExpanded` for partial results.
Partial expansion preserves list rows and successful details; list completion and cursors describe pagination separately.

Use `artium-axi checkpoint-axi task show <id> --wait --timeout 30` for read-only polling of an existing task.
`--timeout` is required with `--wait`; `--poll-interval` sets seconds between status reads, and `--wait-requests` caps total HTTP requests including authentication and retries.
All wait limit flags require `--wait`.
Inspect `wait.terminal` and `wait.reason` even on exit 0; a timeout or budget stop can return the last non-terminal snapshot, and a terminal task may have failed or stopped.
Use `--timeout 50` or less to leave startup and output time within Artium's [runner limit](../src/server/config.ts).
A wait using the native maximum timeout may be cut off with `TIMEOUT` before its final snapshot returns; read `task show` again rather than resubmitting an action.
The [client request deadline](../src/cli/http.ts) does not extend the runner limit.

## SSH

Discover available hosts with `artium-axi ssh-axi host list`, inspect one with `host show <host>` and check authentication without running a remote command with `doctor <host>`.
After [administrator setup](tool-credentials.md#ssh), run a confirmed command:

```sh
artium-axi ssh-axi exec synthetic-host --command 'uname -s' --confirm
```

Every arbitrary command requires `--confirm`, including commands intended only to read remote state.
See the [SSH execution gates](safety.md#ssh-reads) for the interaction of host locks, access and Allow writes.
`--sudo` uses the separately approved sudo binding under the [SSH capability boundary](safety.md#ssh-reads).
`--timeout 30s` selects a deadline from 1s to 600s, default 60s, within the host ceiling.
`--output-limit <bytes>` accepts 0-1048576, default 65536, within the host ceiling; managed output samples have a separate [retention cap](runbook.md#ssh-execution-recovery-and-retention).
By default the CLI waits for a terminal result; `--detach` returns the current execution status after submission.
Ctrl-C requests cancellation of the accepted execution; local teardown does not prove remote descendants stopped.
Use `artium-axi ssh-axi execution show` to inspect the latest local receipt, `execution show <id>` for a known execution or `execution show --request-key <key>` for a saved request key.
See [SSH recovery and retention](runbook.md#ssh-execution-recovery-and-retention) before acting on an interrupted or uncertain result.
Use `--json` for JSON status and `--help` on each command for accepted flags.
Use `execution list` for retained jobs and `execution cancel <id> --confirm` to request cancellation.
Use `connection open <host> [--idle-timeout 10m] [--sudo]`, `connection list`, `connection show <id>` and `connection set <id> --idle-timeout 5m` for reusable transports.
Select a transport with `exec <host> --connection <id> --command <text> --confirm`; it must match the host and ordinary/sudo binding.
`connection close <id>` closes an idle transport; active work additionally requires `--confirm`.
Connections never reconnect automatically, and commands without `--connection` retain one-shot execution.
See the [connection capability boundary](safety.md#ssh-reads) for idle-timeout bounds, expiry and capacity limits.

## Administration and account sessions

Use `artium-axi admin --help` and each subcommand's help for required arguments and flags.
Administrator groups include `overview`, `reauth`, `users` (list, show, create, update, unlock, reset-password, archive, sessions, revoke-session, revoke-sessions), `roles` (list, show, members, create, rename, delete), `tools` (list, show, schema, enable, disable, settings, write-access, raw-api, raw-api-routes, test), and `instances` (list, show, create, update, credential, delete, test, awx-origin, gh-connect).
The remaining groups are `certs` (list, inspect, trust, use-name, remove), `sso providers` (list, schema, create, update, credential, enable, disable), `sso rules` (list, create, update, delete, matches), `sso invitations` (list, create, resend, revoke), `tokens` (settings, list, revoke, revoke-all), `ssh hosts` and `ssh credentials` (list, save, delete), `ssh bindings save`, `ssh audit` (list, export), and `audit` (list, export).
Set a role's access in the role editor and a person's role on their page.
A command that changes access saves only with the fingerprint of its preview, as the [access change contract](admin-guide.md#access-change-previews) requires.
These are `users create`, `update` and `archive`, `roles delete`, `tools enable`, `disable`, `settings`, `write-access`, `raw-api` and `raw-api-routes`, `instances create`, `update`, `credential`, `delete`, `awx-origin` and `gh-connect`, `sso rules create`, `update` and `delete`, `sso invitations create` and `resend`, `ssh hosts save` and `delete`, `ssh credentials delete`, and `ssh bindings save`.
Run the command with `--dry-run` first.
It sends the request to the route's preview twin, saves nothing, and prints `peopleAffected`, the affected people, targets and account changes in `groups`, the commands or Raw API routes it opens and closes, who can use them and on which instances or SSH hosts in `operations`, the change to each role's instances added later, the `accessFingerprint`, and a `next` command that repeats it with `--access-fingerprint <fp>`.
A dry run changes nothing, so it reads, prompts for and sends no secret, and sends no credential value.
The dry runs of `instances create` and `credential` and `users create` also print `changes` for non-secret fields and a marker for each secret from the flags alone.
The `changes` for instance creation and editing show address normalization and changes to certificate trust.
For example, creating a Proxmox instance with a fingerprint-only pin fills in the pin's origin.
On a credential edit, the preview shows trust being removed when the address changes, a whole trust field is set to `null`, or `--replace` omits trust.
The address is compared as it would be saved, which preserves a valid LDAP address as typed.
An instance field with an address that holds a login, or a REST default header with a fixed authentication name such as `Authorization` or `Cookie`, is refused before anything is printed or sent.
A default header with the same name as the instance's own API key header is refused only when the save reaches the server.
An object or list field that does not match the tool's credential schema, such as GitHub App `permissions` with an unknown level, is refused the same way, and the message never repeats the value.
Instance credential input also refuses objects and lists for fields that take a single value, and JSON numbers outside the finite range.
Use a JSON object for UniFi `tls` or Proxmox `certificatePin` in `--field` or `--config-json`.
When a JSON `--field` repeats a member, the CLI uses the last value for validation, the preview and the save.
`instances create` and `instances credential --replace` refuse `null` because neither has a saved value to clear.
In a certificate object, only UniFi `connectAddress` can be set to `null` to clear it on a credential edit.
Default headers are shown by name only, so type their values again in the `next` command.
A secret a flag names, or a required one `--prompt-secrets` would ask for, is `[provided]`, a kept one `[unchanged]` and a missing required one `[required]`.
A secret that `--secrets-json-file` or `--secrets-json-stdin` may supply is `[if in JSON]`, because the dry run does not read the JSON.
The dry runs of `users reset-password`, `ssh credentials save` and `sso providers credential` read no secret either and use the same markers.
For `users create` and `users reset-password`, `password` is an alias for `temporaryPassword`.
Supply only one name, including when `--prompt-secrets` supplies `temporaryPassword`.
`sso providers credential` refuses nulls, objects, lists and non-finite numbers in JSON credential fields after it reads the provider, credential metadata and provider schema.
Who a change affects never depends on a secret, so the fingerprint of a dry run without one still matches the save with it.
A delete's or an archive's dry run needs no `--confirm`, and its `next` command adds the `--confirm` value the save needs.
When its output is not a terminal, the dry run of `sso invitations create` or `resend` without a claim URL destination adds `--claim-url-file '<path>'` to its `next` command.
Replace `<path>` in `--claim-url-file` or any `--secret-file` argument with an actual path before running the command.
Without `--access-fingerprint` the command is refused with `ACCESS_PREVIEW_REQUIRED` before it sends any request.
If who the change affects, or where, has changed since the dry run, the save is refused with `ACCESS_PREVIEW_STALE` and nothing is saved, so run the dry run again.
`instances gh-connect --cancel` needs no fingerprint because it leaves access unchanged.
Commands run with `--browser-secret-intake` need no fingerprint because the browser page shows the preview before it saves.
A dry run with `--browser-secret-intake` starts no intake, and its `next` command repeats it without `--dry-run` and without a fingerprint.
`instances create` and `credential`, `sso providers credential`, `ssh credentials save`, and `users create` and `reset-password` accept `--browser-secret-intake`, which collects their secrets on the server's [one-time browser page](admin-guide.md#browser-secret-intake).
For instance creation and edits, pass non-secret certificate settings to the CLI when starting browser intake.
The command prints `open:` and `code:` on stderr, waits for the submission and never receives the secret.
It cannot be combined with another secret source, and `--dry-run` creates no intake.
The `account sessions list`, `account sessions revoke` and `account sessions revoke-all` commands manage your own sessions.
Administrators receive the bundled admin skill during setup, which describes safe secret intake and clearing reauthentication after each task.

## Command effects

`tools show` reports which commands never write, so an agent can choose a command that cannot change anything.
`readOnly: true` means that no accepted form of the command writes, whatever flags, positional arguments, methods, bodies or uploaded input it is given.
It is `false` for any command whose effect depends on its arguments, such as `gitea-axi api`, `falcon-axi identity graphql` or `ha-axi states set`.
It is also `false` for raw and passthrough commands, commands that take `--execute` or `--confirm`, credential-issuing commands and anything the server cannot classify.
It is `false` for every command a read-only delegation refuses, such as `ssh-axi connection open` and `connection set`, which start a worker and record connection events, and the `kubernetes-axi` and `proxmox-axi` downloads.
It is `false` for reads that send caller-supplied data to the vendor, which today are `hybrid-axi quick-scan file` and `quick-scan url`.
Those two still run under a read-only grant, so keep them out of any allowlist that must not disclose samples or URLs.
Writes to Artium's own local records do not count.
Updating a local journal, as `proxmox-axi task status` and `task wait --journal` and `unifi-axi write reconcile` do, and handing a result to one-time protected download custody still count as never writing.
`hybrid-axi search run` starts a vendor query job and is reported as never writing, because it changes no vendor data.
`destructive: true` appears only where the tool inventory states a destructive effect, which today is some `az-axi` commands.
It is never inferred from a command name, so `awx-axi` reports no destructive commands even though it gates some by name.
This is information for choosing commands.
It grants nothing, and the server still authorizes every call against your roles, delegation and tool settings.
The values come from the same classification the server uses to gate writes and from the read-only delegation filter, through each adapter's `argumentDependentCommands` and `sendsCallerData` declarations.
An older server without this information leaves the existing output unchanged.
