# artium-axi

Client CLI and embedded skill for the Artium managed tools server.

[![npm](https://img.shields.io/npm/v/@knowttl/artium-axi)](https://www.npmjs.com/package/@knowttl/artium-axi) [![License: MIT](https://img.shields.io/github/license/knowttl/artium-axi)](LICENSE) [![Node](https://img.shields.io/badge/Node-%3E%3D24.11.0-green)](package.json) [![npm provenance](https://img.shields.io/badge/npm-provenance-blue)](https://github.com/knowttl/artium-axi/attestations) [![AXI](https://img.shields.io/badge/AXI-TOON-blue)](https://github.com/knowttl/axi)

[Why this exists](#why-this-exists) · [Quickstart](#quickstart) · [Use with your agent](#use-with-your-agent) · [What it covers](#what-it-covers) · [Safety](#safety) · [Configuration](#configuration) · [Output and exit codes](#output-and-exit-codes) · [Troubleshooting](#troubleshooting) · [Contributing](#contributing) · [Security](#security) · [License](#license)

## Why this exists

Separate vendor CLIs put credentials, access controls and API guesswork on every agent host.
Artium runs pinned tools on a shared server for agents and the humans running them, checking roles and supplying server-held credentials after audited admission.
Bounded execution, TOON discovery and contextual next steps help agents find a permitted read before attempting a gated write.
Administrators deploy and configure the server; client users sign in and discover their granted tools.

## Quickstart

Use Linux with Node **24.11.0+** and a trusted HTTPS server URL and account from your administrator.
The npm package installs only the client: an administrator must separately [deploy the Artium server](docs/admin-guide.md#set-up-a-host), configure authentication and grant your account access to enabled tools.
The client host needs DNS and outbound HTTPS connectivity to that server, plus trust in its TLS certificate chain.
No vendor credentials belong on the client host.

```sh
npm install --global @knowttl/artium-axi
artium-axi doctor
# Without a global install: npx -y @knowttl/artium-axi doctor
```

Before configuration, doctor reports failures such as `fail: server address (CLIENT_CONFIG_INVALID)`.
Configure and sign in, then discover a first read:

```sh
export ARTIUM_AXI_URL='https://artium.example.test'
artium-axi login --username synthetic-user
artium-axi
artium-axi tools show falcon-axi
artium-axi falcon-axi detection list
```

Login prompts privately for a password; replace the synthetic account and choose a tool granted to you.
If the tool has several instances, choose one from `tools show` and run `artium-axi --instance <name> falcon-axi detection list`.
For SSO, use `artium-axi login --sso` and approve only your terminal's browser code.
See [SSO role mapping](docs/admin-guide.md#sign-in-settings) for access restrictions during the role model transition.
For a private CA, set `ARTIUM_AXI_CA_FILE` to a readable PEM file before login.
Login saves connection settings; shared service credentials and tool profiles are configured by administrators.
See [verified server downloads and updates](docs/client-reference.md#verified-client) or [server deployment](docs/admin-guide.md#set-up-a-host).

## Use with your agent

After sign-in on Linux, explicitly install managed skills and optional ambient session context for your host:

```sh
artium-axi setup --host claude --hook
artium-axi setup --host codex --hook
artium-axi setup --host opencode --hook
```

Choose your host's command; omit `--hook` to install skills only, including `--host pi`.
Claude Code and Codex use `SessionStart`; OpenCode 1.19.x uses a local plugin to add context before model requests.
Codex requires hooks enabled and host approval of the installed hook; setup preserves those trust and administrator controls.
Ambient context contains current tool names, status, read/write posture and instance counts, with explicit authentication or connectivity failure disclosure and no identity or session metadata.
Skills teach managed command discovery and grant no permissions.
Artium's authenticated setup installs the bundled administrator skill for administrators and fetches granted tools' adapted skills; a standalone skill installer does not configure this server account.
Start with the [compact investigation guide](skill/artium-axi/SKILL.md#investigation-quick-guide) in the base skill.
See the [command reference](docs/commands.md) and authenticated `artium-axi tools show <tool>` for commands.
Re-run setup after moving the executable or changing grants.
See [installation paths, host requirements and manual removal](docs/client-reference.md#agent-installation) and [supported integration boundaries](docs/safety.md#agent-session-context).
Ordinary discovery and tool calls never install or repair agent settings.

<a id="features"></a>
<a id="commands"></a>

## What it covers

Managed tools start disabled; role grants, enabled tools and upstream permissions determine access.

| Group | Purpose | Access | Reference |
| --- | --- | --- | --- |
| BeyondTrust PM Cloud | Endpoint Privilege Management reads, selected writes, deletes and four downloads | Managed credentials; exact operation grants; separate delete toggle | [Credentials](docs/tool-credentials.md#beyondtrust-pm-cloud) |
| Discovery and sessions | Identity, login, tools, doctor, update, setup and delegated token management | Client/session operations; delegated scope restrictions apply | [Commands](docs/commands.md), [delegated boundaries](docs/safety.md#delegated-sessions) |
| Falcon | Endpoint investigations, search lifecycle, identity policy rules, traffic inspection exclusions, MalQuery and restricted RTR | Managed reads, administrator-gated named writes, and raw API and Identity GraphQL passthrough writes | [Capabilities](docs/safety.md#azure-falcon-and-vectra-reads) |
| Kubernetes | Cluster resources, logs and passive authorization reviews | Bounded reads, native passthrough writes without preview, native prepare/preview/confirm mutations, caller-owned workspaces, explicitly granted byte sessions and port forwarding, protected service-account token delivery | [Capabilities](docs/safety.md#kubernetes-reads) |
| SSH | Granted hosts, authentication checks, confirmed commands and reusable transports | Dedicated host bindings and scoped access; execution needs a writable host, not Allow writes | [Capabilities](docs/safety.md#ssh-reads) |
| Vectra | Hosts, detections and response workflows | Reads; selected writes; API passthrough writes under Raw API access | [Credentials](docs/tool-credentials.md#vectra) |
| Azure | Subscriptions, resources and queries | Reads; reviewed writes; ARM API passthrough writes under Raw API access | [Credentials](docs/tool-credentials.md#azure) |
| Microsoft Graph | Entra, optional mail and hunting packs | Reads; selected writes; API passthrough writes under Raw API access | [Capabilities](docs/safety.md#microsoft-graph) |
| LDAP | Directory investigation over verified TLS | Read-only | [Credentials](docs/tool-credentials.md#ldap) |
| Azure DevOps | Organization and project workflows | Reads; gated work-item, PR, pipeline, repository, policy, ref and wiki page writes; API passthrough writes under Raw API access | [Credentials](docs/tool-credentials.md#azure-devops) |
| GitHub | Repository investigation and collaboration | Reads; selected writes | [Credentials](docs/tool-credentials.md#github) |
| AWX | Jobs, workflows, configuration, deletion and security administration | Reads; selected writes, with separate settings for destructive deletes and security administration; API passthrough writes under Raw API access | [Credentials](docs/tool-credentials.md#awx) |
| Tenable One | Exposure investigation and export jobs | Reads; selected writes; raw passthrough writes under Raw API access | [Credentials](docs/tool-credentials.md#tenable-one) |
| Hybrid Analysis | Sandbox investigations, YARA and archives | Reads; selected writes/saves; API passthrough writes under Raw API access | [Credentials](docs/tool-credentials.md#hybrid-analysis) |
| Check Point Email Security | Email investigation and response | Reads; selected writes/saves | [Credentials](docs/tool-credentials.md#check-point-email-security) |
| UniFi | Network application, inventory and policy investigation | Managed reads and administrator-selected native writes | [Capabilities](docs/safety.md#network-appliance-reads) |
| Proxmox | Cluster and virtual machine investigation | Managed reads and byte streams; administrator-selected native writes and private results | [Capabilities](docs/safety.md#network-appliance-reads) |
| Technitium DNS | DNS investigation, exports and native writes | Managed reads and confirmed writes with private results and independent grants | [Capabilities](docs/safety.md#technitium-dns) |
| Home Assistant | Home Assistant OS core diagnostics and administration | Managed reads; confirmed dedicated writes; `api` and `ws` passthrough writes under Raw API access | [Capabilities](docs/safety.md#home-assistant) |
| Shodan | Account and investigation reads, targeted scans, exports and selected changes | Managed reads, bounded stream sessions, retained exports and confirmed scans and writes | [Capabilities](docs/safety.md#shodan) |
| Gitea | Repository, issue and pull request investigation and updates | Managed token, exact write grants and native preview/confirmation; API passthrough writes under Raw API access | [Capabilities](docs/safety.md#gitea-reads) |

Short SSH passwords can cause executions to fail; see the [SSH capability boundary](docs/safety.md#ssh-reads) and [credential setup](docs/tool-credentials.md#ssh).

[Reviewed inventories](tools/inventories) own the pinned command boundary.
The [client reference](docs/client-reference.md#command-surface-and-subcommands) covers forwarding and inputs; [commands](docs/commands.md) lists client operations.

## Safety

Tools start disabled, new instances start locked read only, and tool access requires a role grant.
A new install starts with [Restrict commands](docs/safety.md#restrict-commands) off, so the vendor's own permissions decide which commands a Read/write role can run.
See the [Raw API boundary](docs/safety.md#raw-api-access) and [SSH execution boundary](docs/safety.md#ssh-reads) before granting passthrough access.
Some reads, such as Hybrid Analysis quick scans, transmit samples or URLs.
There is no universal Artium confirmation flag or `ARTIUM_AXI_READ_ONLY` environment switch.
Administrators can lock an instance read only, or turn on Restrict commands and narrow the operation allowlists.
Native gates can require preview, `--execute` and exact `--confirm`.
After an unknown outcome, inspect state before retrying.
Shared credentials are encrypted and never returned to clients; protect the entire data volume because it also holds the plaintext master key.
Client tokens are stored privately; never share session files or paste credentials into chat.
Linux client and Linux amd64 container paths have fake-service acceptance; Windows/macOS execution and agent-host loading remain unverified.
Saving requires Linux or WSL. The destination parent must be a directory you own with mode 0700. A Windows drive mounted under `/mnt` may not support that mode, so use a directory on the Linux file system.
See [per-tool gates, storage and limits](docs/safety.md), [permissions](docs/tool-credentials.md), [deployment prerequisites](docs/runbook.md#scope-and-prerequisites) and [security boundaries](docs/admin-guide.md#security-and-acceptance-boundaries).

## Configuration

Connection settings are saved in `config.json` beside `session.json`; tool profiles and upstream credentials live on the server.

| Platform | Client configuration directory |
| --- | --- |
| Linux/macOS | `${XDG_CONFIG_HOME:-~/.config}/artium-axi` |
| Windows | `%APPDATA%\artium-axi` (execution unverified) |

| Client environment variable | Purpose | Default |
| --- | --- | --- |
| `ARTIUM_AXI_URL` | HTTPS server URL override | Saved URL; required initially |
| `ARTIUM_AXI_CA_FILE` | Additional PEM CA file | Saved CA path or Node trust |
| `ARTIUM_AXI_PASSWORD` | Ordinary login password, before terminal prompt | Unset; refused in managed mode |
| `ARTIUM_AXI_TOKEN` | Delegated token for `login` only | Unset; refused in managed mode |
| `ARTIUM_AXI_CURRENT_PASSWORD` | Ordinary password-change current password | Terminal prompt |
| `XDG_CONFIG_HOME` | Linux/macOS config base | `~/.config` |
| `APPDATA` | Windows config base | Required on Windows |
| `CLAUDE_CONFIG_DIR` | Claude setup directory | `~/.claude` |
| `CODEX_HOME` | Codex hook configuration directory; skills use `~/.agents` | `~/.codex` |
| `OPENCODE_CONFIG_DIR` | OpenCode setup directory | `${XDG_CONFIG_HOME:-~/.config}/opencode` |
| `PI_CODING_AGENT_DIR` | Pi setup directory | `~/.pi/agent` |
| `ARTIUM_AXI_TEST_HTTP` | Test-only loopback HTTP when `1` | Disabled |
| `ARTIUM_AXI_SESSION_ACL_PATH`, `ARTIUM_AXI_SESSION_ACL_KIND` | Internal Windows ACL subprocess inputs | Set by client; do not configure |

Prefer hidden password prompts or protected `--password-stdin`; clear password environment values after use.
See [client settings and refresh behavior](docs/client-reference.md#client-settings) and [server settings](docs/admin-guide.md#server-settings-and-custody) for the separate server environment and profile reference.

<a id="toon-output-and-errors"></a>

## Output and exit codes

Discovery and Artium errors use TOON on stdout; progress uses stderr.
Upstream stdout, stderr and exit status pass through, subject to managed suggestion adaptation and hosted status filtering.
Hosted status omits server paths and secret references expose only their source kind; malformed or truncated hosted status is withheld with `INVALID_RESPONSE`.
Tool output limits vary; `--full` restores supported text within byte/time budgets and secret redaction.

| Artium exit | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Authentication, server, transport or local CLI failure |
| 2 | Usage or configuration error |

See [output behavior](docs/client-reference.md#toon-output-behavior) and the generated [error catalogue](docs/errors.md).
The [`session-context` command](docs/commands.md) also exits 0 when it emits an unavailable diagnostic for an agent host.

## Troubleshooting

| Symptom | Next step |
| --- | --- |
| A tool call failed | Follow the tool's help and keep the stderr `request_id` for an administrator; see [troubleshooting a failed tool call](docs/runbook.md#troubleshoot-a-failed-tool-call). |
| `CLIENT_CONFIG_INVALID` | Set the HTTPS URL and a readable CA file if needed, then sign in. |
| `PASSWORD_CHANGE_REQUIRED` | Run `artium-axi passwd`, then sign in again. |
| `CLI_OUTDATED` | Follow [installation-specific update guidance](docs/client-reference.md#verified-client). |
| No available tools | Ask an administrator to check enabled tools and role grants. |
| `CERTIFICATE_INVALID` | Check server TLS and the [private CA setup](docs/runbook.md#proxy-and-certificate-trust). |

<a id="verified-client"></a>
<a id="npm-client-alternative"></a>
<a id="build-from-source"></a>
<a id="platform-limits"></a>

Installation details live in the [client reference](docs/client-reference.md#verified-client), [source-build guide](CONTRIBUTING.md#build-from-source) and [platform limits](docs/runbook.md#platform-limits).

## Contributing

Use Linux and follow [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).
Development validation runs locally with fakes and synthetic identities.
Use `pnpm test:gate` as the quick check during work.
Every pull request must pass `pnpm test:full` once before its merge, as described in [local validation and delivery](CONTRIBUTING.md#local-validation-and-delivery).
See [container acceptance](CONTRIBUTING.md#container-acceptance) for release checks.

## Security

See [SECURITY.md](SECURITY.md) for security boundaries and handling sensitive reports.

## License

[MIT](LICENSE).

Administrators can manage users, roles, tools, instances, certificates, SSO, tokens, SSH and audit records with `artium-axi admin`; use `artium-axi admin --help` to discover commands.
Add `--browser-secret-intake` to enter a secret in your browser instead of handing it to the agent host.
Use `artium-axi account sessions --help` to manage your own sessions.
Login and password changes support protected `--password-file` input; see the [command reference](docs/commands.md#administration-and-account-sessions).
