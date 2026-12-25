---
name: vectra-axi
description: "Inspect Vectra QUX and RUX detections, hosts, accounts, notes, tags, assignments, groups, health and lockdown, plus reviewed raw reads, gated named writes and a raw API write passthrough, through token-efficient TOON output."
user-invocable: false
---

# vectra-axi

Run every command through `artium-axi vectra-axi` after signing in to Artium.
Artium supplies the managed credentials and connection settings on the server.
Do not install the upstream CLI, configure local credentials, select a profile or tenant, or run standalone login/setup commands.
Administrators control tool access and write permissions.
Run `artium-axi tools` for current access and `artium-axi vectra-axi detection list --help` for command guidance.

## Commands

| Command | Capability | Vectra effect | List pagination |
|---|---|---|---|

## Safety

Named write commands are disabled by default. Every named write previews first and sends only with `--execute` plus a typed `--confirm` naming the exact target; the administrator must enable the operation in its managed write scope while the tool's Restrict commands setting is on, and always for commands that handle credentials.
`artium-axi vectra-axi api post|put|patch|delete <path>` sends immediately with no scope, preview, confirmation or audit journal; read back the target after it.
`api` writes need the Raw API read-writes mode and a role raw grant; a read-only instance or token, or a delegated pick without API writes, refuses them.
Unknown outcomes are never replayed: ambiguous named-write timeouts report the audit id, and ambiguous raw writes report `OUTCOME_UNKNOWN`, with read-back guidance instead of resending.
Known secret values are scrubbed from output and error metadata.
See [configuration](https://github.com/knowttl/vectra-axi/blob/main/docs/configuration.md) for generation-specific authorization and credential behavior.
Host 7 and account 7 are different objects: `artium-axi vectra-axi entity show <id>` requires `--type host|account`.
See [output guidance](https://github.com/knowttl/vectra-axi/blob/main/docs/output.md) for QUX date windows and RUX checkpoint feeds.
Health event reads start from a returned `--from` checkpoint, never a computed next ID.
Lockdown output is status only; no lockdown execution leaf exists.

Use `artium-axi vectra-axi detection list --host-name <text>` for a bounded unique-host lookup and detection read; --host-name and --host-id are mutually exclusive. Ambiguous or incomplete lookups never pivot.


## Investigation reads

Host details from `artium-axi vectra-axi host show --id <id>` and `artium-axi vectra-axi entity show --type host --id <id>` retain every API field under host; use --full for complete text.
Find a host with `artium-axi vectra-axi host list --name <text>`, then use `artium-axi vectra-axi detection list --host-id <id>`.
Inspect details with `artium-axi vectra-axi detection show <id> --full`; use either a positional ID or --id, never both.
Detection --fields supports first_timestamp,last_timestamp,src_ip,src_host,summary,grouped_details,is_triaged,triage_rule_id,triage_category,assigned_to,assigned_date,filtered_by_rule,filtered_by_user,filtered_by_ai,is_marked_custom. QUX collection reads support bounded --all and opaque --cursor continuation. Detection and host IDs must be positive integers.

