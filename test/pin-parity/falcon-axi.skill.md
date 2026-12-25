---
name: falcon-axi
description: Investigate CrowdStrike Falcon through Artium with managed credentials and native writes.
---

# falcon-axi

Run every command through `artium-axi falcon-axi` after signing in to Artium.
Artium supplies the managed credentials and connection settings on the server.
Do not install the upstream CLI, configure local credentials, select a profile or tenant, or run standalone login/setup commands.
Administrators control tool access and write permissions.
Run `artium-axi tools` for current access and `artium-axi falcon-axi detection list --help` for command guidance.

## Managed Falcon investigation

Use `artium-axi falcon-axi detection list --severity high --since 24h` for endpoint alerts and `artium-axi falcon-axi host list --hostname <name>` to find a host.
Use `artium-axi falcon-axi cve show <CVE-ID>` for one CVE.
Use `artium-axi falcon-axi host logins --hostname <name>` or `artium-axi falcon-axi host network --hostname <name>` to resolve a host before reading its history.
Artium supplies the client ID, client-secret SecretRef, cloud region and optional member CID.
Run `artium-axi falcon-axi auth status` for authentication and `artium-axi falcon-axi scopes` for admitted API permission requirements.
Falcon requires a write-labelled Identity Protection GraphQL permission for its fixed identity reads.
Use --limit, --fields and opaque cursors to bound lists; --full retains detail within the native and host output limits.
FQL uses + for AND, commas for OR and single-quoted values; keep credentials out of queries.
Read an existing search job with `artium-axi falcon-axi search status <id> --wait 30`; --wait accepts 1-50 seconds and the same repository selection must be retained.
Search start/stop, host usb, identity activity, identity rule create and delete, identity traffic-exclusion remove, malquery search and rtr run require exact administrator grants, and rtr run also requires profile rtr.enabled=true and an allowed fixed command, while the tool's Restrict commands setting is on, and always for commands that handle credentials.
Search and MalQuery submissions follow the native immediate-dispatch model without an added preview or confirmation flag.
Keep returned job/request IDs, stop unused jobs and never automatically replay an uncertain submission.
RTR previews without --execute; execution requires exact --confirm <device_id>:<complete command>.
Artium retains device custody across users and aliases through native session cleanup and process settlement.
Identity policy rule create and delete and identity traffic-exclusion remove preview without --execute; execution requires exact --confirm. A required grant is checked for the preview too.
Use `artium-axi falcon-axi identity graphql --query <query>` for one Identity Protection GraphQL query or mutation; `--query @query.graphql` sends the named local file as the document.
Identity graphql mutations and raw write send once without an administrator write grant, preview or confirmation. Read-only instances, read-only delegated tokens and delegated read grants refuse both. Raw write requires Raw API read-writes mode, a role raw grant for the instance and a match to any configured write routes.
Scripts, host changes and file transfers remain unavailable.
RTR session and audit history remain passive reads.
Run each command with --help for selectors and examples.

