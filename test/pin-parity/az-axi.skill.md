---
name: az-axi
description: "Inspect Azure subscriptions, resources, RBAC, activity, Defender, Sentinel, network, policy, and Log Analytics. Named writes are gated and need human approval and explicit execution; the raw api passthrough sends ARM writes directly."
user-invocable: false
---

# az-axi

Run every command through `artium-axi az-axi` after signing in to Artium.
Artium supplies the managed credentials and connection settings on the server.
Do not install the upstream CLI, configure local credentials, select a profile or tenant, or run standalone login/setup commands.
Administrators control tool access and write permissions.
Run `artium-axi tools` for current access and `artium-axi az-axi sub list --help` for command guidance.

## Commands

| Command | Capability | Azure effect |
|---|---|---|
| `artium-axi az-axi auth status` | native | read |
| `artium-axi az-axi home` | native | read |
| `artium-axi az-axi doctor` | native | read |
| `artium-axi az-axi sub list` | native | read |
| `artium-axi az-axi account list` | native | read |
| `artium-axi az-axi account show` | native | read |
| `artium-axi az-axi monitor log-analytics workspace list` | native | read |
| `artium-axi az-axi monitor log-analytics workspace show` | native | read |
| `artium-axi az-axi monitor metrics alert list` | native | read |
| `artium-axi az-axi monitor metrics alert show` | native | read |
| `artium-axi az-axi monitor action-group list` | native | read |
| `artium-axi az-axi monitor action-group show` | native | read |
| `artium-axi az-axi monitor diagnostic-settings list` | native | read |
| `artium-axi az-axi monitor diagnostic-settings show` | native | read |
| `artium-axi az-axi monitor metrics list` | native | read |
| `artium-axi az-axi group list` | native | read |
| `artium-axi az-axi group show` | native | read |
| `artium-axi az-axi resource list` | native | read |
| `artium-axi az-axi resource show` | native | read |
| `artium-axi az-axi tag update` | native | write |
| `artium-axi az-axi graph query` | native | read |
| `artium-axi az-axi rg query` | native | read |
| `artium-axi az-axi rbac list` | native | read |
| `artium-axi az-axi role assignment list` | native | read |
| `artium-axi az-axi activity list` | native | read |
| `artium-axi az-axi monitor activity-log list` | native | read |
| `artium-axi az-axi defender alerts` | native | read |
| `artium-axi az-axi security alert list` | native | read |
| `artium-axi az-axi defender alerts get` | native | read |
| `artium-axi az-axi security pricing list` | native | read |
| `artium-axi az-axi security pricing show` | native | read |
| `artium-axi az-axi security sub-assessment list` | native | read |
| `artium-axi az-axi security sub-assessment show` | native | read |
| `artium-axi az-axi security alert update` | native | write |
| `artium-axi az-axi defender alerts update` | native | write |
| `artium-axi az-axi defender assessments` | native | read |
| `artium-axi az-axi defender score` | native | read |
| `artium-axi az-axi security secure-scores list` | native | read |
| `artium-axi az-axi sentinel incident list` | native | read |
| `artium-axi az-axi sentinel incident show` | native | read |
| `artium-axi az-axi sentinel incident bundle` | native | read |
| `artium-axi az-axi sentinel incident list-alert` | native | read |
| `artium-axi az-axi sentinel incident list-entity` | native | read |
| `artium-axi az-axi sentinel incident update` | native | write |
| `artium-axi az-axi sentinel incident comment create` | native | write |
| `artium-axi az-axi sentinel alert-rule list` | native | read |
| `artium-axi az-axi sentinel alert-rule show` | native | read |
| `artium-axi az-axi sentinel data-connector list` | native | read |
| `artium-axi az-axi sentinel data-connector show` | native | read |
| `artium-axi az-axi exposure` | native | read |
| `artium-axi az-axi monitor log-analytics query` | native | read |
| `artium-axi az-axi logs query` | native | read |
| `artium-axi az-axi api` | native | dynamic |
| `artium-axi az-axi op status` | native | read |
| `artium-axi az-axi storage container list` | native | read |
| `artium-axi az-axi storage container show` | native | read |
| `artium-axi az-axi storage blob list` | native | read |
| `artium-axi az-axi storage blob show` | native | read |
| `artium-axi az-axi keyvault secret list` | native | read |
| `artium-axi az-axi keyvault key list` | native | read |
| `artium-axi az-axi keyvault certificate list` | native | read |
| `artium-axi az-axi acr repository list` | native | read |
| `artium-axi az-axi acr repository show-tags` | native | read |
| `artium-axi az-axi acr manifest show-metadata` | native | read |
| `artium-axi az-axi network nsg list` | native | read |
| `artium-axi az-axi network nsg show` | native | read |
| `artium-axi az-axi network nsg rule create` | native | destructive |
| `artium-axi az-axi network nic list` | native | read |
| `artium-axi az-axi network nic show` | native | read |
| `artium-axi az-axi network vnet list` | native | read |
| `artium-axi az-axi network vnet show` | native | read |
| `artium-axi az-axi network public-ip list` | native | read |
| `artium-axi az-axi network public-ip show` | native | read |
| `artium-axi az-axi network private-endpoint list` | native | read |
| `artium-axi az-axi network private-endpoint show` | native | read |
| `artium-axi az-axi network dns zone list` | native | read |
| `artium-axi az-axi network dns zone show` | native | read |
| `artium-axi az-axi policy assignment list` | native | read |
| `artium-axi az-axi policy assignment show` | native | read |
| `artium-axi az-axi policy definition list` | native | read |
| `artium-axi az-axi policy definition show` | native | read |
| `artium-axi az-axi policy set-definition list` | native | read |
| `artium-axi az-axi policy set-definition show` | native | read |
| `artium-axi az-axi policy state list` | native | read |
| `artium-axi az-axi lock list` | native | read |
| `artium-axi az-axi lock show` | native | read |
| `artium-axi az-axi deny-assignment list` | native | read |
| `artium-axi az-axi deny-assignment show` | native | read |
| `artium-axi az-axi role definition list` | native | read |
| `artium-axi az-axi role definition show` | native | read |
| `artium-axi az-axi network dns record-set list` | native | read |
| `artium-axi az-axi network dns record-set a list` | native | read |
| `artium-axi az-axi network dns record-set a show` | native | read |
| `artium-axi az-axi network dns record-set aaaa list` | native | read |
| `artium-axi az-axi network dns record-set aaaa show` | native | read |
| `artium-axi az-axi network dns record-set caa list` | native | read |
| `artium-axi az-axi network dns record-set caa show` | native | read |
| `artium-axi az-axi network dns record-set cname list` | native | read |
| `artium-axi az-axi network dns record-set cname show` | native | read |
| `artium-axi az-axi network dns record-set mx list` | native | read |
| `artium-axi az-axi network dns record-set mx show` | native | read |
| `artium-axi az-axi network dns record-set ns list` | native | read |
| `artium-axi az-axi network dns record-set ns show` | native | read |
| `artium-axi az-axi network dns record-set ptr list` | native | read |
| `artium-axi az-axi network dns record-set ptr show` | native | read |
| `artium-axi az-axi network dns record-set soa list` | native | read |
| `artium-axi az-axi network dns record-set soa show` | native | read |
| `artium-axi az-axi network dns record-set srv list` | native | read |
| `artium-axi az-axi network dns record-set srv show` | native | read |
| `artium-axi az-axi network dns record-set txt list` | native | read |
| `artium-axi az-axi network dns record-set txt show` | native | read |
| `artium-axi az-axi vm list` | native | read |
| `artium-axi az-axi vm show` | native | read |
| `artium-axi az-axi vm get-instance-view` | native | read |
| `artium-axi az-axi vmss list` | native | read |
| `artium-axi az-axi vmss show` | native | read |
| `artium-axi az-axi vmss get-instance-view` | native | read |
| `artium-axi az-axi disk list` | native | read |
| `artium-axi az-axi disk show` | native | read |

## Reads

- Discovery lists default to 50 compact rows with full IDs, counts and explicit empty states. `--fields a,b` selects columns, `--full` expands truncated content and shows every fetched row, `--limit N` caps rows.
- Native list fetch budgets (`--all`/`--max-rows`) cover all native Azure collection lists, including activity, monitoring, security, RBAC, governance and exposure; see [command reference](https://github.com/knowttl/az-axi/blob/v<version>/docs/commands.md) for budgets and display controls. Fetch budgets apply before local filters; `--limit` and `--full` control display only and incomplete totals are lower bounds.
- Resource Graph: `artium-axi az-axi rg query --file query.kql` (or piped stdin); without `--full`, `--limit` maps to `$top` (default 50, maximum 1000). When a skip token is returned, `help[]` carries the exact command for the next page.
- Log Analytics: `artium-axi az-axi logs query --file hunt.kql --workspace <alias|guid>`; `--workspace` takes a profile alias or workspace GUID, `--timespan` defaults to `P1D`.
- Query input differs by path: `graph query --graph-query <kql>` (or `-q`) and `monitor log-analytics query --analytics-query <kql>` require flags; `rg query "<kql>"` and `logs query "<kql>"` accept positional KQL.
  All four accept `--file` or stdin.
- These KQL commands parse locally before authentication or requests.
  Syntax failures return `VALIDATION_ERROR` (exit 2), up to five `diagnostics` with line, column, code, token and message, and query excerpts.
  Successful parsing prints no validation message.
  Tables, columns, workspace functions, permissions and service-specific restrictions remain server checks; semantic rejections are identified separately.
- Exposure: `artium-axi az-axi exposure --check mgmt-ports`; default `--check all` returns per-check counts plus the first rows of each.
- Escape hatch: `artium-axi az-axi api /subscriptions --api-version 2022-12-01`; lists with a `value[]` array return `count` plus `value`, `--all` follows `nextLink`. `artium-axi az-axi op status '<operation-url>'` checks a long-running operation.
- Per-command selectors, projections, paging limits and exclusions live in each leaf's `--help` and [command reference](https://github.com/knowttl/az-axi/blob/v<version>/docs/commands.md).

## Safe shell input

Pass JSON bodies and KQL containing quotes, pipes, or other shell metacharacters through file or stdin input, never through interpolated command-line arguments:

```sh
artium-axi az-axi rg query --file query.kql
artium-axi az-axi logs query --file hunt.kql --workspace <alias|guid>
artium-axi az-axi api POST /providers/Microsoft.ResourceGraph/resources --api-version 2024-04-01 --body-file query.json
```

`api` takes exactly one body source (`--body-file` or piped stdin). See [command reference](https://github.com/knowttl/az-axi/blob/v<version>/docs/commands.md) for the full rule.

## Writes

Named write leaves are disabled by default and read-only commands never change Azure state. The write leaves are `security alert update` (alias `defender alerts update`), `sentinel incident update`, `sentinel incident comment create`, `tag update`, and `network nsg rule create` (destructive: one Deny rule, needs `--confirm <name>`).

- Every named write previews first (what would change, with the exact command to execute) and needs human approval on every invocation: never batch, chain, or pre-approve writes. Execution needs `--execute` (plus `--confirm`, `--if-match`, `--timeout`, `--no-wait` where documented).
- `api` POST, PUT, PATCH and DELETE requests to ARM are sent directly in one request, with no profile opt-in, preview, `--confirm` or write log. Treat each as a live change.
- The human owns write access; this skill does not describe how to enable it. Artium sends `api` writes only with Raw API read-writes access and a role raw grant; a read-only instance or token, or a delegated pick without API writes, refuses them.
- See [write reference](https://github.com/knowttl/az-axi/blob/v<version>/docs/safety.md#writes) for selectors, close/classification rules, preview and no-op behavior, and ETag handling.

## Conventions

- Output is TOON on stdout; errors are TOON too. When present, `help` lists next steps. Never log secrets: credential-bearing values are redacted, and secret/key child resources and actions are refused before retrieval.
- Exit codes: 0 success (including no-ops), 1 error, 2 usage error. See [output contract](https://github.com/knowttl/az-axi/blob/v<version>/docs/commands.md#behavior) for error categories and output controls.
- Unknown flags are rejected by name: read the `help` line and retry once.
