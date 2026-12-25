---
name: ado-axi
description: Use ado-axi to work with Azure DevOps — work items, pull requests, pipelines, repositories, and raw REST calls — through token-efficient TOON output. Use when the task involves Azure DevOps, ADO, boards, work items, WIQL, pull requests, code reviews, build pipelines, or Azure Repos.
user-invocable: false
---

# ado-axi

Run every command through `artium-axi ado-axi` after signing in to Artium.
Artium supplies the managed credentials and connection settings on the server.
Do not install the upstream CLI, configure local credentials, select a profile or tenant, or run standalone login/setup commands.
Administrators control tool access and write permissions.
Run `artium-axi tools` for current access and `artium-axi ado-axi project list --limit 1 --help` for command guidance.

## Managed access

Artium manages the organization, profile, config and credentials.
Artium journals named writes and requires administrator allowWrites for them while the tool's Restrict commands setting is on, and always for commands that handle credentials; only an authorized named write child receives the native write switch.
The api command defaults to GET; POST/PATCH/PUT/DELETE need Raw API read-writes access and a bounded JSON --body, not allowWrites, and must match any configured write route.
Stdin, attachment uploads and attachment downloads are unsupported.
Use pipeline runs artifact download <run-id> --name <name> for a pipeline artifact ZIP: it is delivered unextracted, up to the protected result size limit, through a one-time protected result path, never a file; --out is refused.
Pass comment and description text as flag values. For pipeline watch, use --timeout 50 or less.
Use query run <saved-query-id> for saved queries, area list and iteration list for classification paths, and work-item get <id> --full for custom fields.
Work-item delete --destroy --confirm-destroy permanently destroys an item. Repository, policy and pipeline deletes require their native confirmation flags; release create may trigger deployment.
Inspect the returned recovery read before retrying an interrupted write.
Read commands: `home`, `doctor`, `work-item list`, `work-item get`, `work-item link list`, `work-item link types`, `query run`, `area list`, `iteration list`, `pr list`, `pr get`, `pr checks`, `pr diff`, `pr reviewers`, `pr reviewer list`, `pr thread list`, `pipeline list`, `pipeline runs`, `pipeline show`, `pipeline variable list`, `pipeline folder list`, `pipeline release list`, `pipeline release show`, `pipeline runs artifact list`, `pipeline runs artifact download`, `pipeline logs`, `pipeline timeline`, `pipeline watch`, `test results`, `repo list`, `repo show`, `repo policy list`, `repo policy show`, `repo branches`, `repo file`, `ref list`, `wiki list`, `wiki page get`, `project list`, `project show`, `service-endpoint list`, `service-endpoint show`, `variable-group list`, `variable-group show`, `agent list`, `agent show`, `pool list`, `pool show`, `queue list`, `queue show`, `user list`, `user show`, `team list`, `team member list`, `security group list`, `security group show`, `security membership list`, `security permission list`, `security permission show`, `api`.
Write commands: `work-item create`, `work-item update`, `work-item delete`, `work-item comment`, `work-item link add`, `work-item link remove`, `pr create`, `pr update`, `pr complete`, `pr abandon`, `pr reviewer add`, `pr reviewer remove`, `pr approve`, `pr comment`, `pr thread resolve`, `pr thread reopen`, `pr thread reply`, `pipeline run`, `pipeline create`, `pipeline update`, `pipeline delete`, `pipeline build cancel`, `pipeline build tag add`, `pipeline build tag remove`, `pipeline folder create`, `pipeline folder delete`, `pipeline release create`, `repo create`, `repo update`, `repo delete`, `repo import`, `repo policy create`, `repo policy update`, `repo policy delete`, `ref create`, `ref delete`, `wiki page create`, `wiki page update`.

