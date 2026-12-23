# AWX capability parity

Tracks #237's capability inventory and delivery slices, including the S1 authorization model.
The [S0 published-package audit](parity/awx-axi.md) owns command and flag target decisions, managed equivalents, release sequencing and counts against `@knowttl/awx-axi@0.1.11`.
The generated [target authorization policy](awx-parity-matrix.md#target-authorization-policy) owns target permissions.
The exhaustive [command and flag matrix](awx-parity-matrix.md) and [JSON inventory](../tools/inventories/awx-axi-parity.json) describe the installed `awx-axi` version pinned in [tools/package.json](../tools/package.json) and [tools/integrity.json](../tools/integrity.json).

## Reproduction and freshness

See [upstream pin freshness](../CONTRIBUTING.md#upstream-pin-freshness) for the offline review and regeneration workflow.

The extractor imports upstream `DOMAINS` to enumerate every leaf, flag, positional contract and help string before the Artium inventory filters flags.
It calls upstream `main` with `--help` and discovered local commands' `--help`, with an empty environment, to discover selection globals and local flags without contacting a controller or registry.
Core commands come from top-level help, `AUTH_HELP` and `SETUP_HELP`.
Nested inventory aliases follow the pinned router in `dist/domains/inventory/index.js`.
The JSON records SHA-256 hashes of every upstream JavaScript source; effect classifications are reviewed against the plan write tags and `core/transport.js` gates.
Current status is compared with the generated AWX inventory and the restrictions in `src/server/adapters/awx.ts`.
The existing upstream inventory freshness check now also checks both parity artifacts, so `pnpm test` rejects stale generated output.
Regeneration also fails until a reviewer classifies new upstream surface: every flag name needs a form in `flagForms`, credential-bearing flags on non-security writes need a conditional effect or reviewed exception, and `reviewedSurface` pins the command, alias and flag counts, a digest of the upstream surface and a digest of the inventory router.
A new upstream release must change those reviewed values in the same diff as its classifications; handlers still need review, which the digests do not replace.

## Reading the matrix

Each command and flag has an upstream effect, current Artium status, target slice and target authorization.
Use the [S0 decisions](parity/awx-axi.md) for target support and alias equivalents.
Upstream effect tags describe operation effects, not target administrator permissions.
The JSON carries upstream descriptions and help, input delivery requirements, reasons, conditional effects and alias relationships.
Four selection globals are listed once and apply across leaves; `--help` is included for every leaf, while `--version`, `-v` and `-V` apply to bare invocations.
Domain/group help is discovery, not another AWX operation.
Nested aliases have the canonical command's flag contract and are separately listed because Artium does not normalize them: each is a `managed equivalent` whose canonical command is the supported spelling.
The pinned router's non-CRUD group/source aliases join trailing flags and values into the action name, so these spellings cannot substitute for working canonical invocations.
Their JSON entries record this upstream limitation.

`supported` means the reviewed route or flag passes Artium validation, subject to upstream validation, managed account permissions and execution limits.
It does not claim live acceptance or complete upstream behavior for every value.
`blocked` includes unsupported routes and inputs; it does not imply that route help is refused.
Sensitive inputs use the [controlled input channel](client-reference.md#command-surface-and-subcommands); see the [current input boundary](safety.md#write-gates-by-tool) for supported inputs and remaining restrictions.
`managed equivalent` identifies an Artium-owned workflow rather than permission to execute the upstream command or override.
`not applicable` identifies a client-local operation with an explicit managed-deployment reason.
Target slices group delivery work; already supported rows, including those assigned to slice f, mean retain and verify behavior, not postpone existing support.

See the [AWX write boundary](safety.md#write-gates-by-tool) for current write permissions and blocked operation classes.
See the [client command reference](commands.md) for preview and confirmation behavior.
`auth login` and `auth logout` belong to client-local credential lifecycle, but also mint/revoke PATs upstream.
The managed account form already supports PAT entry or username/password token acquisition; removing an Artium account is not equivalent to revoking a PAT.

## Sensitive and file inputs

Every file flag, `--extra-vars @file`, and upstream stdin form is marked in the matrix.
Private keys, passwords, tokens and other credential fields belong inside credential `--inputs-file` JSON, `--password-file`, launch `--credential-passwords-file` JSON, or managed account credentials, never secret argv flags.
Notification configuration/messages, variables, module arguments and SCM URLs use the private structured input channel.
See [client input handling](client-reference.md#command-surface-and-subcommands) for S2's TD-066 file channel, structured flag syntax, supported stdin forms and response placeholders.
The [AWX write boundary](safety.md#write-gates-by-tool) owns supported input classes, SCM URL restrictions and retained-log limitations, private delivery guarantees and blocked paths or overrides.
Managed account PAT/password entry stays in Artium's existing credential storage workflow, rather than becoming command input.
Global `--config` refers to managed runner configuration and has no caller file-upload equivalent.
`auth login --allow-http` has no equivalent because managed AWX accounts require HTTPS.
`--playbook` names a file inside an AWX project, not an uploaded runner file.
See the [client command reference](commands.md) for managed stdout downloads, admitted output flags and bounded waits.

## Delivery slices

These work packages retain the earlier b-f labels; their target controls follow the [target authorization policy](awx-parity-matrix.md#target-authorization-policy).
S1 enabled the mutation routes in b-e; S2 adds secure structured, credential, notification and bulk file inputs.
These rows retain the remaining acceptance work and original grouping.

| Slice | Work and acceptance boundary | Required controls |
| --- | --- | --- |
| b | Retain reviewed ordinary configuration writes. Verify preview and confirmed requests against fake AWX endpoints. | [Current boundary controls](safety.md#write-gates-by-tool) apply. Secure inputs are delivered by c (S2). |
| c | Add secure inputs to credential create/edit/copy and team credential creation, structured and secret inputs, extra-vars files, notification input and stdin through TD-066. Verify preserved bytes, permissions, redaction and cleanup using canaries. | S0 target controls; secure input delivery as described above. |
| d | Retain deletions and add host bulk inputs, with explicit target/budget checks and unknown-outcome handling. Verify fake bulk success and partial/failure outcomes. | S0 target controls; confirmation and native gates. |
| e | Retain users, teams, roles, membership/admin changes, token lifecycle and credential associations; add secure-input variants from b/c. Verify denial before send and each granted operation against fakes. | S0 target controls; managed account scope and native security gate. |
| f | Audit upgraded upstream metadata and handler tags, resolve currently omitted read flags (`--fields`, stdout `--full`/`--ansi`/`--download`, job-events `--type`), record nested aliases as canonical equivalents and maintain managed lifecycle exceptions. Delivered: flags admitted, bounded waits and managed download, support-decision and reviewed-surface checks, executable digest guard, and fake-backed acceptance journeys. | Preserve all controls; output downloads require managed artifacts, not server paths. |

All later acceptance uses synthetic identities, fake AWX endpoints and canary credentials.
No live tenant or appliance evidence is claimed here.

## Acceptance coverage

The per-slice acceptance journeys that drove the pinned CLI against the fake controller for inventories, orchestration, schedules, resources, configuration, access, tokens, bulk hosts and copy/delete were removed when the test suite was consolidated in #716.
The [AWX adapter tests](../src/server/adapters/awx.test.ts) cover the write gates, input refusals, the native read-only override and the launch, wait and download boundaries.
The [AWX integration test](../test/integration/awx.test.ts) covers reads, the write gate, delegated token scoping and audit redaction through the public run API.
Behaviour that only the removed journeys exercised, such as readback after writes, interrupted rename recovery and copy/delete state transitions, can regress without a failing test.

## Inventories and sources (S4)

See the [command reference](commands.md) for inventory and source operations, [structured input handling](client-reference.md#command-surface-and-subcommands) for variable formats and uploads, and the [AWX safety boundary](safety.md#write-gates-by-tool) for permissions and read redaction.

## Templates and workflows (S6)

The [command reference](commands.md) describes template/workflow variables, associations, graph edits and approval templates.
See [structured input handling](client-reference.md#command-surface-and-subcommands) for extra-variable formats and private input metadata.

## Schedules (S7)

See the [command reference](commands.md) for schedule inputs, associations and readback limitations, [structured input handling](client-reference.md#command-surface-and-subcommands) for private variables, and the [AWX safety boundary](safety.md#write-gates-by-tool) for write controls.

## Execution environments (S9)

S1's shared write path already admits execution-environment create/edit and supplies the native configuration and security gates under the single tenant writes switch.
The [command reference](commands.md) describes image settings and attachment of an existing registry credential by ID or name.

## Organizations, users, teams and roles (S10)

S1's shared write path admits organization configuration and associations, team configuration and membership, user configuration and password inputs, role grant/revoke and token revocation under the single tenant writes switch.
See the [command reference](commands.md) for operations, privilege flags and private password-file/stdin handling.
See the [AWX security boundary](safety.md#write-gates-by-tool) for protected token delivery and managed logout, and [recovery guidance](runbook.md#retention-and-export) for lost results and token lookup limitations.

## Bulk hosts (S12)

See the [command reference](commands.md) for bulk host commands and file formats, the [AWX write boundary](safety.md#write-gates-by-tool) for permissions and private inputs, and [recovery guidance](runbook.md#retention-and-export) for partial or interrupted outcomes.
