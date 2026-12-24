import { toolManifests } from './tool-manifests.js'
import { awxWriteGrants, writeGrantsApply } from './write-grants.js'

type Manifests = typeof toolManifests

/** The inventories are generated upstream, where a write setting always applies. Each pair turns such a sentence into one that is true with Restrict commands on and off. */
export const discoveryHelpCorrections: Partial<Record<keyof Manifests, readonly (readonly [generated: string, hosted: string])[]>> = {
  'ado-axi': [
    ['requires allowWrites; --file is unavailable.', `requires allowWrites ${writeGrantsApply}. --file is unavailable.`],
    ['-X/--method POST|PATCH|PUT|DELETE requires allowWrites, a server-listed relative path', '-X/--method POST|PATCH|PUT|DELETE requires Raw API read-writes access, not allowWrites, a relative path matching any configured write route'],
  ],
  'awx-axi': [
    ['requires administrator allowWrites and --confirm. Administrator allowWrites defaults off and gates previews and execution. Allow destructive deletes (allowDeletes) separately defaults off and additionally gates named deletes and bulk host operations. Allow security administration (allowSecurityAdministration) separately defaults off and additionally gates organization create/edit/delete, membership and administrator changes, user/team/role administration and token creation/revocation. Existing installs with writes enabled lose security-administration access until an administrator enables allowSecurityAdministration.',
      `requires --confirm. ${awxWriteGrants} Security administration is organization create/edit/delete, membership and administrator changes, user/team/role administration and token creation/revocation.`],
    [' Existing installs with writes enabled lose delete and bulk access until an administrator enables allowDeletes.', ''],
    ['they need raw API read-writes mode and a role raw API grant, refuse bulk/job_launch, and send launch credential passwords only while allowWrites is on.', 'they need raw API read-writes mode and a role raw API grant, and refuse bulk/job_launch.'],
  ],
  'beyondtrust-axi': [['Writes require administrator-selected exact operations, native preview, --execute and exact --confirm. Deletes additionally require Allow deletes and --confirm-delete.',
    `Writes require native preview, --execute and exact --confirm, and deletes also --confirm-delete. Writes require administrator-selected exact operations, and deletes Allow deletes, ${writeGrantsApply}.`]],
  'checkpoint-axi': [['Writes require administrator-enabled exact operations and native preview, --execute and exact --confirm.',
    `Writes require native preview, --execute and exact --confirm, and administrator-enabled exact operations ${writeGrantsApply}. An event action always needs its exact name selected.`]],
  'hybrid-axi': [['are off by default and selected independently; administrator-enabled operations still require native preview, --execute, exact --confirm and journal.',
    `require native preview, --execute, exact --confirm and journal, and independently selected administrator-enabled operations ${writeGrantsApply}.`]],
  'tenable-axi': [['require administrator-enabled operations, preview, --execute and exact --confirm.',
    `require preview, --execute and exact --confirm, and administrator-enabled operations ${writeGrantsApply}.`]],
  'gh-axi': [['Writes require an administrator-enabled exact operation, host preview and --confirm.',
    `Writes require host preview and --confirm, and an administrator-enabled exact operation ${writeGrantsApply}.`]],
  'gitea-axi': [
    ['Gitea managed reads and administrator-selected writes.', 'Gitea managed reads and named writes.'],
    ['Named writes are off by default; select exact native operation IDs', `Named writes require administrator-selected exact operations ${writeGrantsApply}. Select exact native operation IDs`],
    ['with artium-axi download and its selected gitea.*.download operation;', 'with artium-axi download and its gitea.*.download operation, selected like a named write;'],
  ],
  'ha-axi': [['Dedicated writes preview without --execute and require administrator write enablement, the matching grant ID and --execute --confirm <digest> to execute with the native intent journal.',
    `Dedicated writes preview without --execute and require --execute --confirm <digest> to execute with the native intent journal. They also require administrator write enablement and the matching grant ID ${writeGrantsApply}.`]],
  'proxmox-axi': [['administrator host operation grants, off by default.', `administrator host operation grants ${writeGrantsApply}.`]],
  'technitium-axi': [['Writes require host Write permission, an exact native grant, preview and exact confirmation.',
    `Writes require preview and exact confirmation, and host Write permission with an exact native grant ${writeGrantsApply}.`]],
  'shodan-axi': [['Local configuration and writes are unavailable.',
    `Local configuration is unavailable. Confirmed writes need an owner session, a saved write policy, and an administrator grant for each operation ${writeGrantsApply}.`]],
  'unifi-axi': [['exact native operation/variant grants; preview first,', `exact native operation/variant grants ${writeGrantsApply}. Preview first,`]],
}

/** A tool's inventory help as Artium serves it. Every hosted help, status, skill and CLI view takes it from here, never from the inventory. */
export function discoveryHelp<T extends keyof Manifests>(tool: T): Manifests[T]['discovery']['help'] {
  const help = toolManifests[tool].discovery.help
  return (typeof help === 'string' ? (discoveryHelpCorrections[tool] ?? []).reduce((text, [generated, hosted]) => text.replace(generated, () => hosted), help) : help) as Manifests[T]['discovery']['help']
}
