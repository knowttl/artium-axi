import proxmox from '../../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import type { ToolName } from '../store/credential-store.js'

/**
 * The commands that create or return a credential, by tool. The one list of them, so the owner's decision on how they are granted changes only this list.
 * They stay exactly as restricted as today for every tool, whether or not its "Restrict commands" setting is on:
 * a delegated token needs an exact pick of the command and never gets one read only, and the tool's own gate still applies (for example the Kubernetes credential switch).
 * Credential, token and secret routes the native tools refuse outright, such as Vectra API clients and Azure key listing, are not listed because no setting can open them.
 */
export const credentialCommands: Partial<Record<ToolName, readonly string[]>> = {
  'awx-axi': ['user token-create'], 'kubernetes-axi': ['create token'],
  'technitium-axi': ['user create-token', 'user create-single-use-token', 'admin session create-token', 'settings backup', 'settings set', 'settings restore', 'admin cluster primary transfer-config'],
  'proxmox-axi': [...proxmox.commands, ...proxmox.streamCommands].filter(c => c.privateResult).map(c => c.command),
}
export const credentialCommand = (tool: ToolName, command: string): boolean => credentialCommands[tool]?.includes(command) ?? false
