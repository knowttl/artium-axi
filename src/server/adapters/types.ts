import type { ToolSettings } from '../policy/tool-settings.js'
import type { z } from 'zod'
import type { Serializable } from 'node:child_process'
import type { CredentialReference, ToolName } from '../store/credential-store.js'
import type { SensitiveArguments } from '../audit/redact.js'
import type { RunnerInput } from '../runner/input.js'
import type { CredentialProfile } from './credential-profile.js'
import type { TransferScope } from '../../shared/api.js'
import type { PrivateOutput, PublicContent } from '../runner/scan.js'

export interface TemporaryFile { name: string; content: string | Uint8Array; appendTrustedCa?: boolean; appendTrustedCaAt?: readonly string[] }

export interface PreparedCall {
  requiresPreview?: boolean
  proxmox?: { origin: string, identity: string, password: boolean, authenticate: boolean, stream?: { duplex: boolean, spice: boolean, upload: boolean, preview: boolean, operation: string } }
  publicContent?: PublicContent; mutationReceipt?: import('../runner/runner.js').RunnerLimits['mutationReceipt']; beforeSpawn?: () => void; kubernetesWorkflowRoot?: string
  executable: string; args: string[]; invocation?: { command: string, help: boolean, credentialAuth?: 'device', nativeGh?: boolean, checkArgs?: string[] }
  environment: Record<string, string>; pathPrefix?: string; trustedIpc?: Serializable; files: TemporaryFile[]; secrets: string[]; fileArguments?: readonly number[]
  effect?: 'read' | 'write'; nativeReadOnlyPreview?: boolean
  protectedResult?: { operation: string } & ({ source: 'projection' } | { source: 'file', name: string, flag: string } | { source: 'pipe', flag: string, argumentIndex: number } | { source: 'proxmox' })
  write?: { operation: string, target: string, checkArgs: string[], afterCheck?: string }; preview?: { operation: string, target: string, confirm: string }
  limits: { timeoutMs: number, directoryScope?: string, terminationGraceMs?: number, runtime?: 'python', nodeHeapMiB?: number, systemCaBundle?: import('../runner/runner.js').GoTransportTrust, privateOutput?: PrivateOutput, validateOutput?: (stdout: string) => void }
}

export interface Adapter<Credential> {
  name: ToolName; executable: string; credentialSchema: z.ZodType<Credential>; credentialProfile?: CredentialProfile; timeoutMs: number
  /** Whether the installed tool can be told to show secrets, for an adapter whose run profile is not its `credentialProfile`. */
  knowsShowSecrets?: boolean
  blockedFlags: readonly string[]; allowedFlagValues: Readonly<Record<string, readonly string[]>>
  sensitiveArguments(args: readonly string[]): SensitiveArguments; sensitiveInput?(args: readonly string[], input?: RunnerInput): boolean
  rawApi?: { commands: readonly string[], writes: boolean, help(args: readonly string[], input?: RunnerInput): boolean, effect?(args: readonly string[], input?: RunnerInput): 'read' | 'write', pathPrefix?(reference: CredentialReference): Promise<string> }
  openPassthroughs?: readonly string[]; requiresRoleWriteGrant?: boolean
  classify(args: readonly string[], input?: RunnerInput): { command: string, effect: 'read' | 'write' }
  /**
   * The Safety limit checks this adapter's prepare makes from the tool's settings beyond the runner's own, including on a request that only previews.
   * Prepare calls it, and Check a call calls it without preparing, so the two cannot drift.
   */
  prepareLimits?(args: readonly string[], input: RunnerInput | undefined, settings: ToolSettings): void
  argumentDependentCommands: readonly string[] | 'all'
  sendsCallerData: readonly string[]
  executesWrite?(args: readonly string[], input?: RunnerInput): boolean; nestedOperations?(args: readonly string[], input?: RunnerInput): { command: string, effect: 'read' | 'write' }[]
  kubernetesContinuation?(args: readonly string[], input?: RunnerInput): { command: 'preview' | 'confirm', help: true } | { command: 'preview' | 'confirm', help: false, root: string | undefined, key: string } | undefined
  authorizeOperation?(command: string, settings: ToolSettings, args?: readonly string[], input?: RunnerInput): void
  validateArgs(args: readonly string[], input?: RunnerInput): void | { help?: boolean }
  prepare(args: readonly string[], reference: CredentialReference, input?: RunnerInput, context?: { rawReadWrites: boolean }): Promise<PreparedCall>
  prepareForCaller?(args: readonly string[], userId: string, input?: RunnerInput): Promise<PreparedCall>
  prepareArtifact?(args: string[], reference: CredentialReference, scope: TransferScope): Promise<PreparedCall>
  invalidateCredential?(reference: CredentialReference): void
}
