import { execFileSync, fork, spawn, type ChildProcess, type ChildProcessByStdio, type ChildProcessWithoutNullStreams, type ExecFileSyncOptionsWithStringEncoding, type ForkOptions, type SpawnOptions, type SpawnOptionsWithoutStdio, type SpawnOptionsWithStdioTuple, type StdioNull, type StdioPipe } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import type { Readable } from 'node:stream'
import { pathToFileURL } from 'node:url'
import { toolPaths } from './config.js'
import type { ToolName } from './store/credential-store.js'

// The one place Artium starts a tool's process or loads a tool's code. scripts/tool-process-policy.ts refuses both anywhere else in the server.

/** The variable that tells a tool it runs hosted by Artium, with the prefix of the tool's other variables: `UNIFI_AXI_HOSTED` for unifi-axi. */
export const hostedMarker = (tool: ToolName): string => `${tool.toUpperCase().replaceAll('-', '_')}_HOSTED`

/** The environment a tool's process gets. The marker comes last, so no caller, credential or setting can remove or change it. */
export const toolEnvironment = (tool: ToolName, environment: NodeJS.ProcessEnv | undefined): NodeJS.ProcessEnv => ({ ...environment, [hostedMarker(tool)]: '1' })

export function spawnTool(tool: ToolName, command: string, args: readonly string[], options: SpawnOptionsWithoutStdio): ChildProcessWithoutNullStreams
export function spawnTool(tool: ToolName, command: string, args: readonly string[], options: SpawnOptionsWithStdioTuple<StdioNull, StdioPipe, StdioPipe>): ChildProcessByStdio<null, Readable, Readable>
export function spawnTool(tool: ToolName, command: string, args: readonly string[], options: SpawnOptions): ChildProcess
export function spawnTool(tool: ToolName, command: string, args: readonly string[], options: SpawnOptions): ChildProcess {
  return spawn(command, args, { ...options, env: toolEnvironment(tool, options.env) })
}

export const forkTool = (tool: ToolName, modulePath: string, args: readonly string[], options: ForkOptions) =>
  fork(modulePath, args, { ...options, env: toolEnvironment(tool, options.env) })

export const execToolSync = (tool: ToolName, command: string, args: readonly string[], options: ExecFileSyncOptionsWithStringEncoding): string =>
  execFileSync(command, args, { ...options, env: toolEnvironment(tool, options.env) })

/** Loads a module of a tool into the server itself. The server is the tool's host, so it carries the tool's marker too, set before the module can read it. */
export async function importTool<T>(tool: keyof typeof toolPaths, path: string): Promise<T> {
  process.env[hostedMarker(tool)] = '1'
  return await import(pathToFileURL(resolve(dirname(toolPaths[tool]), '..', path)).href) as T
}
