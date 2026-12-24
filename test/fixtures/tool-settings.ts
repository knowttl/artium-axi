import type { ToolSettings } from '../../src/server/policy/tool-settings.js'

/** Native settings a test hands an adapter or a limit check directly, as `toolSettings` would. */
export const testSettings = (settings: Record<string, unknown>): ToolSettings => settings as ToolSettings

/** Turns "Restrict commands" on for every tool, as on a store upgraded to this version, for tests of today's Safety limits. */
export const restrictEveryTool = (db: { prepare(sql: string): { run(): unknown } }): void => { db.prepare('UPDATE tools SET restrict_commands = 1').run() }
