import type { RunnerInput } from '../runner/input.js'

type Route = { command: string, effect?: string, canonicalCommand?: string }

export function classifyCommand(routes: readonly Route[], resolve: (args: readonly string[], input?: RunnerInput) => { command: string, help?: boolean },
  args: readonly string[], input?: RunnerInput): { command: string, effect: 'read' | 'write' } {
  const name = args.join(' '), exact = routes.find(r => r.command === name)
  if (exact) return { command: exact.canonicalCommand ?? (exact.command || 'home'), effect: exact.effect === 'read' || exact.effect === 'local' ? 'read' : 'write' }
  let inv: { command: string, help?: boolean }
  try { inv = resolve(args, input) } catch { return { command: 'unknown', effect: 'write' } }
  const route = routes.find(r => (r.canonicalCommand ?? (r.command || 'home')) === inv.command)
  const info = !route && (inv.command === 'version' && args.length === 1 && ['--version', '-v', '-V'].includes(args[0])
    || inv.help && (inv.command === 'home' || inv.command === 'help' || routes.some(r => r.command.startsWith(inv.command + ' '))))
  return { command: inv.command, effect: info || route && (route.effect === 'read' || route.effect === 'local') ? 'read' : 'write' }
}
