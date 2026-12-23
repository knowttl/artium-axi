import { readFileSync } from 'node:fs'

// /proc/net/dev lists every interface in the caller's network namespace.
export function nonLoopbackInterfaces() {
  let table: string
  try { table = readFileSync('/proc/net/dev', 'utf8') } catch { return ['(cannot read /proc/net/dev)'] }
  return table.split('\n').slice(2).map(line => line.split(':')[0]!.trim()).filter(name => name !== '' && name !== 'lo')
}

export function assertEgressIsolated() {
  const interfaces = nonLoopbackInterfaces()
  if (interfaces.length === 0) return
  const listed = interfaces.length > 3 ? `${interfaces.slice(0, 3).join(', ')} and ${interfaces.length - 3} more` : interfaces.join(', ')
  throw new Error(`Tests must run in a loopback-only network namespace, but this one has ${listed}. ` +
    'Run them through a pnpm test script, or prefix the command with python3 -I scripts/egress-isolation.py.')
}
