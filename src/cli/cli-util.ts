import { encode } from '@toon-format/toon'
import { ArtiumError } from '../shared/errors.js'

export function parseCliFlags(args: string[], start: number, valueFlags: ReadonlySet<string>, switchFlags: ReadonlySet<string>, allowDashValueFor?: ReadonlySet<string>) {
  const values = new Map<string, string>(), switches = new Set<string>(), positional: string[] = []
  for (let i = start; i < args.length; i++) {
    const t = args[i]
    if (!t.startsWith('-')) positional.push(t)
    else if (switchFlags.has(t)) { if (switches.has(t)) throw new ArtiumError('INVALID_INPUT'); switches.add(t) }
    else if (valueFlags.has(t) && !values.has(t) && args[i + 1] && (allowDashValueFor?.has(t) || !args[i + 1].startsWith('--'))) values.set(t, args[++i])
    else throw new ArtiumError('INVALID_INPUT')
  }
  return { values, switches, positional }
}
export function parseIntFlag(values: Map<string, string>, name: string, positive = false, fallback?: number): number | undefined {
  const raw = values.get(name)
  if (raw === undefined) return fallback
  if (!(positive ? /^[1-9]\d*$/ : /^\d+$/).test(raw) || !Number.isSafeInteger(Number(raw))) throw new ArtiumError('INVALID_INPUT')
  return Number(raw)
}
export const renderOutput = (value: unknown, json: boolean): string => (json ? JSON.stringify(value) : encode(value)) + '\n'
export async function pollUntilDone<T>(step: () => Promise<T>, done: (v: T) => boolean): Promise<T> {
  for (;;) { const r = await step(); if (done(r)) return r }
}
