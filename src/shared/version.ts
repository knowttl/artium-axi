import metadata from '../../package.json' with { type: 'json' }

export const cliVersion = metadata.version
export const firstVersionWithUpdate = '0.0.10'
const parseVer = (v: string) => /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/.exec(v)
const cmpTuple = (a: RegExpExecArray, b: RegExpExecArray) => {
  for (let i = 1; i <= 3; i++) if (BigInt(a[i]) !== BigInt(b[i])) return BigInt(a[i]) > BigInt(b[i]) ? 1 : -1
  return 0
}
export function acceptsCliVersion(value: string): boolean {
  const a = parseVer(value), r = parseVer(cliVersion)
  if (!a || !r) return false
  const c = cmpTuple(a, r)
  return c !== 0 ? c > 0 : a[4] === undefined || a[4] === r[4]
}
export function hasCliUpdateCommand(value: unknown): boolean {
  if (typeof value !== 'string') return false
  const a = parseVer(value), f = parseVer(firstVersionWithUpdate)
  if (!a || !f) return false
  if (a[4]?.split('.').some(id => !/^[0-9A-Za-z-]+$/.test(id) || /^0\d+$/.test(id))) return false
  if (a[5]?.split('.').some(id => !/^[0-9A-Za-z-]+$/.test(id))) return false
  const c = cmpTuple(a, f)
  return c !== 0 ? c > 0 : a[4] === undefined
}
