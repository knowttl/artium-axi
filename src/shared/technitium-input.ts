import inventory from '../../tools/inventories/technitium-axi.json' with { type: 'json' }
import { ArtiumError } from './errors.js'
import type { RunInput } from './api.js'

let secretNames: ReadonlySet<string> | undefined
export const technitiumSecretNames = (): ReadonlySet<string> => secretNames ??= new Set([...inventory.writeContracts.flatMap(c => c.secrets), 'sharedSecret', 'proxyPassword'])
export const technitiumObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
export interface TechnitiumInput { parameters: Record<string, unknown>; baseline?: Record<string, unknown>; upload?: { file: string, format?: string }; encoding?: string; secrets?: Record<string, string> }

export function technitiumInput(operation: string, name: string, input: RunInput): { body: TechnitiumInput, assets: string[] } {
  const file = input.files?.find(f => f.name === name)
  let value: unknown
  try { value = JSON.parse(Buffer.from(file?.contentBase64 ?? '', 'base64').toString('utf8')) } catch { throw new ArtiumError('INVALID_INPUT') }
  if (!technitiumObject(value) || !technitiumObject(value.parameters) || Object.keys(value).some(k => !['parameters', 'baseline', 'upload', 'encoding', 'secrets'].includes(k)) || (value.baseline !== undefined && !technitiumObject(value.baseline))) throw new ArtiumError('INVALID_INPUT')
  if (operation === 'OP-003' && ['user', 'pass', 'totp'].some(k => Object.hasOwn(value.parameters as object, k))) throw new ArtiumError('FLAG_BLOCKED')
  const secrets = value.secrets ?? {}
  if (!technitiumObject(secrets) || Object.entries(secrets).some(([k, s]) => !/^TECHNITIUM_INPUT_[A-Z0-9_]+$/.test(k) || typeof s !== 'string' || s.includes('\0') || Buffer.byteLength(s) > 65536) || Buffer.byteLength(JSON.stringify(secrets)) > 65536) throw new ArtiumError('INVALID_INPUT')
  const assets: string[] = [], used = new Set<string>()
  const asset = (p: unknown) => { if (typeof p !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(p) || p === name || !input.files?.some(f => f.name === p)) throw new ArtiumError('FLAG_BLOCKED'); assets.push(p) }
  if (value.upload !== undefined) {
    if (!['OP-022', 'OP-023', 'OP-072', 'OP-073', 'OP-085'].includes(operation) || !technitiumObject(value.upload) || Object.keys(value.upload).some(k => k !== 'file' && k !== 'format')) throw new ArtiumError('INVALID_INPUT')
    asset(value.upload.file)
  }
  if (operation === 'OP-076' && value.parameters.config !== undefined) {
    if (!technitiumObject(value.parameters.config) || Object.keys(value.parameters.config).join(',') !== 'file') throw new ArtiumError('FLAG_BLOCKED')
    asset(value.parameters.config.file)
  }
  const visit = (node: unknown, key = '', depth = 0): void => {
    if (depth > 24) throw new ArtiumError('INVALID_INPUT')
    if (technitiumSecretNames().has(key)) { if (!technitiumObject(node) || Object.keys(node).join(',') !== 'env' || typeof node.env !== 'string' || !Object.hasOwn(secrets, node.env)) throw new ArtiumError('FLAG_BLOCKED'); used.add(node.env) }
    else if (Array.isArray(node)) for (const item of node) visit(item, '', depth + 1)
    else if (technitiumObject(node)) for (const [n, child] of Object.entries(node)) { if (n === 'env' || n === 'file') throw new ArtiumError('FLAG_BLOCKED'); if (!(operation === 'OP-076' && key === '' && n === 'config')) visit(child, n, depth + 1) }
  }
  visit(value.parameters); if (value.baseline) visit(value.baseline)
  if (Object.keys(secrets).some(k => !used.has(k))) throw new ArtiumError('INVALID_INPUT')
  if (input.files?.some(f => f.name !== name && !assets.includes(f.name))) throw new ArtiumError('UNSUPPORTED_INPUT')
  return { body: value as unknown as TechnitiumInput, assets }
}
