import { fileURLToPath } from 'node:url'
import { resolve, relative, isAbsolute, basename, dirname } from 'node:path'
import { StoreUpgradeRefused } from './store/db.js'
import { MasterKeyMismatch } from './store/key-provider.js'
import { diagnosticCode } from '../shared/diagnostic.js'

const moduleRoot = resolve(fileURLToPath(new URL('../../', import.meta.url)))
const applicationRoot = basename(moduleRoot) === 'dist' ? dirname(moduleRoot) : moduleRoot

export function errorDiagnostic(error: unknown): { errorCode?: string, frames?: string[], requiredKeyId?: string, message?: string, next?: string } {
  if (!(error instanceof Error)) return {}
  const errorCode = diagnosticCode((error as NodeJS.ErrnoException).code) ?? undefined
  const frames = (error.stack ?? '').split('\n').slice(1).flatMap(line => {
    const match = /^\s+at (?:[^()\n]+ \()?((?:file:\/\/\/|\/)[^()\s]+):(\d+):\d+\)?$/.exec(line)
    if (!match) return []
    let path: string
    try { path = match[1].startsWith('file:') ? fileURLToPath(match[1]) : match[1] } catch { return [] }
    const location = relative(applicationRoot, resolve(path))
    return isAbsolute(location) || !/^(?:dist|node_modules)\/[a-zA-Z0-9_@./+-]+\.[cm]?js$/.test(location) || location.split('/').includes('..') ? [] : [`${location}:${match[2]}`]
  }).slice(0, 5)
  return { ...(errorCode ? { errorCode } : {}), ...(frames.length ? { frames } : {}),
    ...(error instanceof MasterKeyMismatch && /^[a-f0-9]{64}$/.test(error.requiredKeyId) ? { requiredKeyId: error.requiredKeyId } : {}),
    ...(error instanceof StoreUpgradeRefused ? { message: error.message, next: error.next } : {}) }
}
