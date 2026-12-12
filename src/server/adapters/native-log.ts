import { closeSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

export function initializeNativeWriteLog(path: string, now = Date.now()): void {
  for (const suffix of ['.lock', '.retention']) { try { unlinkSync(`${path}${suffix}`) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e } }
  retainNativeWriteLog(path, now)
}

export function retainNativeWriteLog(path: string, now = Date.now()): void {
  let lock: number; try { lock = openSync(`${path}.lock`, 'wx', 0o600) } catch (e) { if (['ENOENT', 'EEXIST'].includes((e as NodeJS.ErrnoException).code!)) return; throw e }
  const tmp = `${path}.retention`; let created = false
  try {
    let content: string; try { content = readFileSync(path, 'utf8') } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return; throw e }
    if (content && !content.endsWith('\n')) throw new Error('Incomplete native write journal')
    const records = content.split('\n').filter(Boolean).map(line => {
      const r = JSON.parse(line) as { kind: string, intentKey: string, time: string }
      if (!['intent', 'outcome'].includes(r.kind) || !/^[a-f0-9]{64}$/.test(r.intentKey) || !Number.isFinite(Date.parse(r.time))) throw new Error('Invalid native write journal')
      return { line, r }
    })
    const cutoff = now - 90 * 24 * 60 * 60 * 1000, retained = new Set(records.filter(({ r }) => Date.parse(r.time) >= cutoff).map(({ r }) => r.intentKey))
    const lines = records.filter(({ r }) => retained.has(r.intentKey)).map(({ line }) => line)
    if (lines.length === records.length) return
    const fd = openSync(tmp, 'wx', 0o600); created = true
    try { writeFileSync(fd, lines.length ? `${lines.join('\n')}\n` : ''); fsyncSync(fd) } finally { closeSync(fd) }
    renameSync(tmp, path)
    const dir = openSync(dirname(path), 'r'); try { fsyncSync(dir) } finally { closeSync(dir) }
  } finally {
    try { if (created) unlinkSync(tmp) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e }
    closeSync(lock); unlinkSync(`${path}.lock`)
  }
}
