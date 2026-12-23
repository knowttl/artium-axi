import { execFileSync } from 'node:child_process'
import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const parse = version => {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(version)
  if (!m) throw new Error(`pin freshness: unsupported version ${JSON.stringify(version)}`)
  return { core: m.slice(1, 4).map(Number), pre: m[4]?.split('.') ?? [] }
}
export const compareVersions = (a, b) => {
  const x = parse(a), y = parse(b)
  for (let i = 0; i < 3; i++) if (x.core[i] !== y.core[i]) return Math.sign(x.core[i] - y.core[i])
  if (!x.pre.length || !y.pre.length) return Math.sign(y.pre.length - x.pre.length)
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const p = x.pre[i], q = y.pre[i]
    if (p === undefined || q === undefined) return p === undefined ? -1 : 1
    if (p === q) continue
    const pn = /^\d+$/.test(p), qn = /^\d+$/.test(q)
    if (pn && qn) return Math.sign(Number(p) - Number(q))
    return pn ? -1 : qn ? 1 : p < q ? -1 : 1
  }
  return 0
}
export const parseDistTags = text => {
  const tags = JSON.parse(text)
  if (tags === null || typeof tags !== 'object' || Object.getPrototypeOf(tags) !== Object.prototype || typeof tags.latest !== 'string'
    || !Object.values(tags).every(v => typeof v === 'string' && parse(v))) throw new Error(`pin freshness: unexpected dist-tags ${JSON.stringify(tags)}`)
  return tags
}
export const newerRelease = (pinned, distTags) => {
  const candidates = parse(pinned).pre.length ? Object.values(distTags) : [distTags.latest]
  return candidates.filter(v => compareVersions(v, pinned) > 0).sort(compareVersions).at(-1)
}

if (process.argv[1] && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])) {
  const pins = JSON.parse(readFileSync(new URL('../tools/package.json', import.meta.url), 'utf8')).dependencies
  const stale = []
  let failed = false
  for (const [name, pinned] of Object.entries(pins)) {
    try {
      const latest = newerRelease(pinned, parseDistTags(execFileSync('npm', ['view', name, 'dist-tags', '--json'], { encoding: 'utf8', timeout: 60_000 })))
      if (latest) stale.push({ name, pinned, latest })
    } catch (error) {
      console.error(`pin freshness: registry lookup failed for ${name}: ${error instanceof Error ? error.message : String(error)}`)
      process.exitCode = 1
      failed = true
      break
    }
  }
  if (!failed) {
    for (const { name, pinned, latest } of stale) console.log(`stale pin: ${name} is pinned at ${pinned}, npm has newer ${latest}`)
    console.log(`pin freshness: ${Object.keys(pins).length} pins checked, ${stale.length} stale`)
    if (stale.length) {
      console.log('Review each newer release, re-pin tools/package.json and regenerate the inventories; pnpm test then names every new upstream command that needs an admit or block decision.')
      process.exitCode = 1
    }
  }
}
