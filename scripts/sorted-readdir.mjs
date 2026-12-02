import { readdirSync } from 'node:fs'

function compareCodeUnits(left, right) {
  return left < right ? -1 : left > right ? 1 : 0
}

export function sortedReaddirSync(path, options) {
  const entries = options?.recursive
    ? readdirSync(path, { recursive: true, encoding: 'utf8' })
    : readdirSync(path, { encoding: 'utf8' })
  return entries.sort(compareCodeUnits)
}

export function sortedReaddirEntriesSync(path) {
  return readdirSync(path, { withFileTypes: true }).sort((left, right) =>
    left.name.localeCompare(right.name, 'en') || compareCodeUnits(left.name, right.name))
}
