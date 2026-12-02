import type { Dirent, PathLike } from 'node:fs'

export function sortedReaddirSync(path: PathLike, options?: { recursive?: boolean }): string[]
export function sortedReaddirEntriesSync(path: PathLike): Dirent[]
