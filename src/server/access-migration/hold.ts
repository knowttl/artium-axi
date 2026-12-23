import type Database from 'better-sqlite3'
import { ArtiumError } from '../../shared/errors.js'

// The hold of proposal section 7.3. It lives in server memory only, so a crash or restart releases it, and it lapses at its time limit.

export type HeldStep = 'trial' | 'finish'
interface Hold { step: HeldStep; until: number }
const holds = new WeakMap<Database.Database, Hold>(), changes = new WeakMap<Database.Database, number>()

/** The step holding changes that could give access, or undefined when nothing is held or the hold lapsed. */
export function heldStep(db: Database.Database, now = Date.now()): HeldStep | undefined {
  const hold = holds.get(db); return hold && hold.until > now ? hold.step : undefined
}
/** Holds changes that could give access until the returned release is called or `limitMs` passes. Only one step can hold at a time. */
export function holdAccessChanges(db: Database.Database, step: HeldStep, limitMs: number, now = Date.now()): { until: number; release: () => void } {
  if (heldStep(db, now)) throw new ArtiumError('ACCESS_CHANGE_HELD')
  const hold: Hold = { step, until: now + limitMs }; holds.set(db, hold)
  return { until: hold.until, release: () => { if (holds.get(db) === hold) holds.delete(db) } }
}
export const refuseWhileHeld = (db: Database.Database): void => { if (heldStep(db)) throw new ArtiumError('ACCESS_CHANGE_HELD') }

/** Counts every access change the server commits, so a held step can tell that something changed while it waited and start over. */
export const noteAccessChange = (db: Database.Database): void => { changes.set(db, (changes.get(db) ?? 0) + 1) }
export const accessChangeCount = (db: Database.Database): number => changes.get(db) ?? 0
