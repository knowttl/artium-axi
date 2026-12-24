import { AsyncLocalStorage } from 'node:async_hooks'
import type Database from 'better-sqlite3'
import { accessModel, type AccessModel } from '../store/access-settings.js'

// Which access model answers a call. Kept apart from policy.ts so the store can ask it without importing the access gates.

let comparing = false
/** Which model answers inside `answeringFrom`. */
export type AnsweringModel = 'old-model' | 'role-model'
const answering = new AsyncLocalStorage<AnsweringModel>()
/**
 * Runs `fn`, including its awaits, with every entry point answering from `model` and nothing compared or recorded.
 * "Check a call" uses it so a check never writes a mismatch, and so a paused trial can show what the role gives beside what is enforced.
 */
export const answeringFrom = <T>(model: AnsweringModel, fn: () => T): T => answering.run(model, fn)
/** The model `answeringFrom` set, if any. */
export const forcedModel = (): AnsweringModel | undefined => answering.getStore()
/** Whether a shadow comparison is running the role model's side. Entry points nested in it answer from the role model and are not compared again. */
export const isComparing = (): boolean => comparing
/** Runs the role model's side of a shadow comparison. */
export function comparingRoleModel<T>(fn: () => T): T { comparing = true; try { return fn() } finally { comparing = false } }
// A store from before the access model migration has only the old model, which then decides alone.
export const modelOf = (db: Database.Database): AccessModel | 'old-only' => { try { return accessModel(db) } catch (e) { if (e instanceof Error && /no such table: access_settings/.test(e.message)) return 'old-only'; throw e } }
/** True when the role model decides calls (`trial` and `final`). In `shadow` and `trial-paused` the old code decides on the old tables. */
export const roleModelDecides = (db: Database.Database): boolean => { const forced = answering.getStore(); if (forced) return forced === 'role-model'; if (comparing) return true; const model = modelOf(db); return model === 'trial' || model === 'final' }
