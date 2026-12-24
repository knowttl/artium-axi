import type Database from 'better-sqlite3'

const statementCache = new WeakMap<Database.Database, Map<string, Database.Statement>>()
/** The prepared statement for `sql` on this database, prepared once. */
export function stmt(db: Database.Database, sql: string): Database.Statement {
  let cache = statementCache.get(db); if (!cache) statementCache.set(db, cache = new Map())
  let prepared = cache.get(sql); if (!prepared) cache.set(sql, prepared = db.prepare(sql)); return prepared
}
