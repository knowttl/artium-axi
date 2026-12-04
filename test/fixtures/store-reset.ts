import type Database from 'better-sqlite3'

interface TableSeed {
  table: string
  columns: string[]
  rows: Record<string, unknown>[]
}

interface TriggerDefinition {
  name: string
  sql: string
}

function quoteIdentifier(name: string): string {
  return `"${name.replaceAll('"', '""')}"`
}

export function createStoreSnapshot(db: Database.Database): (targetDb?: Database.Database) => void {
  const baselineTriggers = db.prepare(
    "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND sql IS NOT NULL ORDER BY name",
  ).all() as TriggerDefinition[]
  const tables = (db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'migrations' ORDER BY name",
  ).all() as { name: string }[]).map(row => row.name)
  const hasSequence = Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'").get())
  const seeds: TableSeed[] = []
  for (const table of tables) {
    const columns = (db.prepare(`PRAGMA table_info(${quoteIdentifier(table)})`).all() as { name: string }[]).map(column => column.name)
    if (columns.length === 0) continue
    const quotedColumns = columns.map(quoteIdentifier).join(', ')
    const rows = db.prepare(`SELECT ${quotedColumns} FROM ${quoteIdentifier(table)}`).all() as Record<string, unknown>[]
    if (rows.length === 0) continue
    seeds.push({ table, columns, rows })
  }
  return (targetDb: Database.Database = db) => {
    const foreignKeys = targetDb.pragma('foreign_keys', { simple: true }) === 1
    if (foreignKeys) targetDb.pragma('foreign_keys = OFF')
    try {
      targetDb.transaction(() => {
        for (const { name } of targetDb.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'").all() as { name: string }[]) {
          targetDb.exec(`DROP TRIGGER IF EXISTS ${quoteIdentifier(name)}`)
        }
        for (const table of tables) targetDb.exec(`DELETE FROM ${quoteIdentifier(table)}`)
        if (hasSequence) targetDb.exec('DELETE FROM sqlite_sequence')
        for (const { table, columns, rows } of seeds) {
          const quotedColumns = columns.map(quoteIdentifier).join(', ')
          const placeholders = columns.map(() => '?').join(', ')
          const insert = targetDb.prepare(`INSERT INTO ${quoteIdentifier(table)} (${quotedColumns}) VALUES (${placeholders})`)
          for (const row of rows) insert.run(...columns.map(column => row[column]))
        }
        for (const { sql } of baselineTriggers) targetDb.exec(sql)
        if ((targetDb.pragma('foreign_key_check') as unknown[]).length > 0) {
          throw new Error('Store snapshot reset violated foreign key constraints')
        }
      }).immediate()
    } finally {
      if (foreignKeys) targetDb.pragma('foreign_keys = ON')
    }
  }
}
