import type Database from 'better-sqlite3'

/**
 * For tests that write the role model by hand in shadow: they stand for a shadow rebuild that has always caught up with the old records,
 * so the shadow comparison runs and a shadow route does not rebuild over the hand-written role model.
 * It returns the release, for a test that shares its store with tests that let the rebuild run.
 */
export function keepShadowRebuildCurrent(db: Database.Database): () => void {
  db.exec(`UPDATE access_migration_state SET rebuilt_revision = source_revision WHERE id = 1;
    CREATE TEMP TRIGGER keep_shadow_rebuild_current AFTER UPDATE OF source_revision ON access_migration_state BEGIN UPDATE access_migration_state SET rebuilt_revision = NEW.source_revision WHERE id = 1; END;`)
  return () => db.exec('DROP TRIGGER IF EXISTS temp.keep_shadow_rebuild_current')
}
