import { randomBytes, randomUUID } from 'node:crypto'
import type Database from 'better-sqlite3'
import { hashToken } from '../../src/server/auth/tokens.js'
import argon2 from 'argon2'

// The synthetic role gives every tool at Read/write on every instance and host, and on each instance added later.
function grantSyntheticRole(db: Database.Database, userId: string): void {
  db.exec(`INSERT OR IGNORE INTO roles (id, name) VALUES ('synthetic-role', 'Synthetic Role');
    INSERT OR IGNORE INTO role_tool_access (role_id, tool, later_level) SELECT 'synthetic-role', name, CASE name WHEN 'ssh-axi' THEN 'none' ELSE 'write' END FROM tools;
    INSERT OR IGNORE INTO role_instance_levels (role_id, tool, credential_id, level) SELECT 'synthetic-role', tool, id, 'write' FROM credentials;
    INSERT OR IGNORE INTO role_ssh_hosts (role_id, host_id) SELECT 'synthetic-role', id FROM ssh_hosts`)
  db.prepare("UPDATE users SET role_id = 'synthetic-role' WHERE id = ?").run(userId)
}

/** Seeds the synthetic user, with the synthetic role unless `withRole` is false. */
export async function seedToolUser(db: Database.Database, { withRole = true } = {}): Promise<void> {
  // Seed a real, inexpensive fixture hash without changing production defaults.
  const hash = await argon2.hash('CANARY-local-password', { type: argon2.argon2id, memoryCost: 1024, timeCost: 1, parallelism: 1 })
  db.prepare(`INSERT INTO users (id, username, display_name, password_hash, must_change)
    VALUES ('synthetic-development-user', 'synthetic-user', 'Synthetic User', ?, 0)`).run(hash)
  if (withRole) grantSyntheticRole(db, 'synthetic-development-user')
}

export function grantToolAccess(db: Database.Database, userId: string): void {
  db.prepare("INSERT INTO users (id, username, display_name, password_hash) VALUES (?, ?, ?, 'CANARY-hash')").run(userId, userId, userId)
  grantSyntheticRole(db, userId)
}

export function allowRawApi(db: Database.Database, tool: string, mode: 'read' | 'read-writes' = 'read-writes',
  write: string[] = ['POST **', 'PATCH **', 'PUT **', 'DELETE **']): void {
  db.prepare('UPDATE tools SET raw_api_mode = ?, raw_api_routes = ? WHERE name = ?').run(mode, JSON.stringify({ get: [], write }), tool)
  db.prepare("UPDATE role_tool_access SET raw_api = 1 WHERE role_id = 'synthetic-role' AND tool = ?").run(tool)
}

// Fixture issuance is excluded from server source and refuses non-test execution.
export function issueTestAccessToken(db: Database.Database, userId: string, now = Date.now()): string {
  if (process.env.NODE_ENV !== 'test') throw new Error('Token fixture issuance requires NODE_ENV=test')
  const token = randomBytes(32).toString('base64url')
  const familyId = randomUUID()
  db.transaction(() => {
    db.prepare('INSERT INTO session_families (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
      .run(familyId, userId, now, now + 12 * 60 * 60 * 1000)
    db.prepare("INSERT INTO tokens (hash, type, family_id, user_id, expires_at) VALUES (?, 'access', ?, ?, ?)")
      .run(hashToken(token), familyId, userId, now + 60 * 60 * 1000)
  })()
  return token
}
