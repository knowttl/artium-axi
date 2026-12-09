CREATE TABLE key_vaults (
  id TEXT PRIMARY KEY,
  tool TEXT NOT NULL UNIQUE CHECK (tool = 'keyvault:' || id),
  name TEXT NOT NULL UNIQUE CHECK (name GLOB '[a-z0-9]*' AND length(name) BETWEEN 1 AND 32),
  is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
  schema_version INTEGER NOT NULL,
  key_id TEXT NOT NULL,
  nonce BLOB NOT NULL CHECK (length(nonce) = 12),
  ciphertext BLOB NOT NULL,
  authentication_tag BLOB NOT NULL CHECK (length(authentication_tag) = 16),
  revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
  updated_at INTEGER NOT NULL,
  updated_by TEXT REFERENCES users(id)
);
CREATE UNIQUE INDEX key_vaults_default ON key_vaults (is_default) WHERE is_default = 1;
