CREATE TABLE IF NOT EXISTS bazaar_oauth_states (
  state_hash TEXT PRIMARY KEY CHECK(length(state_hash)=64),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bazaar_oauth_tokens (
  id INTEGER PRIMARY KEY CHECK(id=1),
  iv TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE bazaar_billing_verifications_new (
  purchase_token_sha256 TEXT PRIMARY KEY CHECK(length(purchase_token_sha256) = 64),
  product_id TEXT NOT NULL,
  base_plan_id TEXT NOT NULL CHECK(base_plan_id IN ('monthly','quarterly','annual')),
  subscription_state TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  auto_renewing INTEGER NOT NULL CHECK(auto_renewing IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO bazaar_billing_verifications_new (
  purchase_token_sha256, product_id, base_plan_id, subscription_state,
  expires_at, auto_renewing, created_at, updated_at
)
SELECT
  purchase_token_sha256, product_id, base_plan_id, subscription_state,
  expires_at, auto_renewing, created_at, updated_at
FROM bazaar_billing_verifications;
DROP TABLE bazaar_billing_verifications;
ALTER TABLE bazaar_billing_verifications_new RENAME TO bazaar_billing_verifications;
CREATE INDEX IF NOT EXISTS idx_bazaar_billing_expiry
  ON bazaar_billing_verifications(expires_at);
