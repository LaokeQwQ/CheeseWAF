package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrSQLiteSchemaTooNew means the database was written by a newer CheeseWAF
// version and must not be opened by this binary.
var ErrSQLiteSchemaTooNew = errors.New("newer SQLite schema version")

const sqliteSchemaVersion = 10

// CurrentSQLiteSchemaVersion is the latest management SQLite schema supported
// by this build. Higher-level migration snapshots use this value to stay in
// lockstep with the runtime database migrations.
const CurrentSQLiteSchemaVersion = sqliteSchemaVersion

type sqliteMigration struct {
	version int
	name    string
	apply   func(context.Context, *sql.Tx) error
}

var sqliteMigrations = []sqliteMigration{
	{
		version: 1,
		name:    "initial schema",
		apply:   migrateSQLiteInitialSchema,
	},
	{
		version: 2,
		name:    "review decision claims",
		apply:   migrateSQLiteReviewDecisionClaims,
	},
	{
		version: 3,
		name:    "legacy rules to site custom rules",
		apply:   migrateSQLiteLegacyRules,
	},
	{
		version: 4,
		name:    "user username repair audit",
		apply:   migrateSQLiteUserUsernameRepairAudit,
	},
	{
		version: 5,
		name:    "user credential epochs",
		apply:   migrateSQLiteCredentialEpochs,
	},
	{
		version: 6,
		name:    "intel candidates and passkey credentials",
		apply:   migrateSQLiteIntelPasskey,
	},
	{
		version: 7,
		name:    "passkey administrative audit",
		apply:   migrateSQLitePasskeyAudit,
	},
	{
		version: 8,
		name:    "review decision claim leases",
		apply:   migrateSQLiteReviewDecisionClaimLeases,
	},
	{
		version: 9,
		name:    "automatic review claim marker",
		apply:   migrateSQLiteAutomaticReviewClaimMarker,
	},
	{
		version: 10,
		name:    "pending automatic review claim index",
		apply:   migrateSQLitePendingAutoClaims,
	},
}

type sqliteContextExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *SQLiteStore) Migrate(ctx context.Context) error {
	// journal_mode cannot be changed inside a transaction. Keep connection
	// setup outside the versioned migration transaction.
	if _, err := s.db.ExecContext(ctx, `PRAGMA journal_mode = WAL`); err != nil {
		return fmt.Errorf("configure SQLite journal mode: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return fmt.Errorf("configure SQLite foreign keys: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA recursive_triggers = ON`); err != nil {
		return fmt.Errorf("configure SQLite recursive triggers: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin SQLite migration: %w", err)
	}
	rollback := func(cause error) error {
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			return fmt.Errorf("%w (rollback failed: %v)", cause, rollbackErr)
		}
		return cause
	}

	version, err := readSQLiteSchemaVersion(ctx, tx)
	if err != nil {
		return rollback(fmt.Errorf("read SQLite schema version: %w", err))
	}
	if version > sqliteSchemaVersion {
		return rollback(fmt.Errorf("%w: database=%d supported=%d", ErrSQLiteSchemaTooNew, version, sqliteSchemaVersion))
	}

	for _, migration := range sqliteMigrations {
		if migration.version <= version {
			continue
		}
		if err := migration.apply(ctx, tx); err != nil {
			return rollback(fmt.Errorf("apply SQLite migration %d (%s): %w", migration.version, migration.name, err))
		}
		if err := setSQLiteSchemaVersion(ctx, tx, migration.version); err != nil {
			return rollback(fmt.Errorf("record SQLite migration %d (%s): %w", migration.version, migration.name, err))
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit SQLite migration: %w", err)
	}
	return nil
}

func readSQLiteSchemaVersion(ctx context.Context, db sqliteContextExecutor) (int, error) {
	var version int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}

func setSQLiteSchemaVersion(ctx context.Context, db sqliteContextExecutor, version int) error {
	if version < 0 {
		return fmt.Errorf("invalid SQLite schema version %d", version)
	}
	_, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, version))
	return err
}

func migrateSQLiteInitialSchema(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, schemaSQL); err != nil {
		return err
	}
	if err := ensureColumns(ctx, tx, "sites", []sqliteColumnMigration{
		{column: "loadbalance", statement: `ALTER TABLE sites ADD COLUMN loadbalance TEXT NOT NULL DEFAULT 'round_robin'`},
		{column: "waf_enabled", statement: `ALTER TABLE sites ADD COLUMN waf_enabled INTEGER NOT NULL DEFAULT 1`},
		{column: "waf_mode", statement: `ALTER TABLE sites ADD COLUMN waf_mode TEXT NOT NULL DEFAULT 'block'`},
		{column: "paranoia_level", statement: `ALTER TABLE sites ADD COLUMN paranoia_level INTEGER NOT NULL DEFAULT 3`},
		{column: "advanced", statement: `ALTER TABLE sites ADD COLUMN advanced TEXT NOT NULL DEFAULT '{}'`},
	}); err != nil {
		return fmt.Errorf("upgrade sites columns: %w", err)
	}
	return ensureColumns(ctx, tx, "review_items", []sqliteColumnMigration{
		{column: "source", statement: `ALTER TABLE review_items ADD COLUMN source TEXT NOT NULL DEFAULT ''`},
		{column: "param_name", statement: `ALTER TABLE review_items ADD COLUMN param_name TEXT NOT NULL DEFAULT ''`},
		{column: "fingerprint", statement: `ALTER TABLE review_items ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''`},
	})
}

func migrateSQLiteReviewDecisionClaims(ctx context.Context, tx *sql.Tx) error {
	return ensureColumns(ctx, tx, "review_items", []sqliteColumnMigration{
		{column: "decision_claim", statement: `ALTER TABLE review_items ADD COLUMN decision_claim TEXT NOT NULL DEFAULT ''`},
	})
}

func migrateSQLiteReviewDecisionClaimLeases(ctx context.Context, tx *sql.Tx) error {
	if err := ensureColumns(ctx, tx, "review_items", []sqliteColumnMigration{
		{column: "decision_claim_expires_at", statement: `ALTER TABLE review_items ADD COLUMN decision_claim_expires_at TEXT NOT NULL DEFAULT ''`},
	}); err != nil {
		return err
	}
	// Give in-flight owners from the previous schema a short grace period. A
	// process that already knows its token may finish before another owner can
	// reclaim it; abandoned claims then become recoverable.
	_, err := tx.ExecContext(ctx, `UPDATE review_items SET decision_claim_expires_at=? WHERE decision_claim<>'' AND decision_claim_expires_at=''`, formatTime(time.Now().UTC().Add(ReviewDecisionClaimLease)))
	return err
}

func migrateSQLiteAutomaticReviewClaimMarker(ctx context.Context, tx *sql.Tx) error {
	// Claims created before provenance was recorded may belong to a human.
	// Leave them at the false default: an unknown intent is never auto-replayed.
	return ensureColumns(ctx, tx, "review_items", []sqliteColumnMigration{
		{column: "decision_claim_auto", statement: `ALTER TABLE review_items ADD COLUMN decision_claim_auto INTEGER NOT NULL DEFAULT 0`},
	})
}

// The periodic recovery cursor walks only unfinished automatic jobs in ID order,
// not the full review history. Keep renewals out of the index key.
func migrateSQLitePendingAutoClaims(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_review_pending_auto_claims ON review_items(id)
        WHERE status='pending' AND decision_claim<>'' AND decision_claim_auto=1`)
	return err
}

func migrateSQLiteLegacyRules(ctx context.Context, tx *sql.Tx) error {
	rulesBySite := make(map[string][]Rule)
	ruleRows, err := tx.QueryContext(ctx, `SELECT id,site_id,name,description,pattern,location,action,severity,enabled,priority FROM rules ORDER BY site_id,priority,id`)
	if err != nil {
		return err
	}
	for ruleRows.Next() {
		rule, scanErr := scanRule(ruleRows)
		if scanErr != nil {
			_ = ruleRows.Close()
			return scanErr
		}
		rulesBySite[rule.SiteID] = append(rulesBySite[rule.SiteID], *rule)
	}
	if err := ruleRows.Err(); err != nil {
		_ = ruleRows.Close()
		return err
	}
	if err := ruleRows.Close(); err != nil {
		return err
	}
	if len(rulesBySite) == 0 {
		return nil
	}

	siteRows, err := tx.QueryContext(ctx, `SELECT id,advanced FROM sites`)
	if err != nil {
		return err
	}
	for siteRows.Next() {
		var siteID, rawAdvanced string
		if err := siteRows.Scan(&siteID, &rawAdvanced); err != nil {
			_ = siteRows.Close()
			return err
		}
		legacy := rulesBySite[siteID]
		if len(legacy) == 0 {
			continue
		}
		var advanced SiteAdvanced
		if rawAdvanced != "" && rawAdvanced != "{}" {
			var err error
			if advanced, err = DecodeStoredSiteAdvanced([]byte(rawAdvanced)); err != nil {
				_ = siteRows.Close()
				return fmt.Errorf("decode site %s advanced configuration: %w", siteID, err)
			}
		}
		seenID := make(map[string]struct{}, len(advanced.CustomRules))
		seenMatch := make(map[string]struct{}, len(advanced.CustomRules))
		for _, rule := range advanced.CustomRules {
			seenID[rule.ID] = struct{}{}
			seenMatch[rule.Location+"\n"+rule.Pattern] = struct{}{}
		}
		for _, rule := range legacy {
			matchKey := rule.Location + "\n" + rule.Pattern
			if _, exists := seenID[rule.ID]; exists {
				continue
			}
			if _, exists := seenMatch[matchKey]; exists {
				continue
			}
			advanced.CustomRules = append(advanced.CustomRules, SiteCustomRule{
				ID: rule.ID, Name: rule.Name, Description: rule.Description, Pattern: rule.Pattern,
				Location: rule.Location, Action: rule.Action, Severity: rule.Severity,
				Enabled: rule.Enabled, Priority: rule.Priority,
			})
			seenID[rule.ID] = struct{}{}
			seenMatch[matchKey] = struct{}{}
		}
		encoded, err := json.Marshal(advanced)
		if err != nil {
			_ = siteRows.Close()
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sites SET advanced=? WHERE id=?`, string(encoded), siteID); err != nil {
			_ = siteRows.Close()
			return err
		}
	}
	if err := siteRows.Err(); err != nil {
		_ = siteRows.Close()
		return err
	}
	if err := siteRows.Close(); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM rules`)
	return err
}

func migrateSQLiteUserUsernameRepairAudit(ctx context.Context, tx *sql.Tx) error {
	// No user foreign key: account deletion must not remove its repair history.
	_, err := tx.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS user_username_repairs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  old_username TEXT NOT NULL,
  new_username TEXT NOT NULL,
  actor TEXT NOT NULL,
  reason TEXT NOT NULL,
  revoked_sessions INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_username_repairs_user_time ON user_username_repairs(user_id, created_at DESC);
CREATE TRIGGER IF NOT EXISTS prevent_user_username_repair_update
BEFORE UPDATE ON user_username_repairs
BEGIN
  SELECT RAISE(ABORT, 'user username repair audit is append-only');
END;
CREATE TRIGGER IF NOT EXISTS prevent_user_username_repair_delete
BEFORE DELETE ON user_username_repairs
BEGIN
  SELECT RAISE(ABORT, 'user username repair audit is append-only');
END;`)
	return err
}

func migrateSQLiteCredentialEpochs(ctx context.Context, tx *sql.Tx) error {
	if err := ensureColumns(ctx, tx, "users", []sqliteColumnMigration{{column: "credential_epoch", statement: `ALTER TABLE users ADD COLUMN credential_epoch INTEGER NOT NULL DEFAULT 0`}}); err != nil {
		return fmt.Errorf("upgrade users columns: %w", err)
	}
	return ensureColumns(ctx, tx, "admin_sessions", []sqliteColumnMigration{{column: "credential_epoch", statement: `ALTER TABLE admin_sessions ADD COLUMN credential_epoch INTEGER NOT NULL DEFAULT 0`}})
}

type sqliteColumnMigration struct {
	column    string
	statement string
}

func ensureColumns(ctx context.Context, db sqliteContextExecutor, table string, migrations []sqliteColumnMigration) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	existing := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return err
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, migration := range migrations {
		if existing[migration.column] {
			continue
		}
		if _, err := db.ExecContext(ctx, migration.statement); err != nil {
			return err
		}
	}
	return nil
}

// schemaSQL is the immutable baseline for schema version 1. Future schema
// changes must be added as a new ordered migration above, not edited here.
const schemaSQL = `
CREATE TABLE IF NOT EXISTS sites (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  domains TEXT NOT NULL,
  upstreams TEXT NOT NULL,
  listen_port INTEGER NOT NULL DEFAULT 80,
  loadbalance TEXT NOT NULL DEFAULT 'round_robin',
  enable_ssl INTEGER NOT NULL DEFAULT 0,
  cert_file TEXT NOT NULL DEFAULT '',
  key_file TEXT NOT NULL DEFAULT '',
  waf_enabled INTEGER NOT NULL DEFAULT 1,
  waf_mode TEXT NOT NULL DEFAULT 'block',
  paranoia_level INTEGER NOT NULL DEFAULT 3,
  advanced TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rules (
  id TEXT PRIMARY KEY,
  site_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  pattern TEXT NOT NULL,
  location TEXT NOT NULL DEFAULT 'uri',
  action TEXT NOT NULL DEFAULT 'block',
  severity TEXT NOT NULL DEFAULT 'medium',
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 100,
  FOREIGN KEY(site_id) REFERENCES sites(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  two_fa_enabled INTEGER NOT NULL DEFAULT 0,
  two_fa_secret TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  role TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  target TEXT NOT NULL DEFAULT '',
  is_read INTEGER NOT NULL DEFAULT 0,
  is_pinned INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_rules_site_id ON rules(site_id);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user_id ON admin_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_notifications_user_order ON notifications(user_id, is_pinned DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_user_read ON notifications(user_id, is_read);

CREATE TABLE IF NOT EXISTS review_items (
  id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL DEFAULT '',
  site_id TEXT NOT NULL DEFAULT '',
  client_ip TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  uri TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  payload TEXT NOT NULL DEFAULT '',
  protection_level INTEGER NOT NULL DEFAULT 0,
  shape TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  param_name TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  ai_verdict TEXT NOT NULL DEFAULT '',
  decided_by_subject TEXT NOT NULL DEFAULT '',
  decided_by_name TEXT NOT NULL DEFAULT '',
  decided_by_role TEXT NOT NULL DEFAULT '',
  decided_at TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL DEFAULT '',
  applied_rule_id TEXT NOT NULL DEFAULT '',
  decision_claim TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_review_items_site_status ON review_items(site_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_review_items_category_time ON review_items(category, created_at DESC);

CREATE TABLE IF NOT EXISTS site_promotes (
  site_id TEXT PRIMARY KEY,
  until_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS totp_consumed (
  user_id TEXT NOT NULL,
  counter INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(user_id, counter)
);
CREATE INDEX IF NOT EXISTS idx_totp_consumed_expires ON totp_consumed(expires_at);
`

func migrateSQLiteIntelPasskey(ctx context.Context, tx *sql.Tx) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS intel_sources (id TEXT PRIMARY KEY, type TEXT NOT NULL, url TEXT NOT NULL DEFAULT '', trust TEXT NOT NULL DEFAULT 'unknown', enabled INTEGER NOT NULL DEFAULT 0, etag TEXT NOT NULL DEFAULT '', last_modified TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS intel_items (id TEXT PRIMARY KEY, source_id TEXT NOT NULL, external_ids TEXT NOT NULL DEFAULT '[]', title TEXT NOT NULL, content_hash TEXT NOT NULL, published_at TEXT NOT NULL, products TEXT NOT NULL DEFAULT '[]', affected_versions TEXT NOT NULL DEFAULT '[]', attack_vector TEXT NOT NULL DEFAULT '', exploit_status TEXT NOT NULL DEFAULT '', references_json TEXT NOT NULL DEFAULT '[]', raw_excerpt TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, UNIQUE(source_id, content_hash))`,
		`CREATE TABLE IF NOT EXISTS rule_candidates (id TEXT PRIMARY KEY, item_id TEXT NOT NULL, site_id TEXT NOT NULL DEFAULT '', rule_json TEXT NOT NULL, action TEXT NOT NULL DEFAULT 'log', state TEXT NOT NULL DEFAULT 'draft', confidence REAL NOT NULL DEFAULT 0, provenance_json TEXT NOT NULL DEFAULT '{}', expires_at TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS intel_import_jobs (id TEXT PRIMARY KEY, url TEXT NOT NULL, content_hash TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', extraction_json TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS passkey_credentials (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, credential_id TEXT NOT NULL UNIQUE, public_key BLOB NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0, transports TEXT NOT NULL DEFAULT '[]', aaguid TEXT NOT NULL DEFAULT '', backup_eligible INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, last_used_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS passkey_recovery_codes (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, code_hash TEXT NOT NULL, used_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_intel_items_source ON intel_items(source_id, published_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_rule_candidates_state ON rule_candidates(state, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_rule_candidates_item ON rule_candidates(item_id)`,
		`CREATE INDEX IF NOT EXISTS idx_passkey_credentials_user ON passkey_credentials(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_passkey_recovery_user ON passkey_recovery_codes(user_id)`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func migrateSQLitePasskeyAudit(ctx context.Context, tx *sql.Tx) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS passkey_audit_events (id TEXT PRIMARY KEY, type TEXT NOT NULL, user_id TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_passkey_audit_user_time ON passkey_audit_events(user_id, created_at DESC)`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}
