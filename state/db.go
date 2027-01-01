package state

import (
	"database/sql"
	_ "embed"
	"fmt"
	"sync"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

type DB struct {
	Conn *sql.DB

	// SessionMu is held while a client's session changes both here and in the
	// firewall, so that, for example, a kick cannot run halfway through an
	// authentication and leave its rule behind. It only covers this process:
	// Firewall.Reconcile covers catsctl.
	SessionMu sync.Mutex
}

// Open initializes the SQLite database at the given path.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		return nil, fmt.Errorf("failed to execute schema: %w", err)
	}

	// Dynamic column migrations for traffic tracking
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN bytes_in INTEGER DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN bytes_out INTEGER DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN max_bytes INTEGER DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN download_speed TEXT DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN upload_speed TEXT DEFAULT ''")

	// Dynamic column migrations for LOPDP consent
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN consent_given INTEGER DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN consent_timestamp INTEGER DEFAULT NULL")

	// Dynamic column migration for ARCO+ session token
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN session_token TEXT DEFAULT NULL")

	// Baselines for cumulative traffic accounting (robust to counter resets)
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN last_counter_in INTEGER DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE clients ADD COLUMN last_counter_out INTEGER DEFAULT 0")

	return &DB{Conn: db}, nil
}

// Close closes the database connection.
func (db *DB) Close() error {
	return db.Conn.Close()
}
