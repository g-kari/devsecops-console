package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// PrivateSearchDB is a disposable, single-connection catalog for the offline
// authorized console. It never touches the application database or migrations.
type PrivateSearchDB struct{ db *sql.DB }

// PrivateSearch holds canonical, versioned conditions. Owner is never a
// client-controlled field. Revision is independent of the filter version.
type PrivateSearch struct {
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`
	Version    string `json:"version,omitempty"`
	Revision   int64  `json:"revision"`
	Conditions string `json:"conditions,omitempty"`
}

// ErrSearchConflict hides the difference between a missing, foreign and stale row.
var ErrSearchConflict = errors.New("private search conflict")

// NewPrivateSearchDB creates a separate in-memory catalog with no file option.
func NewPrivateSearchDB() (*PrivateSearchDB, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, fmt.Errorf("open temporary search catalog: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`
 CREATE TABLE searches (
  owner TEXT NOT NULL, id TEXT PRIMARY KEY, name TEXT NOT NULL,
  version TEXT NOT NULL, conditions TEXT NOT NULL, revision INTEGER NOT NULL,
  UNIQUE(owner,name)
 );
 CREATE TABLE search_changes (
  decision TEXT PRIMARY KEY, owner TEXT NOT NULL, id TEXT NOT NULL,
  action TEXT NOT NULL, at TEXT NOT NULL, previous INTEGER NOT NULL, current INTEGER NOT NULL
 );`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize temporary search catalog: %w", err)
	}
	return &PrivateSearchDB{db: db}, nil
}

// Close discards the catalog and its local change receipts.
func (d *PrivateSearchDB) Close() error { return d.db.Close() }

// List reads one owner's catalog, optionally selecting a single ID.
func (d *PrivateSearchDB) List(ctx context.Context, owner, id string) ([]PrivateSearch, error) {
	if owner == "" {
		return nil, errors.New("private search owner required")
	}
	rows, err := d.db.QueryContext(ctx, `SELECT id,name,version,conditions,revision FROM searches
  WHERE owner=? AND (?='' OR id=?) ORDER BY name`, owner, id, id)
	if err != nil {
		return nil, fmt.Errorf("query private searches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := []PrivateSearch{}
	for rows.Next() {
		var item PrivateSearch
		if err := rows.Scan(&item.ID, &item.Name, &item.Version, &item.Conditions, &item.Revision); err != nil {
			return nil, fmt.Errorf("read private search: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate private searches: %w", err)
	}
	return items, nil
}

// Change applies a validated command and records only the resulting revision
// transition. Recheck runs after the connection wait and conditional mutation,
// while any denial or failed receipt still rolls the change back.
func (d *PrivateSearchDB) Change(ctx context.Context, owner, decision, action string, item PrivateSearch, recheck func() (time.Time, error)) (PrivateSearch, error) {
	var none PrivateSearch
	if owner == "" || decision == "" || recheck == nil {
		return none, errors.New("missing private search authority")
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return none, fmt.Errorf("begin private search: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	before := item.Revision
	var res sql.Result
	switch {
	case action == "create" && item.ID == "" && before == 0:
		item.ID = rand.Text()
		item.Revision = 1
		res, err = tx.ExecContext(ctx, `INSERT INTO searches(owner,id,name,version,conditions,revision)
    VALUES(?,?,?,?,?,1) ON CONFLICT(owner,name) DO NOTHING`, owner, item.ID, item.Name, item.Version, item.Conditions)
	case action == "update" && item.ID != "" && before > 0:
		item.Revision++
		res, err = tx.ExecContext(ctx, `UPDATE OR IGNORE searches SET name=?,version=?,conditions=?,revision=?
    WHERE owner=? AND id=? AND revision=?`, item.Name, item.Version, item.Conditions, item.Revision, owner, item.ID, before)
	case action == "delete" && item.ID != "" && before > 0:
		item.Revision = 0
		res, err = tx.ExecContext(ctx, `DELETE FROM searches WHERE owner=? AND id=? AND revision=?`, owner, item.ID, before)
	default:
		return none, errors.New("invalid private search action")
	}
	if err != nil {
		return none, fmt.Errorf("apply private search: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return none, fmt.Errorf("count private search changes: %w", err)
	}
	if n != 1 {
		return none, ErrSearchConflict
	}
	at, err := recheck()
	if err != nil {
		return none, fmt.Errorf("authorize private search: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO search_changes(decision,owner,id,action,at,previous,current)
  VALUES(?,?,?,?,?,?,?)`, decision, owner, item.ID, action, at.UTC().Format(time.RFC3339Nano), before, item.Revision); err != nil {
		return none, fmt.Errorf("record private search: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return none, fmt.Errorf("commit private search: %w", err)
	}
	return item, nil
}
