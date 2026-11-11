package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Credentials for the sources (NVD key, GitHub token) saved on the panel. Only the sealed
// text is stored (internal/seal): the panel writes it with the worker's public key, the
// worker opens it. Nothing here can show a secret back.

const credentialsSchema = `
CREATE TABLE IF NOT EXISTS credentials (
  service TEXT PRIMARY KEY,           -- nvd | github
  sealed TEXT NOT NULL,
  saved_by TEXT NOT NULL,
  saved_at TEXT NOT NULL,
  checked_at TEXT,
  check_ok INTEGER,
  check_detail TEXT NOT NULL DEFAULT ''
);
`

// Credential is a stored credential's state (never its value).
type Credential struct {
	Service     string
	Saved       bool
	SavedBy     string
	SavedAt     time.Time
	CheckedAt   time.Time
	CheckOK     bool
	CheckDetail string
	InUse       string // what the worker uses now: web | env | none
}

// SaveCredential stores a sealed credential (replacing one), clearing its last check.
func (s *Store) SaveCredential(service, sealed, by string, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO credentials (service, sealed, saved_by, saved_at) VALUES (?, ?, ?, ?)
ON CONFLICT(service) DO UPDATE SET sealed = excluded.sealed, saved_by = excluded.saved_by, saved_at = excluded.saved_at,
  checked_at = NULL, check_ok = NULL, check_detail = ''`, service, sealed, by, fmtTime(at))
	return err
}

// DeleteCredential removes one (the worker falls back to its environment, if any).
func (s *Store) DeleteCredential(service string) error {
	_, err := s.db.Exec(`DELETE FROM credentials WHERE service = ?`, service)
	return err
}

// SealedCredentials are the sealed values by service (worker only opens them).
func (s *Store) SealedCredentials() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT service, sealed FROM credentials`)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return map[string]string{}, nil
		}
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetCredentialCheck records the result of testing a credential.
func (s *Store) SetCredentialCheck(service string, ok bool, detail string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE credentials SET checked_at = ?, check_ok = ?, check_detail = ? WHERE service = ?`,
		fmtTime(at), ok, detail, service)
	return err
}

// Credentials lists the state of each service asked for, in that order.
func (s *Store) Credentials(services []string) ([]Credential, error) {
	out := make([]Credential, 0, len(services))
	for _, svc := range services {
		c := Credential{Service: svc}
		var saved, checked sql.NullString
		var ok sql.NullBool
		err := s.db.QueryRow(`SELECT saved_by, saved_at, checked_at, check_ok, check_detail FROM credentials WHERE service = ?`, svc).
			Scan(&c.SavedBy, &saved, &checked, &ok, &c.CheckDetail)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return nil, err
		default:
			c.Saved, c.SavedAt, c.CheckedAt, c.CheckOK = true, parse(saved), parse(checked), ok.Bool
		}
		if c.InUse, err = s.meta("cred_in_use_" + svc); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// SetMeta writes a small value the worker reports to the panel.
func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Meta reads one of those values ("" when unset).
func (s *Store) Meta(key string) (string, error) { return s.meta(key) }
