package db

import (
	"database/sql"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// AccountHealth is whether Epic still accepts an account's stored credentials.
// When it does not, the account has to be linked again; the web shows it
// without waiting for the operator to try the account.
type AccountHealth struct {
	NeedsRelink bool
	Error       string     // Epic's answer when the credentials were rejected
	Since       *time.Time // when that was first noticed
}

// SetNeedsRelink flags the account as needing to be linked again. The first
// time and reason are kept while it stays flagged. Reports whether the flag was
// newly set.
func SetNeedsRelink(db *sql.DB, accountID uuid.UUID, reason string) (bool, error) {
	if utf8.RuneCountInString(reason) > 500 {
		reason = string([]rune(reason)[:500])
	}
	res, err := db.Exec(`UPDATE game_accounts SET needs_relink = true, auth_error = $2, auth_error_at = now() WHERE id = $1 AND NOT needs_relink`, accountID, reason)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ClearNeedsRelink marks the account as working again (Epic gave it a token, or
// it was linked again). It only writes when the account was flagged.
func ClearNeedsRelink(db *sql.DB, accountID uuid.UUID) error {
	_, err := db.Exec(`UPDATE game_accounts SET needs_relink = false, auth_error = NULL, auth_error_at = NULL WHERE id = $1 AND needs_relink`, accountID)
	return err
}

// GetAccountsHealth returns the credential state of each given account.
func GetAccountsHealth(db *sql.DB, accountIDs []uuid.UUID) (map[uuid.UUID]AccountHealth, error) {
	out := make(map[uuid.UUID]AccountHealth)
	if len(accountIDs) == 0 {
		return out, nil
	}
	rows, err := db.Query(`SELECT id, needs_relink, COALESCE(auth_error, ''), auth_error_at FROM game_accounts WHERE id = ANY($1)`, pq.Array(accountIDs))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var h AccountHealth
		var at sql.NullTime
		if err := rows.Scan(&id, &h.NeedsRelink, &h.Error, &at); err != nil {
			return out, err
		}
		if at.Valid {
			t := at.Time
			h.Since = &t
		}
		out[id] = h
	}
	return out, rows.Err()
}
