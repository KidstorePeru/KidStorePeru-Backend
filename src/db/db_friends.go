package db

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// FriendsState is what is known about an account's friend list.
type FriendsState struct {
	Count    *int       // number of friends, nil if it could not be read yet
	Full     bool       // the account cannot accept more friends
	SyncedAt *time.Time // last time this state was checked
	// ListSyncedAt is when the whole friend list was last stored in
	// account_friends (nil if never).
	ListSyncedAt *time.Time
}

// SetFriendsState stores a friend count read from Epic together with whether
// the list is full.
func SetFriendsState(db *sql.DB, accountID uuid.UUID, count int, full bool) error {
	_, err := db.Exec(`UPDATE game_accounts SET friends_count = $1, friends_full = $2, friends_synced_at = now() WHERE id = $3`, count, full, accountID)
	return err
}

// SetFriendsFull flips only the "full" flag (used when the count is unknown,
// e.g. Epic rejected an accept because the list is full).
func SetFriendsFull(db *sql.DB, accountID uuid.UUID, full bool) error {
	_, err := db.Exec(`UPDATE game_accounts SET friends_full = $1, friends_synced_at = now() WHERE id = $2`, full, accountID)
	return err
}

// GetFriendsStates returns the stored friend-list state of each account.
func GetFriendsStates(db *sql.DB, accountIDs []uuid.UUID) (map[uuid.UUID]FriendsState, error) {
	out := make(map[uuid.UUID]FriendsState)
	if len(accountIDs) == 0 {
		return out, nil
	}
	rows, err := db.Query(`SELECT id, friends_count, friends_full, friends_synced_at, friend_list_synced_at FROM game_accounts WHERE id = ANY($1)`, pq.Array(accountIDs))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var count sql.NullInt64
		var full bool
		var at, listAt sql.NullTime
		if err := rows.Scan(&id, &count, &full, &at, &listAt); err != nil {
			return out, err
		}
		st := FriendsState{Full: full}
		if count.Valid {
			n := int(count.Int64)
			st.Count = &n
		}
		if at.Valid {
			t := at.Time
			st.SyncedAt = &t
		}
		if listAt.Valid {
			t := listAt.Time
			st.ListSyncedAt = &t
		}
		out[id] = st
	}
	return out, rows.Err()
}

// ---------- cached friend lists ----------

// Values of account_friends.status.
const (
	// FriendAccepted: the two accounts are friends.
	FriendAccepted = "friend"
	// FriendIncoming: the other player sent a friend request that the account
	// has not accepted (usually because its friend list is full).
	FriendIncoming = "incoming"
	// FriendNotFound: a live check said they are not friends. Only stored for
	// pairs checked one by one; a full list never lists strangers.
	FriendNotFound = "none"
)

// FriendEntry is one cached relation between an account and another player.
type FriendEntry struct {
	FriendID  string     // the other player's Epic account id (32 lower-case hex)
	Status    string     // FriendAccepted, FriendIncoming or FriendNotFound
	Since     *time.Time // when the friendship or the request was created, if known
	CheckedAt time.Time  // when this was read from Epic
}

// ReplaceFriendList stores an account's whole friend list (accepted friends and
// pending incoming requests) as read from Epic, replacing what was cached.
func ReplaceFriendList(db *sql.DB, accountID uuid.UUID, entries []FriendEntry) error {
	ids := make([]string, 0, len(entries))
	statuses := make([]string, 0, len(entries))
	sinces := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.FriendID == "" {
			continue
		}
		ids = append(ids, e.FriendID)
		statuses = append(statuses, e.Status)
		since := ""
		if e.Since != nil {
			since = e.Since.UTC().Format(time.RFC3339Nano)
		}
		sinces = append(sinces, since)
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op once committed

	if _, err := tx.Exec(`DELETE FROM account_friends WHERE game_account_id = $1`, accountID); err != nil {
		return fmt.Errorf("could not clear the cached friend list: %w", err)
	}
	if len(ids) > 0 {
		// The first entry of a player wins (accepted friends are listed first).
		if _, err := tx.Exec(`
			INSERT INTO account_friends (game_account_id, friend_id, status, since, checked_at)
			SELECT $1, f, s, NULLIF(c, '')::timestamptz, now()
			FROM unnest($2::text[], $3::text[], $4::text[]) AS t(f, s, c)
			ON CONFLICT (game_account_id, friend_id) DO NOTHING`,
			accountID, pq.Array(ids), pq.Array(statuses), pq.Array(sinces)); err != nil {
			return fmt.Errorf("could not store the friend list: %w", err)
		}
	}
	if _, err := tx.Exec(`UPDATE game_accounts SET friend_list_synced_at = now() WHERE id = $1`, accountID); err != nil {
		return err
	}
	return tx.Commit()
}

// FriendshipsWith returns the cached relation between each of the given
// accounts and the player friendID. Accounts without a row are absent.
func FriendshipsWith(db *sql.DB, accountIDs []uuid.UUID, friendID string) (map[uuid.UUID]FriendEntry, error) {
	out := make(map[uuid.UUID]FriendEntry)
	if len(accountIDs) == 0 {
		return out, nil
	}
	rows, err := db.Query(`SELECT game_account_id, status, since, checked_at FROM account_friends WHERE friend_id = $1 AND game_account_id = ANY($2)`, friendID, pq.Array(accountIDs))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		e := FriendEntry{FriendID: friendID}
		var since sql.NullTime
		if err := rows.Scan(&id, &e.Status, &since, &e.CheckedAt); err != nil {
			return out, err
		}
		if since.Valid {
			t := since.Time
			e.Since = &t
		}
		out[id] = e
	}
	return out, rows.Err()
}

// SetFriendship stores the result of checking one pair live. When they are not
// friends a pending request that is already cached is kept (the one-pair check
// cannot see requests), only its check time is updated.
func SetFriendship(db *sql.DB, accountID uuid.UUID, friendID string, friends bool, since *time.Time) error {
	if friends {
		_, err := db.Exec(`
			INSERT INTO account_friends (game_account_id, friend_id, status, since, checked_at)
			VALUES ($1, $2, $3, $4, now())
			ON CONFLICT (game_account_id, friend_id) DO UPDATE SET status = EXCLUDED.status, since = EXCLUDED.since, checked_at = now()`,
			accountID, friendID, FriendAccepted, since)
		return err
	}
	_, err := db.Exec(`
		INSERT INTO account_friends (game_account_id, friend_id, status, since, checked_at)
		VALUES ($1, $2, $3, NULL, now())
		ON CONFLICT (game_account_id, friend_id) DO UPDATE SET
			status = CASE WHEN account_friends.status = $4 THEN account_friends.status ELSE EXCLUDED.status END,
			since = CASE WHEN account_friends.status = $4 THEN account_friends.since ELSE NULL END,
			checked_at = now()`,
		accountID, friendID, FriendNotFound, FriendIncoming)
	return err
}
