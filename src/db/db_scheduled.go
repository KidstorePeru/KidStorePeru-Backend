package db

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Scheduled gifts: items ordered for a customer that the server sends by itself
// as soon as one of the shop's accounts can (the 48 h of friendship are over, a
// gift slot is free, it has the pavos), so nobody has to come back to send them.

// States of a scheduled gift.
const (
	ScheduledPending   = "pending"   // waiting for its turn (next_attempt_at)
	ScheduledSending   = "sending"   // being sent right now
	ScheduledSent      = "sent"      // delivered: see transaction_id
	ScheduledFailed    = "failed"    // given up: see last_error (it can be retried)
	ScheduledCancelled = "cancelled" // cancelled by a user
)

// ScheduledGift is one item of a scheduled order.
type ScheduledGift struct {
	ID            uuid.UUID
	OrderID       uuid.UUID // items scheduled together for one customer
	Position      int       // place of the item in its order
	CreatedBy     uuid.UUID // the web user whose accounts send it
	CreatedByName string
	ReceiverID    string // the customer's Epic id (lower-case hex)
	ReceiverName  string
	AccountID     *uuid.UUID // a fixed sender; nil = any account that can
	OfferID       string
	ItemName      string
	ItemImage     string
	Price         int  // pavos
	PriceCents    *int // the customer's price in céntimos
	Message       string
	Status        string
	NextAttemptAt time.Time
	ExpiresAt     *time.Time // when the item leaves the shop (if known)
	Attempts      int        // times Epic was asked to send it
	WaitingReason string     // why it is still waiting (shown to the user)
	LastError     string
	SentAccountID *uuid.UUID
	SentAccount   string
	TransactionID *uuid.UUID
	CreatedAt     time.Time
	UpdatedAt     time.Time
	FinishedAt    *time.Time
}

const scheduledColumns = `id, order_id, position, created_by, created_by_name, receiver_id, receiver_name, account_id,
	offer_id, item_name, item_image, price, price_cents, message, status, next_attempt_at, expires_at,
	attempts, waiting_reason, last_error, sent_account_id, COALESCE(sent_account_name, ''), transaction_id,
	created_at, updated_at, finished_at`

func scanScheduled(rows *sql.Rows) ([]ScheduledGift, error) {
	defer rows.Close()
	out := []ScheduledGift{}
	for rows.Next() {
		var g ScheduledGift
		var account, sentAccount, txID uuid.NullUUID
		var cents sql.NullInt64
		var expires, finished sql.NullTime
		if err := rows.Scan(&g.ID, &g.OrderID, &g.Position, &g.CreatedBy, &g.CreatedByName, &g.ReceiverID, &g.ReceiverName, &account,
			&g.OfferID, &g.ItemName, &g.ItemImage, &g.Price, &cents, &g.Message, &g.Status, &g.NextAttemptAt, &expires,
			&g.Attempts, &g.WaitingReason, &g.LastError, &sentAccount, &g.SentAccount, &txID,
			&g.CreatedAt, &g.UpdatedAt, &finished); err != nil {
			return nil, err
		}
		if account.Valid {
			id := account.UUID
			g.AccountID = &id
		}
		if sentAccount.Valid {
			id := sentAccount.UUID
			g.SentAccountID = &id
		}
		if txID.Valid {
			id := txID.UUID
			g.TransactionID = &id
		}
		if cents.Valid {
			c := int(cents.Int64)
			g.PriceCents = &c
		}
		if expires.Valid {
			t := expires.Time
			g.ExpiresAt = &t
		}
		if finished.Valid {
			t := finished.Time
			g.FinishedAt = &t
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// InsertScheduledGifts stores the items of a new scheduled order (all or none).
func InsertScheduledGifts(db *sql.DB, items []ScheduledGift) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, g := range items {
		if _, err := tx.Exec(`INSERT INTO scheduled_gifts (id, order_id, position, created_by, created_by_name, receiver_id, receiver_name,
				account_id, offer_id, item_name, item_image, price, price_cents, message, status, next_attempt_at, expires_at, waiting_reason)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
			g.ID, g.OrderID, g.Position, g.CreatedBy, g.CreatedByName, g.ReceiverID, g.ReceiverName,
			g.AccountID, g.OfferID, g.ItemName, g.ItemImage, g.Price, g.PriceCents, g.Message, ScheduledPending,
			g.NextAttemptAt, g.ExpiresAt, g.WaitingReason); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ClaimNextDueScheduledGift marks the oldest pending gift whose time has come as
// being sent and returns it (nil when there is none). SKIP LOCKED keeps two
// servers from taking the same gift. "Its time has come" is judged by the
// database's clock, the one next_attempt_at is often set with.
func ClaimNextDueScheduledGift(db *sql.DB) (*ScheduledGift, error) {
	rows, err := db.Query(`
		UPDATE scheduled_gifts SET status = $1, updated_at = now()
		WHERE id = (
			SELECT id FROM scheduled_gifts
			WHERE status = $2 AND next_attempt_at <= now()
			ORDER BY created_at, order_id, position
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		RETURNING `+scheduledColumns, ScheduledSending, ScheduledPending)
	if err != nil {
		return nil, err
	}
	list, err := scanScheduled(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// MarkScheduledSent records that the gift was delivered.
func MarkScheduledSent(db *sql.DB, id, accountID uuid.UUID, accountName string, txID uuid.UUID) error {
	_, err := db.Exec(`UPDATE scheduled_gifts SET status = $2, sent_account_id = $3, sent_account_name = $4,
			transaction_id = $5, attempts = attempts + 1, waiting_reason = '', last_error = '',
			finished_at = now(), updated_at = now()
		WHERE id = $1`, id, ScheduledSent, accountID, accountName, txID)
	return err
}

// MarkScheduledWaiting puts the gift back in the queue until next. attempted
// tells whether Epic was asked to send it this time (lastErr: what it said).
func MarkScheduledWaiting(db *sql.DB, id uuid.UUID, next time.Time, reason string, attempted bool, lastErr string) error {
	inc := 0
	if attempted {
		inc = 1
	}
	_, err := db.Exec(`UPDATE scheduled_gifts SET status = $2, next_attempt_at = $3, waiting_reason = $4,
			attempts = attempts + $5, last_error = CASE WHEN $6 = '' THEN last_error ELSE $6 END, updated_at = now()
		WHERE id = $1 AND status = $7`, id, ScheduledPending, next, truncateRunes(reason, 600), inc, truncateRunes(lastErr, 600), ScheduledSending)
	return err
}

// MarkScheduledFailed gives up on the gift (it can still be retried by hand).
func MarkScheduledFailed(db *sql.DB, id uuid.UUID, reason string, attempted bool) error {
	inc := 0
	if attempted {
		inc = 1
	}
	_, err := db.Exec(`UPDATE scheduled_gifts SET status = $2, last_error = $3, waiting_reason = '',
			attempts = attempts + $4, finished_at = now(), updated_at = now()
		WHERE id = $1`, id, ScheduledFailed, truncateRunes(reason, 600), inc)
	return err
}

// CancelScheduledGifts cancels the given gifts that are waiting or failed (not
// one being sent right now). createdBy limits it to that user's gifts (nil:
// anybody's, for admins). Returns how many were cancelled.
func CancelScheduledGifts(db *sql.DB, ids []uuid.UUID, createdBy *uuid.UUID) (int64, error) {
	res, err := db.Exec(`UPDATE scheduled_gifts SET status = $2, waiting_reason = '', finished_at = now(), updated_at = now()
		WHERE id = ANY($1) AND status IN ($3, $4) AND ($5::uuid IS NULL OR created_by = $5)`,
		pq.Array(ids), ScheduledCancelled, ScheduledPending, ScheduledFailed, createdBy)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RetryScheduledGifts puts the given failed or waiting gifts back in the queue
// to be tried right away, with a fresh count of attempts.
func RetryScheduledGifts(db *sql.DB, ids []uuid.UUID, createdBy *uuid.UUID) (int64, error) {
	res, err := db.Exec(`UPDATE scheduled_gifts SET status = $2, next_attempt_at = now(), attempts = 0, last_error = '',
			waiting_reason = '', finished_at = NULL, updated_at = now()
		WHERE id = ANY($1) AND status IN ($2, $3) AND ($4::uuid IS NULL OR created_by = $4)`,
		pq.Array(ids), ScheduledPending, ScheduledFailed, createdBy)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RecoverInterruptedScheduledGifts handles the gifts a restart left "being
// sent": Epic may or may not have delivered them, so they are not retried on
// their own (a second gift of the same item cannot happen, but the user should
// look first).
func RecoverInterruptedScheduledGifts(db *sql.DB) (int64, error) {
	res, err := db.Exec(`UPDATE scheduled_gifts SET status = $1, last_error = $2, finished_at = now(), updated_at = now()
		WHERE status = $3`, ScheduledFailed,
		"El servidor se reinició mientras se enviaba. Revisa el historial del cliente: si no le llegó, pulsa Reintentar.",
		ScheduledSending)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LastSenderOfOrder returns the account that sent the latest delivered item of
// the order (uuid.Nil if none), so the rest go out from the same account.
func LastSenderOfOrder(db *sql.DB, orderID uuid.UUID) uuid.UUID {
	var id uuid.NullUUID
	_ = db.QueryRow(`SELECT sent_account_id FROM scheduled_gifts WHERE order_id = $1 AND status = $2
		ORDER BY finished_at DESC NULLS LAST LIMIT 1`, orderID, ScheduledSent).Scan(&id)
	if id.Valid {
		return id.UUID
	}
	return uuid.Nil
}

// ScheduledFilter selects scheduled gifts.
type ScheduledFilter struct {
	CreatedBy  *uuid.UUID // nil: everybody's (admins)
	ReceiverID string     // "": any customer
	// View: "active" (waiting or being sent), "attention" (failed), "done"
	// (sent, failed or cancelled), anything else: all.
	View  string
	Limit int
}

// ListScheduledGifts returns scheduled gifts, newest order first.
func ListScheduledGifts(db *sql.DB, f ScheduledFilter) ([]ScheduledGift, error) {
	statuses := []string{} // not nil: a nil array would reach SQL as NULL
	switch f.View {
	case "active":
		statuses = []string{ScheduledPending, ScheduledSending}
	case "attention":
		statuses = []string{ScheduledFailed}
	case "done":
		statuses = []string{ScheduledSent, ScheduledFailed, ScheduledCancelled}
	}
	if f.Limit <= 0 || f.Limit > 2000 {
		f.Limit = 500
	}
	rows, err := db.Query(`SELECT `+scheduledColumns+` FROM scheduled_gifts
		WHERE ($1::uuid IS NULL OR created_by = $1)
		  AND ($2 = '' OR receiver_id = $2)
		  AND (cardinality($3::text[]) = 0 OR status = ANY($3))
		ORDER BY created_at DESC, order_id, position
		LIMIT $4`, f.CreatedBy, f.ReceiverID, pq.Array(statuses), f.Limit)
	if err != nil {
		return nil, err
	}
	return scanScheduled(rows)
}

// ScheduledFinishedSince returns the gifts sent or given up after since, oldest
// first (what the web tells the user about while they were away).
func ScheduledFinishedSince(db *sql.DB, since time.Time, createdBy *uuid.UUID) ([]ScheduledGift, error) {
	rows, err := db.Query(`SELECT `+scheduledColumns+` FROM scheduled_gifts
		WHERE finished_at > $1 AND status IN ($2, $3) AND ($4::uuid IS NULL OR created_by = $4)
		ORDER BY finished_at ASC
		LIMIT 200`, since, ScheduledSent, ScheduledFailed, createdBy)
	if err != nil {
		return nil, err
	}
	return scanScheduled(rows)
}

// CountScheduled counts the gifts still to send and the ones that need a look.
func CountScheduled(db *sql.DB, createdBy *uuid.UUID) (active, failed int, err error) {
	err = db.QueryRow(`SELECT
			COUNT(*) FILTER (WHERE status IN ($2, $3)),
			COUNT(*) FILTER (WHERE status = $4)
		FROM scheduled_gifts WHERE ($1::uuid IS NULL OR created_by = $1)`,
		createdBy, ScheduledPending, ScheduledSending, ScheduledFailed).Scan(&active, &failed)
	return
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
