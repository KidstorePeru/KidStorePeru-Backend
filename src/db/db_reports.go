package db

import (
	"KidStoreBotBE/src/types"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Sales reports and the customer directory. A sale is a gift sent from the web:
// manual slot adjustments and gifts sent from inside the game are not sales
// (the game ones are counted apart, without a price).

// SalesScope selects whose sales a report or the customer directory covers.
type SalesScope struct {
	All        bool        // admins: every account
	AccountIDs []uuid.UUID // otherwise: the sales of these accounts
	WorkerID   *uuid.UUID  // only the gifts this web user sent
	NoWorker   bool        // only the gifts without a recorded user (older ones)
	AccountID  *uuid.UUID  // only the gifts this account sent
}

// argList collects the positional arguments of a query built in pieces.
type argList struct{ args []interface{} }

func (a *argList) add(v interface{}) string {
	a.args = append(a.args, v)
	return fmt.Sprintf("$%d", len(a.args))
}

// salesWhere is the condition selecting the sales of the scope (and, when
// given, of [from, to)).
func salesWhere(s SalesScope, from, to *time.Time, a *argList) string {
	conds := []string{
		"t.object_store_id NOT IN (" + a.add(ManualAdjustmentID) + ", " + a.add(EpicHistoryID) + ")",
		"t.object_store_name <> " + a.add(LegacyFabricatedGiftName),
	}
	return strings.Join(append(conds, scopeConds(s, from, to, a)...), " AND ")
}

func scopeConds(s SalesScope, from, to *time.Time, a *argList) []string {
	var conds []string
	if !s.All {
		ids := s.AccountIDs
		if ids == nil {
			ids = []uuid.UUID{}
		}
		conds = append(conds, "t.game_account_id = ANY("+a.add(pq.Array(ids))+"::uuid[])")
	}
	if from != nil {
		conds = append(conds, "t.created_at >= "+a.add(*from))
	}
	if to != nil {
		conds = append(conds, "t.created_at < "+a.add(*to))
	}
	if s.WorkerID != nil {
		conds = append(conds, "t.sent_by_user_id = "+a.add(*s.WorkerID))
	}
	if s.NoWorker {
		conds = append(conds, "t.sent_by_name IS NULL")
	}
	if s.AccountID != nil {
		conds = append(conds, "t.game_account_id = "+a.add(*s.AccountID))
	}
	return conds
}

// centsExpr is the price of a sale in céntimos: the one recorded with it, or
// (older sales) its pavos at the given rate, rounded per gift like the web does.
func centsExpr(centsPer100 int, a *argList) string {
	return "COALESCE(t.price_cents, ROUND(t.final_price * " + a.add(centsPer100) + " / 100.0))"
}

// receiverKey is a customer's Epic id in the form the web stores today.
const receiverKey = "lower(replace(t.receiver_id, '-', ''))"

// SalesTotals sums a set of sales.
type SalesTotals struct {
	Gifts     int   `json:"gifts"`
	Pavos     int64 `json:"pavos"`
	Cents     int64 `json:"cents"`
	Customers int   `json:"customers"`
	// Unpriced: sales without a recorded soles price (valued at the current rate).
	Unpriced int `json:"unpriced"`
	// GameGifts: gifts sent from inside the game in the same period (no price).
	GameGifts int `json:"gameGifts"`
}

// SalesPeriod is one day, week or month of a report.
type SalesPeriod struct {
	Period string `json:"period"` // first day, YYYY-MM-DD in the report's time zone
	Gifts  int    `json:"gifts"`
	Pavos  int64  `json:"pavos"`
	Cents  int64  `json:"cents"`
}

// SalesByWorker is what one web user sold.
type SalesByWorker struct {
	UserID    *uuid.UUID `json:"-"`
	Name      string     `json:"name"` // "" = not recorded (sales from before)
	Gifts     int        `json:"gifts"`
	Pavos     int64      `json:"pavos"`
	Cents     int64      `json:"cents"`
	Customers int        `json:"customers"`
}

// SalesByAccount is what one Fortnite account sent.
type SalesByAccount struct {
	AccountID uuid.UUID `json:"-"`
	Name      string    `json:"name"`
	Gifts     int       `json:"gifts"`
	Pavos     int64     `json:"pavos"`
	Cents     int64     `json:"cents"`
}

// SalesByCustomer is what one customer bought.
type SalesByCustomer struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Gifts int    `json:"gifts"`
	Pavos int64  `json:"pavos"`
	Cents int64  `json:"cents"`
}

// SalesByItem is how often an item was sold.
type SalesByItem struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Gifts int    `json:"gifts"`
	Pavos int64  `json:"pavos"`
	Cents int64  `json:"cents"`
}

// SaleRow is one sale, for the spreadsheet export.
type SaleRow struct {
	At           time.Time `json:"at"`
	Item         string    `json:"item"`
	Pavos        int64     `json:"pavos"`
	Cents        int64     `json:"cents"`
	PriceSaved   bool      `json:"priceSaved"` // false: valued at the current rate
	Customer     string    `json:"customer"`
	CustomerID   string    `json:"customerId"`
	Account      string    `json:"account"`
	Worker       string    `json:"worker"`
	FromSchedule bool      `json:"fromSchedule"`
}

// SalesReport is everything the reports page shows for a period.
type SalesReport struct {
	Totals    SalesTotals       `json:"totals"`
	Periods   []SalesPeriod     `json:"periods"`
	Workers   []SalesByWorker   `json:"workers"`
	Accounts  []SalesByAccount  `json:"accounts"`
	Customers []SalesByCustomer `json:"customers"`
	Items     []SalesByItem     `json:"items"`
	Rows      []SaleRow         `json:"rows,omitempty"`
}

// ReportOptions shape a sales report.
type ReportOptions struct {
	From, To    time.Time
	TimeZone    string // e.g. America/Lima: days start at midnight there
	Group       string // day | week | month
	CentsPer100 int    // soles rate for sales without a recorded price
	TopN        int    // customers / items listed
	WithRows    bool   // include every sale (spreadsheet export)
}

// maxReportRows bounds the export of one report.
const maxReportRows = 20000

// BuildSalesReport computes the sales report of the scope for [From, To).
func BuildSalesReport(db *sql.DB, s SalesScope, o ReportOptions) (SalesReport, error) {
	var r SalesReport
	if o.TopN <= 0 {
		o.TopN = 10
	}

	// Totals.
	{
		a := &argList{}
		cents := centsExpr(o.CentsPer100, a)
		where := salesWhere(s, &o.From, &o.To, a)
		err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint, COALESCE(SUM(`+cents+`), 0)::bigint,
				COUNT(DISTINCT `+receiverKey+`), COUNT(*) FILTER (WHERE t.price_cents IS NULL)
			FROM transactions t WHERE `+where, a.args...).
			Scan(&r.Totals.Gifts, &r.Totals.Pavos, &r.Totals.Cents, &r.Totals.Customers, &r.Totals.Unpriced)
		if err != nil {
			return r, fmt.Errorf("totals: %w", err)
		}
	}
	{
		a := &argList{}
		conds := append([]string{"t.object_store_id = " + a.add(EpicHistoryID)}, scopeConds(s, &o.From, &o.To, a)...)
		if err := db.QueryRow(`SELECT COUNT(*) FROM transactions t WHERE `+strings.Join(conds, " AND "), a.args...).Scan(&r.Totals.GameGifts); err != nil {
			return r, fmt.Errorf("game gifts: %w", err)
		}
	}

	// Per day / week / month, in the report's time zone.
	{
		a := &argList{}
		cents := centsExpr(o.CentsPer100, a)
		period := "to_char(date_trunc(" + a.add(o.Group) + ", t.created_at AT TIME ZONE " + a.add(o.TimeZone) + "), 'YYYY-MM-DD')"
		where := salesWhere(s, &o.From, &o.To, a)
		rows, err := db.Query(`SELECT `+period+` AS p, COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint, COALESCE(SUM(`+cents+`), 0)::bigint
			FROM transactions t WHERE `+where+` GROUP BY p ORDER BY p`, a.args...)
		if err != nil {
			return r, fmt.Errorf("periods: %w", err)
		}
		r.Periods = []SalesPeriod{}
		for rows.Next() {
			var p SalesPeriod
			if err := rows.Scan(&p.Period, &p.Gifts, &p.Pavos, &p.Cents); err != nil {
				rows.Close()
				return r, err
			}
			r.Periods = append(r.Periods, p)
		}
		rows.Close()
	}

	// Per web user.
	{
		a := &argList{}
		cents := centsExpr(o.CentsPer100, a)
		where := salesWhere(s, &o.From, &o.To, a)
		rows, err := db.Query(`SELECT t.sent_by_user_id, COALESCE(t.sent_by_name, ''), COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint,
				COALESCE(SUM(`+cents+`), 0)::bigint, COUNT(DISTINCT `+receiverKey+`)
			FROM transactions t WHERE `+where+`
			GROUP BY t.sent_by_user_id, COALESCE(t.sent_by_name, '')
			ORDER BY 5 DESC, 3 DESC`, a.args...)
		if err != nil {
			return r, fmt.Errorf("workers: %w", err)
		}
		r.Workers = []SalesByWorker{}
		for rows.Next() {
			var w SalesByWorker
			var id uuid.NullUUID
			if err := rows.Scan(&id, &w.Name, &w.Gifts, &w.Pavos, &w.Cents, &w.Customers); err != nil {
				rows.Close()
				return r, err
			}
			if id.Valid {
				u := id.UUID
				w.UserID = &u
			}
			r.Workers = append(r.Workers, w)
		}
		rows.Close()
	}

	// Per Fortnite account (its latest name).
	{
		a := &argList{}
		cents := centsExpr(o.CentsPer100, a)
		where := salesWhere(s, &o.From, &o.To, a)
		rows, err := db.Query(`SELECT t.game_account_id,
				COALESCE((array_agg(t.sender_name ORDER BY t.created_at DESC) FILTER (WHERE COALESCE(t.sender_name, '') <> ''))[1], ''),
				COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint, COALESCE(SUM(`+cents+`), 0)::bigint
			FROM transactions t WHERE `+where+` AND t.game_account_id IS NOT NULL
			GROUP BY t.game_account_id ORDER BY 5 DESC, 3 DESC`, a.args...)
		if err != nil {
			return r, fmt.Errorf("accounts: %w", err)
		}
		r.Accounts = []SalesByAccount{}
		for rows.Next() {
			var acc SalesByAccount
			if err := rows.Scan(&acc.AccountID, &acc.Name, &acc.Gifts, &acc.Pavos, &acc.Cents); err != nil {
				rows.Close()
				return r, err
			}
			r.Accounts = append(r.Accounts, acc)
		}
		rows.Close()
	}

	// Best customers.
	{
		a := &argList{}
		cents := centsExpr(o.CentsPer100, a)
		where := salesWhere(s, &o.From, &o.To, a)
		rows, err := db.Query(`SELECT `+receiverKey+` AS rid,
				COALESCE((array_agg(t.receiver_username ORDER BY t.created_at DESC) FILTER (WHERE COALESCE(t.receiver_username, '') <> ''))[1], ''),
				COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint, COALESCE(SUM(`+cents+`), 0)::bigint
			FROM transactions t WHERE `+where+` AND COALESCE(t.receiver_id, '') <> ''
			GROUP BY rid ORDER BY 5 DESC, 3 DESC LIMIT `+a.add(o.TopN), a.args...)
		if err != nil {
			return r, fmt.Errorf("customers: %w", err)
		}
		r.Customers = []SalesByCustomer{}
		for rows.Next() {
			var cu SalesByCustomer
			if err := rows.Scan(&cu.ID, &cu.Name, &cu.Gifts, &cu.Pavos, &cu.Cents); err != nil {
				rows.Close()
				return r, err
			}
			r.Customers = append(r.Customers, cu)
		}
		rows.Close()
	}

	// Best-selling items.
	{
		a := &argList{}
		cents := centsExpr(o.CentsPer100, a)
		where := salesWhere(s, &o.From, &o.To, a)
		rows, err := db.Query(`SELECT t.object_store_name,
				COALESCE((array_agg(t.gift_image ORDER BY t.created_at DESC) FILTER (WHERE t.gift_image <> ''))[1], ''),
				COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint, COALESCE(SUM(`+cents+`), 0)::bigint
			FROM transactions t WHERE `+where+`
			GROUP BY t.object_store_name ORDER BY 3 DESC, 5 DESC LIMIT `+a.add(o.TopN), a.args...)
		if err != nil {
			return r, fmt.Errorf("items: %w", err)
		}
		r.Items = []SalesByItem{}
		for rows.Next() {
			var it SalesByItem
			if err := rows.Scan(&it.Name, &it.Image, &it.Gifts, &it.Pavos, &it.Cents); err != nil {
				rows.Close()
				return r, err
			}
			r.Items = append(r.Items, it)
		}
		rows.Close()
	}

	if o.WithRows {
		a := &argList{}
		cents := centsExpr(o.CentsPer100, a)
		where := salesWhere(s, &o.From, &o.To, a)
		rows, err := db.Query(`SELECT t.created_at, t.object_store_name, t.final_price::bigint, (`+cents+`)::bigint, t.price_cents IS NOT NULL,
				COALESCE(t.receiver_username, ''), COALESCE(t.receiver_id, ''), COALESCE(t.sender_name, ''), COALESCE(t.sent_by_name, ''),
				EXISTS (SELECT 1 FROM scheduled_gifts sg WHERE sg.transaction_id = t.id)
			FROM transactions t WHERE `+where+` ORDER BY t.created_at LIMIT `+a.add(maxReportRows), a.args...)
		if err != nil {
			return r, fmt.Errorf("rows: %w", err)
		}
		r.Rows = []SaleRow{}
		for rows.Next() {
			var row SaleRow
			if err := rows.Scan(&row.At, &row.Item, &row.Pavos, &row.Cents, &row.PriceSaved, &row.Customer, &row.CustomerID, &row.Account, &row.Worker, &row.FromSchedule); err != nil {
				rows.Close()
				return r, err
			}
			r.Rows = append(r.Rows, row)
		}
		rows.Close()
	}
	return r, nil
}

// ValidTimeZone reports whether PostgreSQL knows the time zone.
func ValidTimeZone(db *sql.DB, tz string) bool {
	var ok bool
	return db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)`, tz).Scan(&ok) == nil && ok
}

// ---------------------------------------------------------------- customers

// CustomerSummary is one customer of the directory.
type CustomerSummary struct {
	ID      string    `json:"id"` // Epic id
	Name    string    `json:"name"`
	Gifts   int       `json:"gifts"`
	Pavos   int64     `json:"pavos"`
	Cents   int64     `json:"cents"`
	FirstAt time.Time `json:"firstAt"`
	LastAt  time.Time `json:"lastAt"`
}

// maxCustomers bounds the directory.
const maxCustomers = 5000

// ListCustomers returns the customers of the scope (most recent purchase first).
func ListCustomers(db *sql.DB, s SalesScope, centsPer100 int) ([]CustomerSummary, error) {
	a := &argList{}
	cents := centsExpr(centsPer100, a)
	where := salesWhere(s, nil, nil, a)
	rows, err := db.Query(`SELECT `+receiverKey+` AS rid,
			COALESCE((array_agg(t.receiver_username ORDER BY t.created_at DESC) FILTER (WHERE COALESCE(t.receiver_username, '') <> ''))[1], ''),
			COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint, COALESCE(SUM(`+cents+`), 0)::bigint, MIN(t.created_at), MAX(t.created_at)
		FROM transactions t WHERE `+where+` AND COALESCE(t.receiver_id, '') <> ''
		GROUP BY rid ORDER BY MAX(t.created_at) DESC LIMIT `+a.add(maxCustomers), a.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CustomerSummary{}
	for rows.Next() {
		var c CustomerSummary
		if err := rows.Scan(&c.ID, &c.Name, &c.Gifts, &c.Pavos, &c.Cents, &c.FirstAt, &c.LastAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CustomerSales sums what one customer bought within the scope, and the names
// they used (newest first).
func CustomerSales(db *sql.DB, s SalesScope, receiverHex string, centsPer100 int) (CustomerSummary, []string, error) {
	a := &argList{}
	cents := centsExpr(centsPer100, a)
	where := salesWhere(s, nil, nil, a)
	c := CustomerSummary{ID: receiverHex}
	var first, last sql.NullTime
	err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(t.final_price), 0)::bigint, COALESCE(SUM(`+cents+`), 0)::bigint, MIN(t.created_at), MAX(t.created_at)
		FROM transactions t WHERE `+where+` AND `+receiverKey+` = `+a.add(receiverHex), a.args...).
		Scan(&c.Gifts, &c.Pavos, &c.Cents, &first, &last)
	if err != nil {
		return c, nil, err
	}
	if first.Valid {
		c.FirstAt, c.LastAt = first.Time, last.Time
	}

	// The names they used, last used first.
	b := &argList{}
	where = salesWhere(s, nil, nil, b)
	rows, err := db.Query(`SELECT t.receiver_username FROM transactions t
		WHERE `+where+` AND `+receiverKey+` = `+b.add(receiverHex)+` AND COALESCE(t.receiver_username, '') <> ''
		GROUP BY t.receiver_username ORDER BY MAX(t.created_at) DESC LIMIT 10`, b.args...)
	if err != nil {
		return c, nil, err
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return c, nil, err
		}
		names = append(names, n)
	}
	if len(names) > 0 {
		c.Name = names[0]
	}
	return c, names, rows.Err()
}

// CustomerHistory returns the gifts the customer received within the scope
// (sales and gifts sent from inside the game), newest first.
func CustomerHistory(db *sql.DB, s SalesScope, receiverHex string, limit int) ([]types.Transaction, error) {
	a := &argList{}
	conds := append([]string{
		receiverKey + " = " + a.add(receiverHex),
		"t.object_store_id <> " + a.add(ManualAdjustmentID),
	}, scopeConds(s, nil, nil, a)...)
	cols := strings.ReplaceAll(", "+transactionColumns, ", ", ", t.")[2:]
	rows, err := db.Query(`SELECT `+cols+` FROM transactions t WHERE `+strings.Join(conds, " AND ")+
		` ORDER BY t.created_at DESC LIMIT `+a.add(limit), a.args...)
	if err != nil {
		return nil, err
	}
	return scanTransactions(rows)
}

// CustomerNote is the shop's note about a customer.
type CustomerNote struct {
	Text      string     `json:"text"`
	UpdatedBy string     `json:"updatedBy"`
	UpdatedAt *time.Time `json:"updatedAt"`
}

// GetCustomerNote returns the note about the customer (empty if none).
func GetCustomerNote(db *sql.DB, receiverHex string) (CustomerNote, error) {
	var n CustomerNote
	var at time.Time
	err := db.QueryRow(`SELECT note, updated_by_name, updated_at FROM customer_notes WHERE receiver_id = $1`, receiverHex).Scan(&n.Text, &n.UpdatedBy, &at)
	if err == sql.ErrNoRows {
		return CustomerNote{}, nil
	}
	if err != nil {
		return n, err
	}
	n.UpdatedAt = &at
	return n, nil
}

// SetCustomerNote saves the note about the customer (an empty one deletes it).
func SetCustomerNote(db *sql.DB, receiverHex, note, by string) error {
	if strings.TrimSpace(note) == "" {
		_, err := db.Exec(`DELETE FROM customer_notes WHERE receiver_id = $1`, receiverHex)
		return err
	}
	_, err := db.Exec(`INSERT INTO customer_notes (receiver_id, note, updated_by_name, updated_at) VALUES ($1, $2, $3, now())
		ON CONFLICT (receiver_id) DO UPDATE SET note = EXCLUDED.note, updated_by_name = EXCLUDED.updated_by_name, updated_at = now()`,
		receiverHex, note, by)
	return err
}

// CustomersWithNotes returns which of the customers have a note.
func CustomersWithNotes(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query(`SELECT receiver_id FROM customer_notes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// PendingScheduledByCustomer counts, per customer, the scheduled gifts still to
// send (of createdBy, or everybody's when nil), with the customer's name.
func PendingScheduledByCustomer(db *sql.DB, createdBy *uuid.UUID) (map[string]int, map[string]string, error) {
	rows, err := db.Query(`SELECT receiver_id, (array_agg(receiver_name ORDER BY created_at DESC))[1], COUNT(*)
		FROM scheduled_gifts WHERE status IN ($1, $2) AND ($3::uuid IS NULL OR created_by = $3)
		GROUP BY receiver_id`, ScheduledPending, ScheduledSending, createdBy)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	counts, names := map[string]int{}, map[string]string{}
	for rows.Next() {
		var id, name string
		var n int
		if err := rows.Scan(&id, &name, &n); err != nil {
			return nil, nil, err
		}
		counts[id], names[id] = n, name
	}
	return counts, names, rows.Err()
}
