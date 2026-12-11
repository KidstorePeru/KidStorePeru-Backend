package page

import (
	"encoding/json"
	"net/url"
	"testing"

	"github.com/google/uuid"
)

type salesReport struct {
	Totals struct {
		Gifts, Customers, Unpriced, GameGifts int
		Pavos, Cents                          int64
	}
	Periods []struct {
		Period string
		Gifts  int
		Pavos  int64
		Cents  int64
	}
	Workers []struct {
		UserID *string `json:"userId"`
		Name   string
		Gifts  int
		Cents  int64
	}
	Accounts []struct {
		Name  string
		Gifts int
	}
	Customers []struct {
		ID, Name string
		Gifts    int
		Cents    int64
	}
	Items []struct {
		Name  string
		Gifts int
	}
	Rows []struct {
		Item       string
		Cents      int64
		PriceSaved bool
		Worker     string
	}
}

func TestSalesReportCountsLimaDaysWorkersAndScope(t *testing.T) {
	r, db := setup(t)
	owner := addUser(t, db, "dueno", "x")
	other := addUser(t, db, "otro", "x")
	ana := addUser(t, db, "ana", "x")
	beto := addUser(t, db, "beto", "x")
	mine, theirs := uuid.New(), uuid.New()
	for _, a := range []struct {
		id    uuid.UUID
		name  string
		owner uuid.UUID
	}{{mine, "Mia", owner}, {theirs, "Suya", other}} {
		if _, err := db.Exec(`INSERT INTO game_accounts (id, display_name, owner_user_id, access_token, refresh_token) VALUES ($1,$2,$3,'a','r')`, a.id, a.name, a.owner); err != nil {
			t.Fatal(err)
		}
	}
	sale := func(account uuid.UUID, sender, store, item, receiver, receiverName string, pavos int, cents interface{}, by interface{}, byName interface{}, at string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO transactions (game_account_id, sender_name, object_store_id, object_store_name, regular_price, final_price, gift_image, receiver_id, receiver_username, price_cents, sent_by_user_id, sent_by_name, created_at)
			VALUES ($1,$2,$3,$4,$5,$5,'',$6,$7,$8,$9,$10,$11)`, account, sender, store, item, pavos, receiver, receiverName, cents, by, byName, at); err != nil {
			t.Fatal(err)
		}
	}
	const c1, c2 = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1", "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2"
	// 22:00 of the 9th in Lima (03:00 UTC of the 10th): price stored.
	sale(mine, "Mia", "v2:/a", "Skin A", c1, "Uno", 1000, 1400, ana, "ana", "2026-12-10T03:00:00Z")
	// 01:00 of the 10th in Lima: no stored price (500 pavos → S/ 6.50 at 130).
	sale(mine, "Mia", "v2:/b", "Skin B", c1, "Uno", 500, nil, beto, "beto", "2026-12-10T06:00:00Z")
	// Older gift without a user on record.
	sale(mine, "Mia", "v2:/a", "Skin A", c2, "Dos", 800, nil, nil, nil, "2026-12-10T20:00:00Z")
	// Not sales: a manual adjustment and a gift sent from the game.
	sale(mine, "Mia", "manual-adjustment", "Ajuste manual", "manual-adjustment", "Ajuste manual", 0, nil, nil, nil, "2026-12-10T08:00:00Z")
	sale(mine, "Mia", "epic-history", "Regalo enviado desde el juego", c2, "", 0, nil, nil, nil, "2026-12-10T09:00:00Z")
	// Another user's account.
	sale(theirs, "Suya", "v2:/d", "Skin D", c2, "Dos", 2000, nil, nil, nil, "2026-12-10T12:00:00Z")
	// Outside the period.
	sale(mine, "Mia", "v2:/a", "Skin A", c1, "Uno", 1000, nil, ana, "ana", "2026-12-12T12:00:00Z")

	q := url.Values{"from": {"2026-12-09T05:00:00Z"}, "to": {"2026-12-11T05:00:00Z"}, "tz": {"America/Lima"}, "group": {"day"}, "rate": {"130"}}
	report := func(tok string, extra url.Values) (int, salesReport) {
		t.Helper()
		v := url.Values{}
		for k, vs := range q {
			v[k] = vs
		}
		for k, vs := range extra {
			v[k] = vs
		}
		w := call(r, "GET", "/reports/sales?"+v.Encode(), tok, "")
		var out salesReport
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	admin := tokenFor(t, uuid.New(), "admin", true)

	code, rep := report(admin, url.Values{"rows": {"1"}})
	if code != 200 {
		t.Fatalf("report: %d", code)
	}
	if rep.Totals.Gifts != 4 || rep.Totals.Pavos != 4300 || rep.Totals.Cents != 1400+650+1040+2600 || rep.Totals.Customers != 2 || rep.Totals.Unpriced != 3 || rep.Totals.GameGifts != 1 {
		t.Errorf("totals: %+v", rep.Totals)
	}
	if len(rep.Periods) != 2 || rep.Periods[0].Period != "2026-12-09" || rep.Periods[0].Cents != 1400 || rep.Periods[1].Period != "2026-12-10" || rep.Periods[1].Gifts != 3 {
		t.Errorf("Lima days: %+v", rep.Periods)
	}
	if len(rep.Workers) != 3 || rep.Workers[0].Name != "" || rep.Workers[0].Cents != 3640 || rep.Workers[1].Name != "ana" || rep.Workers[1].UserID == nil {
		t.Errorf("workers: %+v", rep.Workers)
	}
	if len(rep.Items) == 0 || rep.Items[0].Name != "Skin A" || rep.Items[0].Gifts != 2 {
		t.Errorf("items: %+v", rep.Items)
	}
	if len(rep.Customers) != 2 || rep.Customers[0].ID != c2 || rep.Customers[0].Cents != 3640 {
		t.Errorf("customers: %+v", rep.Customers)
	}
	saved := 0
	for _, row := range rep.Rows {
		if row.PriceSaved {
			saved++
		}
	}
	if len(rep.Rows) != 4 || saved != 1 || rep.Rows[0].Worker != "ana" {
		t.Errorf("rows: %+v", rep.Rows)
	}

	// The owner sees only the sales of their accounts.
	if _, rep := report(tokenFor(t, owner, "dueno", false), nil); rep.Totals.Gifts != 3 || len(rep.Accounts) != 1 || rep.Accounts[0].Name != "Mia" {
		t.Errorf("owner scope: %+v / %+v", rep.Totals, rep.Accounts)
	}
	// Per worker, and the gifts without one.
	if _, rep := report(admin, url.Values{"worker": {ana.String()}}); rep.Totals.Gifts != 1 {
		t.Errorf("worker filter: %+v", rep.Totals)
	}
	if _, rep := report(admin, url.Values{"worker": {"none"}}); rep.Totals.Gifts != 2 {
		t.Errorf("no-worker filter: %+v", rep.Totals)
	}
	if _, rep := report(admin, url.Values{"group": {"month"}}); len(rep.Periods) != 1 || rep.Periods[0].Period != "2026-12-01" {
		t.Errorf("months: %+v", rep.Periods)
	}
	// Bad input.
	for _, bad := range []url.Values{{"tz": {"Mars/Base"}}, {"tz": {"x'; DROP TABLE users;--"}}, {"group": {"year"}}, {"from": {"2026-12-11T05:00:00Z"}}} {
		if code, _ := report(admin, bad); code != 400 {
			t.Errorf("%v: %d, want 400", bad, code)
		}
	}
	var users int
	db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users)
	if users != 4 {
		t.Errorf("users table touched: %d", users)
	}
}
