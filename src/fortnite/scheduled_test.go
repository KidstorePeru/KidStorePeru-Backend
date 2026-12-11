package fortnite

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/types"
	"KidStoreBotBE/src/utils"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// ---------------------------------------------------------------- helpers

func salesRouter(db *sql.DB) *gin.Engine {
	gin.SetMode(gin.TestMode)
	utils.SetSigningKey("integration-test-key")
	r := gin.New()
	g := r.Group("/", utils.AuthMiddleware())
	g.POST("/sendGift", HandlerSendGift(db))
	g.POST("/scheduled", HandlerScheduleGifts(db))
	g.GET("/scheduled", HandlerListScheduled(db))
	g.GET("/scheduled/summary", HandlerScheduledSummary(db))
	g.POST("/scheduled/cancel", HandlerCancelScheduled(db))
	g.POST("/scheduled/retry", HandlerRetryScheduled(db))
	g.GET("/customers", HandlerListCustomers(db))
	g.GET("/customers/:id", HandlerCustomerProfile(db))
	g.PUT("/customers/:id/note", HandlerSaveCustomerNote(db))
	return r
}

func doJSON(r *gin.Engine, method, token, path, body string) (*httptest.ResponseRecorder, map[string]interface{}) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func scheduleBody(items ...string) string {
	return fmt.Sprintf(`{"receiver_id":%q,"receiver_username":"Cliente","items":[%s]}`, fakeCustomerID, strings.Join(items, ","))
}

func schedItem(name string, price, cents int, extra string) string {
	return fmt.Sprintf(`{"gift_id":"v2:/%s","gift_name":%q,"gift_image":"https://img/%s","gift_price":%d,"price_cents":%d%s}`, name, name, name, price, cents, extra)
}

type schedRow struct {
	status, waiting, lastErr string
	attempts                 int
	sentAccount              sql.NullString
	txID                     uuid.NullUUID
	next                     time.Time
}

func scheduledRows(t *testing.T, db *sql.DB) []schedRow {
	t.Helper()
	rows, err := db.Query(`SELECT status, waiting_reason, last_error, attempts, sent_account_name, transaction_id, next_attempt_at FROM scheduled_gifts ORDER BY position`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []schedRow
	for rows.Next() {
		var r schedRow
		if err := rows.Scan(&r.status, &r.waiting, &r.lastErr, &r.attempts, &r.sentAccount, &r.txID, &r.next); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func makeDue(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`UPDATE scheduled_gifts SET next_attempt_at = now() WHERE status = 'pending'`); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------- sales record

func TestAGiftRecordsWhoSentItAndItsSolesPrice(t *testing.T) {
	db := requireDB(t)
	newFakeEpic(t)
	postGiftSyncDelays = nil
	seedAccount(t, db, accountOpts{pavos: 5000})
	r := salesRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)

	body := strings.Replace(giftBody, `"gift_image":"https://img"`, `"gift_image":"https://img","price_cents":1040`, 1)
	if w, _ := doJSON(r, "POST", tok, "/sendGift", body); w.Code != 200 {
		t.Fatalf("gift: %d %s", w.Code, w.Body.String())
	}
	var by uuid.NullUUID
	var name sql.NullString
	var cents sql.NullInt64
	if err := db.QueryRow(`SELECT sent_by_user_id, sent_by_name, price_cents FROM transactions`).Scan(&by, &name, &cents); err != nil {
		t.Fatal(err)
	}
	if by.UUID != testUserID || name.String != "tester" || cents.Int64 != 1040 {
		t.Errorf("recorded sent_by=%v name=%q cents=%v", by, name.String, cents)
	}

	// The user disappeared (deleted with a session still open): the gift still
	// goes out, just without a user on record.
	ghost := tokenFor(t, uuid.New(), "ghost", true)
	if w, _ := doJSON(r, "POST", ghost, "/sendGift", giftBody); w.Code != 200 {
		t.Fatalf("a gift must not depend on the sales record: %d %s", w.Code, w.Body.String())
	}
	var unrecorded int
	db.QueryRow(`SELECT COUNT(*) FROM transactions WHERE sent_by_user_id IS NULL AND sent_by_name IS NULL`).Scan(&unrecorded)
	if unrecorded != 1 {
		t.Errorf("want 1 gift without a user, got %d", unrecorded)
	}
}

func TestGivingBackASlotKeepsTheGiftInTheHistory(t *testing.T) {
	db := requireDB(t)
	seedAccount(t, db, accountOpts{})
	for i := 0; i < 3; i++ {
		db.Exec(`INSERT INTO transactions (game_account_id, object_store_id, object_store_name, regular_price, final_price, gift_image, created_at) VALUES ($1,'v2:/real','Real gift',800,800,'img', now() - interval '5 hours')`, testAccountID)
	}
	db.Exec(`INSERT INTO transactions (game_account_id, object_store_id, object_store_name, regular_price, final_price, gift_image, created_at) VALUES ($1,'manual-adjustment','Ajuste manual',0,0,'', now() - interval '1 hour')`, testAccountID)
	if rem, _ := database.CalculateRemainingGifts(db, testAccountID); rem != 1 {
		t.Fatalf("remaining before = %d, want 1", rem)
	}

	database.FreeGiftSlots(db, testAccountID, 2)

	if rem, _ := database.CalculateRemainingGifts(db, testAccountID); rem != 3 {
		t.Errorf("remaining after freeing 2 = %d, want 3", rem)
	}
	var gifts, freed, manual int
	db.QueryRow(`SELECT COUNT(*) FILTER (WHERE object_store_id = 'v2:/real'), COUNT(*) FILTER (WHERE slot_freed), COUNT(*) FILTER (WHERE object_store_id = 'manual-adjustment') FROM transactions`).Scan(&gifts, &freed, &manual)
	if gifts != 3 || freed != 1 || manual != 0 {
		t.Errorf("gifts=%d freed=%d manual=%d: the adjustment goes first and the sale must stay", gifts, freed, manual)
	}
	// The slot status (expiry times) agrees.
	status, _ := database.GetGiftSlotStatus(db, testAccountID)
	if exp := status["slot_expiry_times"].([]time.Time); len(exp) != 2 {
		t.Errorf("slot expiries = %d, want 2", len(exp))
	}
}

// ---------------------------------------------------------------- scheduled gifts

func TestScheduledOrderWaitsForThe48HoursAndThenGoesOut(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	postGiftSyncDelays = nil
	resetDB(t, db)
	espera := uuid.MustParse("30000000-0000-0000-0000-000000000001")
	addAccount(t, db, espera, "Espera", 9000)
	profilesByAccount(f, map[uuid.UUID]int{espera: 9000})
	since := time.Now().Add(-47 * time.Hour)
	cacheFriend(t, db, espera, fakeCustomerID, database.FriendAccepted, &since)
	r := salesRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)
	start := time.Now()

	w, out := doJSON(r, "POST", tok, "/scheduled", scheduleBody(schedItem("skin", 1200, 1560, ""), schedItem("pico", 800, 1040, "")))
	if w.Code != http.StatusCreated {
		t.Fatalf("schedule: %d %s", w.Code, w.Body.String())
	}
	if out["canSendNow"] != false || !strings.Contains(fmt.Sprint(out["waitingReason"]), "48 h") {
		t.Errorf("it should say it waits for the 48 h: %v", out)
	}
	next, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(out["nextAttemptAt"]))
	if want := since.Add(48 * time.Hour); next.Before(want) || next.After(want.Add(2*time.Minute)) {
		t.Errorf("next attempt %v, want just after %v", next, want)
	}

	// Not due yet: nothing happens.
	if n := processDueScheduledGifts(db); n != 0 || len(f.giftAccounts) != 0 {
		t.Fatalf("handled %d gifts before their time", n)
	}

	// The 48 h are over.
	db.Exec(`UPDATE account_friends SET since = now() - interval '49 hours'`)
	makeDue(t, db)
	if n := processDueScheduledGifts(db); n != 2 {
		t.Fatalf("handled %d, want 2", n)
	}
	rows := scheduledRows(t, db)
	for i, row := range rows {
		if row.status != database.ScheduledSent || row.sentAccount.String != "Espera" || !row.txID.Valid || row.attempts != 1 {
			t.Errorf("item %d: %+v", i, row)
		}
	}
	var sales, recorded int
	db.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE sent_by_user_id = $1 AND sent_by_name = 'tester' AND price_cents IS NOT NULL) FROM transactions`, testUserID).Scan(&sales, &recorded)
	if sales != 2 || recorded != 2 {
		t.Errorf("sales=%d recorded with user and price=%d", sales, recorded)
	}

	// The web is told what happened while nobody was looking.
	_, sum := doJSON(r, "GET", tok, "/scheduled/summary?since="+start.Add(-time.Second).Format(time.RFC3339Nano), "")
	if events, _ := sum["events"].([]interface{}); len(events) != 2 || sum["active"].(float64) != 0 {
		t.Errorf("summary: %v", sum)
	}
}

func TestScheduledOrderThatCanGoNowIsSentAtOnce(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	postGiftSyncDelays = nil
	resetDB(t, db)
	lista := uuid.MustParse("30000000-0000-0000-0000-000000000002")
	addAccount(t, db, lista, "Lista", 9000)
	profilesByAccount(f, map[uuid.UUID]int{lista: 9000})
	cacheFriend(t, db, lista, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	r := salesRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)

	w, out := doJSON(r, "POST", tok, "/scheduled", scheduleBody(schedItem("skin", 1200, 1560, "")))
	if w.Code != http.StatusCreated || out["canSendNow"] != true {
		t.Fatalf("schedule: %d %s", w.Code, w.Body.String())
	}
	if n := processDueScheduledGifts(db); n != 1 || scheduledRows(t, db)[0].status != database.ScheduledSent {
		t.Errorf("an order that can go now must be sent in the next round (handled %d)", n)
	}
}

func TestScheduledGiftIsGivenUpWhenTheItemLeavesTheShop(t *testing.T) {
	db := requireDB(t)
	newFakeEpic(t)
	resetDB(t, db)
	espera := uuid.MustParse("30000000-0000-0000-0000-000000000003")
	addAccount(t, db, espera, "Espera", 9000)
	cacheFriend(t, db, espera, fakeCustomerID, database.FriendAccepted, ago(10*time.Hour))
	r := salesRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)

	// Already gone: refused.
	past := time.Now().Add(-time.Minute).Format(time.RFC3339)
	if w, _ := doJSON(r, "POST", tok, "/scheduled", scheduleBody(schedItem("skin", 1200, 0, `,"expires_at":"`+past+`"`))); w.Code != http.StatusBadRequest {
		t.Errorf("an item already out of the shop: %d", w.Code)
	}

	// Leaves before the 48 h: accepted with a warning, looked at again when it leaves.
	soon := time.Now().Add(3 * time.Hour).UTC()
	w, out := doJSON(r, "POST", tok, "/scheduled", scheduleBody(schedItem("skin", 1200, 0, `,"expires_at":"`+soon.Format(time.RFC3339)+`"`)))
	if w.Code != http.StatusCreated {
		t.Fatalf("schedule: %d %s", w.Code, w.Body.String())
	}
	items := out["items"].([]interface{})
	item := items[0].(map[string]interface{})
	if !strings.Contains(fmt.Sprint(item["waitingReason"]), "sale de la tienda") {
		t.Errorf("no warning about the shop: %v", item["waitingReason"])
	}
	if next, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(item["nextAttemptAt"])); next.After(soon.Add(time.Second)) {
		t.Errorf("next attempt %v is after the item leaves the shop (%v)", next, soon)
	}

	if _, err := db.Exec(`UPDATE scheduled_gifts SET expires_at = now() - interval '1 minute', next_attempt_at = now()`); err != nil {
		t.Fatal(err)
	}
	processDueScheduledGifts(db)
	if row := scheduledRows(t, db)[0]; row.status != database.ScheduledFailed || !strings.Contains(row.lastErr, "salió de la tienda") {
		t.Errorf("want failed because it left the shop: %+v", row)
	}
}

func TestEpicRefusalsAreRetriedThenGivenUp(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	postGiftSyncDelays = nil
	resetDB(t, db)
	lista := uuid.MustParse("30000000-0000-0000-0000-000000000004")
	addAccount(t, db, lista, "Lista", 9000)
	profilesByAccount(f, map[uuid.UUID]int{lista: 9000})
	cacheFriend(t, db, lista, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	f.giftHook = func(string, []byte) (int, string) {
		return 400, `{"errorCode":"errors.com.epicgames.modules.gamesubcatalog.purchase_not_allowed","errorMessage":"Purchase not allowed"}`
	}
	r := salesRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)
	if w, _ := doJSON(r, "POST", tok, "/scheduled", scheduleBody(schedItem("skin", 1200, 0, ""))); w.Code != http.StatusCreated {
		t.Fatalf("schedule: %d", w.Code)
	}

	processDueScheduledGifts(db)
	row := scheduledRows(t, db)[0]
	if row.status != database.ScheduledPending || row.attempts != 1 || !strings.Contains(row.waiting, "intento 1 de 3") || time.Until(row.next) < 15*time.Minute {
		t.Fatalf("after the 1st refusal: %+v", row)
	}
	for i := 0; i < 2; i++ {
		makeDue(t, db)
		processDueScheduledGifts(db)
	}
	row = scheduledRows(t, db)[0]
	if row.status != database.ScheduledFailed || row.attempts != 3 || !strings.Contains(row.lastErr, "purchase_not_allowed") {
		t.Errorf("after 3 refusals: %+v", row)
	}
	if n := txCount(t, db); n != 0 {
		t.Errorf("a refused gift was recorded as a sale (%d)", n)
	}

	// Retried by hand: back in the queue with fresh attempts.
	var id string
	db.QueryRow(`SELECT id FROM scheduled_gifts`).Scan(&id)
	if w, out := doJSON(r, "POST", tok, "/scheduled/retry", `{"ids":["`+id+`"]}`); w.Code != 200 || out["queued"].(float64) != 1 {
		t.Errorf("retry: %d %v", w.Code, out)
	}
	f.giftHook = nil
	processDueScheduledGifts(db)
	if row := scheduledRows(t, db)[0]; row.status != database.ScheduledSent {
		t.Errorf("after the retry it should go out: %+v", row)
	}
}

func TestAPriceChangeGivesUpAtOnce(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	postGiftSyncDelays = nil
	resetDB(t, db)
	lista := uuid.MustParse("30000000-0000-0000-0000-000000000005")
	addAccount(t, db, lista, "Lista", 9000)
	profilesByAccount(f, map[uuid.UUID]int{lista: 9000})
	cacheFriend(t, db, lista, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	f.giftHook = func(string, []byte) (int, string) {
		return 400, `{"errorCode":"errors.com.epicgames.modules.gamesubcatalog.purchase_price_mismatch","errorMessage":"Expected total price of 1200 did not match 1500"}`
	}
	r := salesRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)
	doJSON(r, "POST", tok, "/scheduled", scheduleBody(schedItem("skin", 1200, 0, "")))
	processDueScheduledGifts(db)
	if row := scheduledRows(t, db)[0]; row.status != database.ScheduledFailed || !strings.Contains(row.lastErr, "precio") {
		t.Errorf("a price change must not be retried: %+v", row)
	}
}

func TestAGiftInterruptedByARestartIsLeftForReview(t *testing.T) {
	db := requireDB(t)
	resetDB(t, db)
	if _, err := db.Exec(`INSERT INTO scheduled_gifts (id, order_id, created_by, created_by_name, receiver_id, receiver_name, offer_id, item_name, price, status)
		VALUES ($1, $2, $3, 'tester', $4, 'Cliente', 'v2:/x', 'Algo', 100, 'sending')`, uuid.New(), uuid.New(), testUserID, fakeCustomerID); err != nil {
		t.Fatal(err)
	}
	if n, err := database.RecoverInterruptedScheduledGifts(db); err != nil || n != 1 {
		t.Fatalf("recovered %d (%v)", n, err)
	}
	if row := scheduledRows(t, db)[0]; row.status != database.ScheduledFailed || !strings.Contains(row.lastErr, "Reintentar") {
		t.Errorf("an interrupted gift must wait for a person: %+v", row)
	}
}

func TestScheduledOrdersBelongToTheirUser(t *testing.T) {
	db := requireDB(t)
	newFakeEpic(t)
	resetDB(t, db)
	espera := uuid.MustParse("30000000-0000-0000-0000-000000000006")
	addAccount(t, db, espera, "Espera", 9000)
	cacheFriend(t, db, espera, fakeCustomerID, database.FriendAccepted, ago(10*time.Hour))
	otherUser := uuid.MustParse("bbbbbbbb-0000-0000-0000-000000000001")
	db.Exec(`INSERT INTO users (id, username, password) VALUES ($1, 'otro', 'x')`, otherUser)
	r := salesRouter(db)
	mine := tokenFor(t, testUserID, "tester", false)
	other := tokenFor(t, otherUser, "otro", false)
	admin := tokenFor(t, uuid.New(), "admin", true)

	_, out := doJSON(r, "POST", mine, "/scheduled", scheduleBody(schedItem("skin", 1200, 0, "")))
	id := out["items"].([]interface{})[0].(map[string]interface{})["id"].(string)

	if _, l := doJSON(r, "GET", other, "/scheduled", ""); len(l["items"].([]interface{})) != 0 {
		t.Errorf("another user sees the order")
	}
	if _, l := doJSON(r, "POST", other, "/scheduled/cancel", `{"ids":["`+id+`"]}`); l["cancelled"].(float64) != 0 {
		t.Errorf("another user cancelled the order")
	}
	if _, l := doJSON(r, "GET", admin, "/scheduled?view=active", ""); len(l["items"].([]interface{})) != 1 {
		t.Errorf("the admin should see every order: %v", l)
	}
	if _, l := doJSON(r, "POST", mine, "/scheduled/cancel", `{"ids":["`+id+`"]}`); l["cancelled"].(float64) != 1 {
		t.Errorf("the owner could not cancel: %v", l)
	}
	if row := scheduledRows(t, db)[0]; row.status != database.ScheduledCancelled {
		t.Errorf("status %q", row.status)
	}

	// Only the user's own accounts (or one they may use) can be the sender.
	foreign := uuid.MustParse("30000000-0000-0000-0000-000000000007")
	if err := database.UpsertGameAccount(db, gameAccountOwnedBy(foreign, "Ajena", otherUser)); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(scheduleBody(schedItem("skin", 1200, 0, "")), `"items"`, `"account_id":"`+foreign.String()+`","items"`, 1)
	if w, _ := doJSON(r, "POST", mine, "/scheduled", body); w.Code != http.StatusForbidden {
		t.Errorf("scheduling from somebody else's account: %d", w.Code)
	}
}

// ---------------------------------------------------------------- customers

func TestCustomerDirectoryAndProfile(t *testing.T) {
	db := requireDB(t)
	newFakeEpic(t)
	resetDB(t, db)
	lista := uuid.MustParse("30000000-0000-0000-0000-000000000008")
	addAccount(t, db, lista, "Lista", 9000)
	cacheFriend(t, db, lista, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	ins := func(account uuid.UUID, store, name, receiver, receiverName string, price int, cents interface{}, ago string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO transactions (game_account_id, sender_name, object_store_id, object_store_name, regular_price, final_price, gift_image, receiver_id, receiver_username, price_cents, created_at)
			VALUES ($1, 'Lista', $2, $3, $4, $4, '', $5, $6, $7, now() - $8::interval)`, account, store, name, price, receiver, receiverName, cents, ago); err != nil {
			t.Fatal(err)
		}
	}
	// The customer changed name; one sale has a stored price, one does not.
	ins(lista, "v2:/a", "Skin A", fakeCustomerID, "NombreViejo", 1000, 1400, "10 days")
	ins(lista, "v2:/b", "Skin B", fakeCustomerID, "NombreNuevo", 500, nil, "1 day")
	ins(lista, database.EpicHistoryID, database.EpicHistoryName, fakeCustomerID, "", 0, nil, "2 hours")
	ins(lista, "v2:/c", "Skin C", "deadbeefdeadbeefdeadbeefdeadbeef", "Otro", 800, nil, "3 days")
	// Another user's account sells to the same customer.
	otherUser := uuid.MustParse("bbbbbbbb-0000-0000-0000-000000000002")
	db.Exec(`INSERT INTO users (id, username, password) VALUES ($1, 'otro', 'x')`, otherUser)
	ajena := uuid.MustParse("30000000-0000-0000-0000-000000000009")
	database.UpsertGameAccount(db, gameAccountOwnedBy(ajena, "Ajena", otherUser))
	ins(ajena, "v2:/d", "Skin D", fakeCustomerID, "NombreNuevo", 2000, nil, "1 hour")

	r := salesRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)

	_, out := doJSON(r, "GET", tok, "/customers?rate=130", "")
	list := out["customers"].([]interface{})
	if len(list) != 2 {
		t.Fatalf("customers: %v", list)
	}
	first := list[0].(map[string]interface{}) // most recent purchase first
	if first["name"] != "NombreNuevo" || first["gifts"].(float64) != 2 || first["pavos"].(float64) != 1500 || first["cents"].(float64) != 1400+650 {
		t.Errorf("customer summary: %v", first)
	}

	if w, _ := doJSON(r, "PUT", tok, "/customers/"+fakeCustomerID+"/note", `{"note":"  Paga con Yape  "}`); w.Code != 200 {
		t.Fatalf("note: %d %s", w.Code, w.Body.String())
	}
	w, p := doJSON(r, "GET", tok, "/customers/"+fakeCustomerID+"?rate=130", "")
	if w.Code != 200 {
		t.Fatalf("profile: %d %s", w.Code, w.Body.String())
	}
	cu := p["customer"].(map[string]interface{})
	names := cu["names"].([]interface{})
	if cu["name"] != "NombreNuevo" || len(names) != 2 || names[1] != "NombreViejo" || cu["gameGifts"].(float64) != 1 || cu["gifts"].(float64) != 2 {
		t.Errorf("profile customer: %v", cu)
	}
	if hist := p["history"].([]interface{}); len(hist) != 3 {
		t.Errorf("history (2 sales + 1 from the game, not the other user's): %d", len(hist))
	}
	if note := p["note"].(map[string]interface{}); note["text"] != "Paga con Yape" || note["updatedBy"] != "tester" {
		t.Errorf("note: %v", note)
	}
	accs := p["accounts"].([]interface{})
	if len(accs) != 1 || accs[0].(map[string]interface{})["status"] != FriendStatusGiftable {
		t.Errorf("accounts: %v", accs)
	}

	// The admin sees the other user's sale too.
	_, p = doJSON(r, "GET", tokenFor(t, uuid.New(), "admin", true), "/customers/"+fakeCustomerID, "")
	if cu := p["customer"].(map[string]interface{}); cu["gifts"].(float64) != 3 {
		t.Errorf("admin profile: %v", cu)
	}

	// An empty note deletes it.
	doJSON(r, "PUT", tok, "/customers/"+fakeCustomerID+"/note", `{"note":""}`)
	var notes int
	db.QueryRow(`SELECT COUNT(*) FROM customer_notes`).Scan(&notes)
	if notes != 0 {
		t.Errorf("notes left: %d", notes)
	}
}

// gameAccountOwnedBy is an account of another web user.
func gameAccountOwnedBy(id uuid.UUID, name string, owner uuid.UUID) types.GameAccount {
	return types.GameAccount{
		ID: id, DisplayName: name, RemainingGifts: 5, PaVos: 1000,
		AccessToken: "tok-" + name, AccessTokenExp: 7200, AccessTokenExpDate: time.Now().Add(time.Hour),
		RefreshToken: "ref-" + name, RefreshTokenExp: 28800, RefreshTokenExpDate: time.Now().Add(8 * time.Hour),
		OwnerUserID: owner,
	}
}
