package fortnite

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/types"
	"KidStoreBotBE/src/utils"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// ---------------------------------------------------------------- helpers

func hexOf(id uuid.UUID) string { return strings.ReplaceAll(id.String(), "-", "") }

// addAccount adds another account of the test user with a valid token.
func addAccount(t *testing.T, db *sql.DB, id uuid.UUID, name string, pavos int) {
	t.Helper()
	if err := database.UpsertGameAccount(db, types.GameAccount{
		ID: id, DisplayName: name, RemainingGifts: 5, PaVos: pavos,
		AccessToken: "tok-" + name, AccessTokenExp: 7200, AccessTokenExpDate: time.Now().Add(time.Hour),
		RefreshToken: "ref-" + name, RefreshTokenExp: 28800, RefreshTokenExpDate: time.Now().Add(8 * time.Hour),
		OwnerUserID: testUserID,
	}); err != nil {
		t.Fatal(err)
	}
}

// cacheFriend stores what the friend-list job would have read for an account.
func cacheFriend(t *testing.T, db *sql.DB, account uuid.UUID, friendHex, status string, since *time.Time) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO account_friends (game_account_id, friend_id, status, since) VALUES ($1,$2,$3,$4)`, account, friendHex, status, since); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE game_accounts SET friend_list_synced_at = now() WHERE id = $1`, account); err != nil {
		t.Fatal(err)
	}
}

func ago(d time.Duration) *time.Time { t := time.Now().Add(-d); return &t }

// useUpSlots records n web gifts sent by the account a moment ago.
func useUpSlots(t *testing.T, db *sql.DB, account uuid.UUID, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := db.Exec(`INSERT INTO transactions (game_account_id, object_store_id, object_store_name, regular_price, final_price, gift_image, created_at) VALUES ($1,'v2:/x','Algo',100,100,'', now() - interval '1 hour')`, account); err != nil {
			t.Fatal(err)
		}
	}
}

// profilesByAccount makes the fake Epic report each account's pavos.
func profilesByAccount(f *fakeEpic, pavos map[uuid.UUID]int) {
	f.profileFor = func(id string) (int, string) {
		for acc, p := range pavos {
			if hexOf(acc) == id {
				return 200, profileJSON(p, nil)
			}
		}
		return 200, profileJSON(0, nil)
	}
}

func cartRouter(db *sql.DB) *gin.Engine {
	gin.SetMode(gin.TestMode)
	utils.SetSigningKey("integration-test-key")
	r := gin.New()
	g := r.Group("/", utils.AuthMiddleware())
	g.POST("/sendGift", HandlerSendGift(db))
	g.POST("/friendcheck", HandlerFriendCheck(db))
	return r
}

// ---------------------------------------------------------------- account health

func TestRejectedCredentialsFlagTheAccountUntilEpicAcceptsItAgain(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	seedAccount(t, db, accountOpts{tokenExpiry: time.Now().Add(-time.Hour)}) // expired, refresh token only
	clearBroken(testAccountID)
	t.Cleanup(func() { clearBroken(testAccountID) })
	f.tokenHook = func(grant string) (int, string) {
		return 400, `{"errorCode":"errors.com.epicgames.account.auth_token.invalid_refresh_token","errorMessage":"Sorry the refresh token is invalid. Reason: TOKEN_NOT_FOUND"}`
	}

	if _, err := operation(db); !errors.Is(err, ErrNeedsRelink) {
		t.Fatalf("want ErrNeedsRelink, got %v", err)
	}
	h, _ := database.GetAccountsHealth(db, []uuid.UUID{testAccountID})
	first := h[testAccountID]
	if !first.NeedsRelink || first.Since == nil || !strings.Contains(first.Error, "invalid_refresh_token") {
		t.Fatalf("the account was not flagged: %+v", first)
	}
	if !backedOff(testAccountID) {
		t.Error("the background jobs should leave a rejected account alone for a while")
	}

	// failing again keeps the time it first broke
	time.Sleep(20 * time.Millisecond)
	operation(db) //nolint:errcheck
	h, _ = database.GetAccountsHealth(db, []uuid.UUID{testAccountID})
	if !h[testAccountID].Since.Equal(*first.Since) {
		t.Errorf("the first-failure time moved: %v -> %v", *first.Since, *h[testAccountID].Since)
	}

	// Epic accepts the account again: flag and back-off are cleared
	f.tokenHook = nil
	resp, err := operation(db)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h, _ = database.GetAccountsHealth(db, []uuid.UUID{testAccountID})
	if h[testAccountID].NeedsRelink || backedOff(testAccountID) {
		t.Errorf("the account is still flagged after a successful refresh: %+v", h[testAccountID])
	}
}

func TestAppCredentialErrorsDoNotFlagTheAccounts(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	seedAccount(t, db, accountOpts{tokenExpiry: time.Now().Add(-time.Hour)})
	clearBroken(testAccountID)
	f.tokenHook = func(string) (int, string) {
		return 401, `{"errorCode":"errors.com.epicgames.account.invalid_client_credentials","errorMessage":"Sorry the client credentials you are using are invalid"}`
	}
	// The refresh fails (the stored token is then tried, as for any problem
	// that is not the account's), but the account must not be called broken.
	if _, err := operation(db); errors.Is(err, ErrNeedsRelink) {
		t.Fatalf("a bad EPIC_CLIENT/EPIC_SECRET must not ask to relink the account, got %v", err)
	}
	if f.grantCount("refresh_token") == 0 {
		t.Fatal("precondition: the refresh was not attempted")
	}
	h, _ := database.GetAccountsHealth(db, []uuid.UUID{testAccountID})
	if h[testAccountID].NeedsRelink {
		t.Error("the account was flagged for a problem of the app's own credentials")
	}
}

func TestRejectedDeviceAuthIsReplacedWhenTheRefreshTokenStillWorks(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	seedAccount(t, db, accountOpts{tokenExpiry: time.Now().Add(-time.Hour), withSecrets: true})
	f.tokenHook = func(grant string) (int, string) {
		if grant == "device_auth" {
			return 400, `{"errorCode":"errors.com.epicgames.account.invalid_account_credentials","errorMessage":"invalid"}`
		}
		return 0, ""
	}
	db.Exec(`UPDATE secrets SET device_id = 'revoked-device'`)

	resp, err := operation(db)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	s, err := database.GetGameAccountSecrets(db, hexOf(testAccountID))
	if err != nil || s.DeviceId == "revoked-device" {
		t.Errorf("the rejected device auth was not replaced: %+v %v", s, err)
	}
}

// ---------------------------------------------------------------- friend list cache

func TestFriendListIsCachedFromTheSummary(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	seedAccount(t, db, accountOpts{withSecrets: true})
	old := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339Nano)
	f.summaryFor = func(string) (int, string) {
		return 200, fmt.Sprintf(`{"friends":[
			{"accountId":"AAAA0000AAAA0000AAAA0000AAAA0000","created":%q},
			{"accountId":%q}
		],"incoming":[{"accountId":"bbbb0000bbbb0000bbbb0000bbbb0000","created":%q}],
		"outgoing":[],"limitsReached":{"accepted":false}}`, old, fakeCustomerID, old)
	}

	if _, err := RefreshFriendsState(db, testAccountID, 0); err != nil {
		t.Fatal(err)
	}
	st := friendsState(t, testAccountID)
	if st.Count == nil || *st.Count != 2 || st.ListSyncedAt == nil {
		t.Fatalf("state = %+v, want 2 friends and a list sync time", st)
	}
	got := map[string]database.FriendEntry{}
	for _, id := range []string{"aaaa0000aaaa0000aaaa0000aaaa0000", fakeCustomerID, "bbbb0000bbbb0000bbbb0000bbbb0000"} {
		m, err := database.FriendshipsWith(db, []uuid.UUID{testAccountID}, id)
		if err != nil {
			t.Fatal(err)
		}
		got[id] = m[testAccountID]
	}
	if e := got["aaaa0000aaaa0000aaaa0000aaaa0000"]; e.Status != database.FriendAccepted || e.Since == nil {
		t.Errorf("upper-case id with a date: %+v", e)
	}
	if e := got[fakeCustomerID]; e.Status != database.FriendAccepted || e.Since != nil {
		t.Errorf("friend without a date: %+v", e)
	}
	if e := got["bbbb0000bbbb0000bbbb0000bbbb0000"]; e.Status != database.FriendIncoming {
		t.Errorf("pending request: %+v", e)
	}

	// the next read replaces the list (the friend removed by hand disappears)
	f.summaryFor = func(string) (int, string) {
		return 200, `{"friends":[],"incoming":[],"outgoing":[],"limitsReached":{"accepted":false}}`
	}
	if _, err := RefreshFriendsState(db, testAccountID, 0); err != nil {
		t.Fatal(err)
	}
	if m, _ := database.FriendshipsWith(db, []uuid.UUID{testAccountID}, fakeCustomerID); len(m) != 0 {
		t.Errorf("a friend that is gone is still cached: %+v", m)
	}
}

func TestLiveCheckKeepsAPendingRequest(t *testing.T) {
	db := requireDB(t)
	seedAccount(t, db, accountOpts{})
	cacheFriend(t, db, testAccountID, fakeCustomerID, database.FriendIncoming, ago(time.Hour))
	if err := database.SetFriendship(db, testAccountID, fakeCustomerID, false, nil); err != nil {
		t.Fatal(err)
	}
	m, _ := database.FriendshipsWith(db, []uuid.UUID{testAccountID}, fakeCustomerID)
	if m[testAccountID].Status != database.FriendIncoming {
		t.Errorf("a live 'not friends' answer dropped the pending request: %+v", m[testAccountID])
	}
	if err := database.SetFriendship(db, testAccountID, fakeCustomerID, true, ago(time.Minute)); err != nil {
		t.Fatal(err)
	}
	m, _ = database.FriendshipsWith(db, []uuid.UUID{testAccountID}, fakeCustomerID)
	if m[testAccountID].Status != database.FriendAccepted {
		t.Errorf("an accepted friendship was not stored: %+v", m[testAccountID])
	}
}

// ---------------------------------------------------------------- friend check

type checkedAccount struct {
	ID          string
	DisplayName string
	Status      string
	GiftableAt  *time.Time
	Live        bool
	Problem     string
	NeedsRelink bool
	Pavos       int
	Remaining   int `json:"remainingGifts"`
}

func friendCheck(t *testing.T, r *gin.Engine, body string) (int, []checkedAccount, map[string]interface{}) {
	t.Helper()
	w := postJSON(r, tokenFor(t, testUserID, "tester", false), "/friendcheck", body)
	var out struct {
		Accounts []checkedAccount
	}
	var raw map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &out)
	json.Unmarshal(w.Body.Bytes(), &raw)
	return w.Code, out.Accounts, raw
}

func TestFriendCheckTellsWhichAccountsCanGiftTheCustomer(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	resetDB(t, db)
	ids := map[string]uuid.UUID{}
	for i, name := range []string{"Lista", "Espera", "Pendiente", "NoAgregada", "SinCache", "Rota"} {
		ids[name] = uuid.MustParse(fmt.Sprintf("10000000-0000-0000-0000-00000000000%d", i+1))
		addAccount(t, db, ids[name], name, 1000*(i+1))
	}
	cacheFriend(t, db, ids["Lista"], fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	cacheFriend(t, db, ids["Espera"], fakeCustomerID, database.FriendAccepted, ago(10*time.Hour))
	cacheFriend(t, db, ids["Pendiente"], fakeCustomerID, database.FriendIncoming, ago(time.Hour))
	cacheFriend(t, db, ids["NoAgregada"], "someoneelse00000000000000000000", database.FriendAccepted, ago(time.Hour))
	cacheFriend(t, db, ids["Rota"], fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	database.SetNeedsRelink(db, ids["Rota"], "Epic 400 invalid_account_credentials") //nolint:errcheck
	useUpSlots(t, db, ids["Lista"], 2)
	f.friendFor = func(id, target string) (int, string) {
		if id == hexOf(ids["SinCache"]) && target == fakeCustomerID {
			return 200, fmt.Sprintf(`{"accountId":%q,"created":%q}`, target, time.Now().Add(-100*time.Hour).UTC().Format(time.RFC3339))
		}
		return 0, ""
	}
	r := cartRouter(db)

	code, accounts, _ := friendCheck(t, r, `{"display_name":"Cliente"}`)
	if code != 200 || len(accounts) != 6 {
		t.Fatalf("%d %+v", code, accounts)
	}
	byName := map[string]checkedAccount{}
	for _, a := range accounts {
		byName[a.DisplayName] = a
	}
	for name, want := range map[string]string{
		"Lista": FriendStatusGiftable, "SinCache": FriendStatusGiftable, "Espera": FriendStatusWaiting,
		"Pendiente": FriendStatusPending, "NoAgregada": FriendStatusNone, "Rota": FriendStatusGiftable,
	} {
		if got := byName[name].Status; got != want {
			t.Errorf("%s: status %q, want %q", name, got, want)
		}
	}
	if a := byName["Espera"]; a.GiftableAt == nil || a.GiftableAt.Sub(time.Now()) < 37*time.Hour || a.GiftableAt.Sub(time.Now()) > 39*time.Hour {
		t.Errorf("Espera should be able to gift in ~38 h: %+v", a.GiftableAt)
	}
	if !byName["SinCache"].Live || byName["Lista"].Live {
		t.Error("only the account without a cached answer should be checked live")
	}
	if a := byName["Rota"]; !a.NeedsRelink || a.Problem == "" {
		t.Errorf("the broken account must say it needs relinking: %+v", a)
	}
	if byName["Lista"].Remaining != 3 || byName["Lista"].Pavos != 1000 {
		t.Errorf("slots/pavos of Lista: %+v", byName["Lista"])
	}
	if accounts[0].Status != FriendStatusGiftable || accounts[len(accounts)-1].DisplayName != "Rota" {
		t.Errorf("usable accounts that can gift come first and the disconnected one last: %+v", accounts)
	}
	if f.friendGetCalls != 1 {
		t.Errorf("Epic was asked %d times, want 1 (only the account without a cache)", f.friendGetCalls)
	}

	// "live" asks Epic for every connected account (the broken one is skipped)
	before := f.friendGetCalls
	if code, _, _ := friendCheck(t, r, `{"display_name":"Cliente","live":true}`); code != 200 {
		t.Fatal(code)
	}
	if n := f.friendGetCalls - before; n != 5 {
		t.Errorf("a live check asked Epic %d times, want 5", n)
	}

	// unknown player
	f.lookupFor = func(string) (int, string) {
		return 404, `{"errorCode":"errors.com.epicgames.account.account_not_found","errorMessage":"not found"}`
	}
	if code, _, raw := friendCheck(t, r, `{"display_name":"Nadie"}`); code != http.StatusNotFound || !strings.Contains(fmt.Sprint(raw["error"]), "No existe") {
		t.Errorf("unknown player: %d %v", code, raw)
	}
}

func TestFriendCheckOnlyUsesTheCallersAccounts(t *testing.T) {
	db := requireDB(t)
	newFakeEpic(t)
	seedAccount(t, db, accountOpts{})
	r := cartRouter(db)
	stranger := tokenFor(t, uuid.New(), "intruder", false)
	w := postJSON(r, stranger, "/friendcheck", `{"display_name":"Cliente","account_ids":["`+testAccountID.String()+`"]}`)
	if w.Code != http.StatusForbidden {
		t.Errorf("checking with somebody else's account: %d, want 403", w.Code)
	}
	w = postJSON(r, stranger, "/friendcheck", `{"display_name":"Cliente"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "No tienes cuentas") {
		t.Errorf("a user without accounts: %d %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------- automatic gifts

func autoGiftBody(price int, prefer uuid.UUID) string {
	p := ""
	if prefer != uuid.Nil {
		p = prefer.String()
	}
	return fmt.Sprintf(`{"auto":true,"prefer_account_id":%q,"receiver_id":%q,"receiver_username":"Cliente","gift_id":"v2:/skin","gift_price":%d,"gift_name":"Skin","gift_image":"https://img"}`, p, fakeCustomerID, price)
}

func TestAutoGiftPicksAnAccountThatCanGift(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	postGiftSyncDelays = nil
	resetDB(t, db)
	rica, pobre, espera := uuid.MustParse("20000000-0000-0000-0000-000000000001"), uuid.MustParse("20000000-0000-0000-0000-000000000002"), uuid.MustParse("20000000-0000-0000-0000-000000000003")
	addAccount(t, db, rica, "Rica", 5000)
	addAccount(t, db, pobre, "Pobre", 100)
	addAccount(t, db, espera, "Espera", 9000)
	profilesByAccount(f, map[uuid.UUID]int{rica: 5000, pobre: 100, espera: 9000})
	cacheFriend(t, db, rica, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	cacheFriend(t, db, pobre, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	cacheFriend(t, db, espera, fakeCustomerID, database.FriendAccepted, ago(5*time.Hour))
	r := cartRouter(db)
	tok := tokenFor(t, testUserID, "tester", false)

	// "Pobre" is preferred but cannot pay 800; "Espera" is not 48 h old yet
	w := postJSON(r, tok, "/sendGift", autoGiftBody(800, pobre))
	var out map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out["account_name"] != "Rica" {
		t.Fatalf("want a gift from Rica: %d %s", w.Code, w.Body.String())
	}
	if last := f.giftAccounts[len(f.giftAccounts)-1]; last != hexOf(rica) {
		t.Errorf("the gift went out from %s", last)
	}
	var sent struct{ PersonalMessage string }
	json.Unmarshal(f.giftBodies[len(f.giftBodies)-1], &sent)
	if sent.PersonalMessage != "¡Disfruta tu regalo de Rica!" {
		t.Errorf("default message = %q", sent.PersonalMessage)
	}

	// a cheap item: the preferred account is used
	w = postJSON(r, tok, "/sendGift", autoGiftBody(100, pobre))
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out["account_name"] != "Pobre" {
		t.Errorf("the preferred account should be used when it can: %d %s", w.Code, w.Body.String())
	}

	// nobody can: Rica has no slots left, Pobre no pavos, Espera is waiting
	useUpSlots(t, db, rica, 4)
	w = postJSON(r, tok, "/sendGift", autoGiftBody(800, uuid.Nil))
	json.Unmarshal(w.Body.Bytes(), &out)
	details := fmt.Sprint(out["details"])
	if w.Code != http.StatusConflict || out["no_account"] != true {
		t.Fatalf("want 409 no_account, got %d %s", w.Code, w.Body.String())
	}
	for _, part := range []string{"ya usó sus 5 regalos", "sin pavos suficientes", "48 h"} {
		if !strings.Contains(details, part) {
			t.Errorf("the explanation lacks %q: %s", part, details)
		}
	}
}

func TestAutoGiftTriesTheNextAccountWhenEpicSaysNoFunds(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	postGiftSyncDelays = nil
	resetDB(t, db)
	a, b := uuid.MustParse("30000000-0000-0000-0000-000000000001"), uuid.MustParse("30000000-0000-0000-0000-000000000002")
	addAccount(t, db, a, "Primera", 9000)
	addAccount(t, db, b, "Segunda", 3000)
	profilesByAccount(f, map[uuid.UUID]int{a: 9000, b: 3000})
	cacheFriend(t, db, a, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	cacheFriend(t, db, b, fakeCustomerID, database.FriendAccepted, ago(72*time.Hour))
	f.giftFor = func(id string, _ []byte) (int, string) {
		if id == hexOf(a) {
			return 400, `{"errorCode":"errors.com.epicgames.modules.gameplayutils.not_enough_mtx","errorMessage":"Required 800 MtxCurrency"}`
		}
		return 0, ""
	}
	r := cartRouter(db)

	w := postJSON(r, tokenFor(t, testUserID, "tester", false), "/sendGift", autoGiftBody(800, a))
	var out map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out["account_name"] != "Segunda" {
		t.Fatalf("want the second account to send it: %d %s", w.Code, w.Body.String())
	}
	if n := txCount(t, db); n != 1 {
		t.Errorf("%d transactions recorded, want 1 (the rejected try records nothing)", n)
	}

	// any other rejection (e.g. the customer owns the item) is not retried
	f.giftFor = func(string, []byte) (int, string) {
		return 400, `{"errorCode":"errors.com.epicgames.modules.gamesubcatalog.purchase_not_allowed","errorMessage":"Purchase not allowed"}`
	}
	tries := len(f.giftAccounts)
	w = postJSON(r, tokenFor(t, testUserID, "tester", false), "/sendGift", autoGiftBody(800, uuid.Nil))
	if w.Code != http.StatusBadGateway || len(f.giftAccounts)-tries != 1 {
		t.Errorf("purchase_not_allowed must not be retried on other accounts: %d, %d tries", w.Code, len(f.giftAccounts)-tries)
	}
}

func TestAutoGiftWithNoFriendsExplainsIt(t *testing.T) {
	db := requireDB(t)
	newFakeEpic(t)
	seedAccount(t, db, accountOpts{})
	db.Exec(`UPDATE game_accounts SET friend_list_synced_at = now()`)
	w := postJSON(cartRouter(db), tokenFor(t, testUserID, "tester", false), "/sendGift", autoGiftBody(500, uuid.Nil))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no tiene agregada ninguna") {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------- post-gift reads

func TestPostGiftReadsOfABurstAreCoalesced(t *testing.T) {
	db := requireDB(t)
	f := newFakeEpic(t)
	seedAccount(t, db, accountOpts{})
	var reads int32
	f.profileFor = func(string) (int, string) {
		atomic.AddInt32(&reads, 1)
		return 200, profileJSON(1234, nil)
	}
	postGiftSyncDelays = []time.Duration{150 * time.Millisecond}
	t.Cleanup(func() { postGiftSyncDelays = nil })

	for i := 0; i < 4; i++ { // an order of 4 items
		scheduleSyncAfterGift(db, testAccountID)
		time.Sleep(30 * time.Millisecond)
	}
	time.Sleep(600 * time.Millisecond)
	if n := atomic.LoadInt32(&reads); n != 1 {
		t.Errorf("4 gifts in a row caused %d reads from Epic, want 1", n)
	}
	if storedPavos(t, db) != 1234 {
		t.Errorf("the read did not store the pavos: %d", storedPavos(t, db))
	}
}
