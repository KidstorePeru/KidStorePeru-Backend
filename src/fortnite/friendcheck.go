package fortnite

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/types"
	"KidStoreBotBE/src/utils"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Friendship of one of the shop's accounts with a customer, as the web shows it.
const (
	FriendStatusGiftable = "giftable" // friends for 48 h or more: it can gift now
	FriendStatusWaiting  = "waiting"  // friends, but the 48 h are not over yet
	FriendStatusPending  = "pending"  // the customer's request was not accepted (full account)
	FriendStatusNone     = "none"     // the customer has not added this account
	FriendStatusUnknown  = "unknown"  // could not be determined (see Problem)
)

const (
	// friendCacheMaxAge: a cached answer older than this is checked with Epic.
	// The friend-request job refreshes every list every ~10 minutes.
	friendCacheMaxAge = 30 * time.Minute
	// liveFriendChecks is how many accounts are checked with Epic at once.
	liveFriendChecks = 4
)

var (
	errPlayerNotFound   = errors.New("no existe un jugador de Epic con ese nombre")
	errNoUsableAccounts = errors.New("ninguna cuenta conectada pudo buscar al jugador")
)

// friendStatus is the friendship of one account with the customer.
type friendStatus struct {
	Status     string
	Since      *time.Time // when they became friends (or the request was sent)
	GiftableAt *time.Time // waiting: when the 48 h are over
	CheckedAt  *time.Time // when Epic gave this answer
	Live       bool       // answered by Epic during this request
	Problem    string     // unknown: why
}

// classifyFriendship turns a cached or live relation into what the web shows.
func classifyFriendship(status string, since *time.Time, now time.Time) friendStatus {
	switch status {
	case database.FriendAccepted:
		if since == nil {
			return friendStatus{Status: FriendStatusUnknown, Problem: "Son amigos, pero Epic no dijo desde cuándo."}
		}
		at := since.Add(giftFriendshipMinAge)
		if !now.Before(at) {
			return friendStatus{Status: FriendStatusGiftable, Since: since}
		}
		return friendStatus{Status: FriendStatusWaiting, Since: since, GiftableAt: &at}
	case database.FriendIncoming:
		return friendStatus{Status: FriendStatusPending, Since: since}
	default:
		return friendStatus{Status: FriendStatusNone}
	}
}

// checkFriendshipLive asks Epic whether the account and the player are friends
// (and since when), and stores the answer in the friend-list cache.
func checkFriendshipLive(db *sql.DB, accountID uuid.UUID, targetHex string) (friends bool, since *time.Time, err error) {
	hexID, err := utils.ConvertUUIDToString(accountID)
	if err != nil {
		return false, nil, err
	}
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/friends/api/v1/%s/friends/%s", epicFriendsBase, hexID, targetHex), nil)
	resp, err := ExecuteOperationWithRefresh(req, db, accountID, "friendCheck")
	if err != nil {
		return false, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	switch {
	case resp.StatusCode == http.StatusOK:
		var fr types.FriendResult
		if err := json.Unmarshal(body, &fr); err != nil {
			return false, nil, fmt.Errorf("respuesta inválida de Epic al consultar la amistad")
		}
		t, perr := parseEpicTime(fr.Created)
		if perr != nil {
			return false, nil, fmt.Errorf("fecha de amistad inválida en la respuesta de Epic")
		}
		friends, since = true, &t
	case resp.StatusCode == http.StatusNotFound && strings.Contains(parseEpicError(resp.StatusCode, body).Code, "friendship_not_found"):
		friends = false
	default:
		return false, nil, parseEpicError(resp.StatusCode, body)
	}
	if err := database.SetFriendship(db, accountID, targetHex, friends, since); err != nil {
		fmt.Printf("Could not cache the friendship %s/%s: %v\n", accountID, targetHex, err)
	}
	return friends, since, nil
}

// friendStatuses tells, for each account, its friendship with the player
// targetHex. It answers from the cached friend lists and asks Epic for the
// accounts whose answer is missing or old (or for all of them when live is
// set). Accounts that need to be linked again are not asked.
func friendStatuses(db *sql.DB, accounts []types.GameAccount, health map[uuid.UUID]database.AccountHealth, targetHex string, live bool, now time.Time) map[uuid.UUID]friendStatus {
	ids := make([]uuid.UUID, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
	}
	cached, err := database.FriendshipsWith(db, ids, targetHex)
	if err != nil {
		fmt.Printf("Could not read cached friendships: %v\n", err)
		cached = map[uuid.UUID]database.FriendEntry{}
	}
	states, _ := database.GetFriendsStates(db, ids)

	out := make(map[uuid.UUID]friendStatus, len(accounts))
	fallback := make(map[uuid.UUID]friendStatus)
	var toCheck []types.GameAccount
	for _, a := range accounts {
		var st friendStatus
		var checkedAt *time.Time
		if entry, ok := cached[a.ID]; ok {
			st = classifyFriendship(entry.Status, entry.Since, now)
			t := entry.CheckedAt
			checkedAt = &t
		} else if ls := states[a.ID].ListSyncedAt; ls != nil {
			// The account's whole list was read and the player is not in it.
			st = friendStatus{Status: FriendStatusNone}
			checkedAt = ls
		}
		st.CheckedAt = checkedAt
		if health[a.ID].NeedsRelink {
			// Epic cannot be asked through it; what was known still tells the
			// operator whether linking it again is worth it for this customer.
			if st.Status == "" {
				st.Status = FriendStatusUnknown
			}
			st.Problem = "La cuenta está desconectada: vuelve a vincularla."
			out[a.ID] = st
			continue
		}
		stale := checkedAt == nil || now.Sub(*checkedAt) > friendCacheMaxAge
		if live || stale || st.Status == FriendStatusUnknown {
			toCheck = append(toCheck, a)
			if checkedAt != nil {
				fallback[a.ID] = st
			}
			continue
		}
		out[a.ID] = st
	}

	if len(toCheck) > 0 {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, liveFriendChecks)
		for _, a := range toCheck {
			wg.Add(1)
			go func(a types.GameAccount) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				friends, since, err := checkFriendshipLive(db, a.ID, targetHex)
				checked := time.Now()
				var st friendStatus
				switch {
				case err == nil && friends:
					st = classifyFriendship(database.FriendAccepted, since, now)
				case err == nil:
					// Not friends; a pending request (only visible in the full
					// list) is still worth showing.
					st = friendStatus{Status: FriendStatusNone}
					if fb, ok := fallback[a.ID]; ok && fb.Status == FriendStatusPending {
						st = fb
					}
				default:
					if fb, ok := fallback[a.ID]; ok && fb.Status != FriendStatusUnknown {
						// Epic did not answer: the older cached answer is the
						// best there is.
						st = fb
						st.Problem = "No se pudo confirmar con Epic ahora; se muestra lo último conocido."
						mu.Lock()
						out[a.ID] = st
						mu.Unlock()
						return
					}
					st = friendStatus{Status: FriendStatusUnknown, Problem: describeAccountError(err)}
				}
				st.CheckedAt, st.Live = &checked, err == nil
				mu.Lock()
				out[a.ID] = st
				mu.Unlock()
			}(a)
		}
		wg.Wait()
	}
	return out
}

// resolvePlayer finds the Epic account of a player by display name, asking
// through the first accounts that are still connected.
func resolvePlayer(db *sql.DB, accounts []types.GameAccount, health map[uuid.UUID]database.AccountHealth, displayName string) (types.PublicAccountResult, error) {
	var lastErr error
	tries := 0
	for _, a := range accounts {
		if health[a.ID].NeedsRelink {
			continue
		}
		res, err := lookupAccountByDisplayName(db, a.ID, displayName)
		if err == nil {
			return res, nil
		}
		var ee *epicError
		if errors.As(err, &ee) && ee.Status == http.StatusNotFound {
			return types.PublicAccountResult{}, errPlayerNotFound
		}
		lastErr = err
		if tries++; tries >= 3 {
			break
		}
	}
	if lastErr == nil {
		lastErr = errNoUsableAccounts
	}
	return types.PublicAccountResult{}, lastErr
}

// callerAccounts returns the accounts the caller works with: their own (the
// ones on their gifts page), or the requested ones, which must be theirs unless
// the caller is an admin. On failure it writes the response and returns false.
func callerAccounts(c *gin.Context, db *sql.DB, ids []string) ([]types.GameAccount, bool) {
	_, userID, err := utils.GetUserIdFromToken(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": "Tu sesión no es válida. Vuelve a iniciar sesión."})
		return nil, false
	}
	if len(ids) == 0 {
		accounts, err := database.GetGameAccountsByOwnerLimited(db, userID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer tus cuentas", "details": err.Error()})
			return nil, false
		}
		return accounts, true
	}
	admin := utils.IsTokenAdmin(c)
	out := make([]types.GameAccount, 0, len(ids))
	for _, s := range ids {
		id, err := uuid.Parse(s)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "El identificador de la cuenta no es válido"})
			return nil, false
		}
		acc, err := database.GetGameAccount(db, id)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"success": false, "error": "No se encontró la cuenta de Fortnite"})
			return nil, false
		}
		if !admin && acc.OwnerUserID != userID {
			c.JSON(http.StatusForbidden, gin.H{"success": false, "error": "No tienes permiso para usar esta cuenta"})
			return nil, false
		}
		out = append(out, acc)
	}
	return out, true
}

// statusRank orders accounts for display: the ones that can gift first.
var statusRank = map[string]int{
	FriendStatusGiftable: 0, FriendStatusWaiting: 1, FriendStatusPending: 2,
	FriendStatusNone: 3, FriendStatusUnknown: 4,
}

// HandlerFriendCheck tells, for every account of the caller (or the ones asked
// for), whether it can gift the customer now, when it will be able to, or why
// not, together with its free gift slots and pavos.
func HandlerFriendCheck(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		var req struct {
			DisplayName string   `json:"display_name" binding:"required"`
			AccountIDs  []string `json:"account_ids"`
			Live        bool     `json:"live"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Escribe el nombre del cliente en Fortnite"})
			return
		}
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Escribe el nombre del cliente en Fortnite"})
			return
		}
		accounts, ok := callerAccounts(c, db, req.AccountIDs)
		if !ok {
			return
		}
		if len(accounts) == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "No tienes cuentas de Fortnite vinculadas"})
			return
		}
		ids := make([]uuid.UUID, len(accounts))
		for i, a := range accounts {
			ids[i] = a.ID
		}
		health, _ := database.GetAccountsHealth(db, ids)

		target, err := resolvePlayer(db, accounts, health, name)
		if err != nil {
			if errors.Is(err, errPlayerNotFound) {
				c.JSON(http.StatusNotFound, gin.H{"success": false, "error": "No existe un jugador de Epic con ese nombre"})
				return
			}
			resp := gin.H{"success": false, "error": "No se pudo buscar al jugador en Epic", "details": describeAccountError(err)}
			if errors.Is(err, ErrNeedsRelink) || errors.Is(err, errNoUsableAccounts) {
				resp["needs_relink"] = true
			}
			c.JSON(http.StatusBadGateway, resp)
			return
		}
		targetHex := normalizeEpicID(target.AccountId)

		now := time.Now()
		// Health may have changed while looking the player up.
		health, _ = database.GetAccountsHealth(db, ids)
		statuses := friendStatuses(db, accounts, health, targetHex, req.Live, now)
		// ...and while checking with Epic.
		health, _ = database.GetAccountsHealth(db, ids)
		list := friendRows(db, accounts, statuses, health)

		c.JSON(http.StatusOK, gin.H{
			"success":   true,
			"target":    gin.H{"accountId": targetHex, "displayName": target.DisplayName},
			"checkedAt": now,
			"accounts":  list,
		})
	}
}

// friendRows is, for each account, its friendship with the customer together
// with its gift slots and pavos, the ones that can gift first.
func friendRows(db *sql.DB, accounts []types.GameAccount, statuses map[uuid.UUID]friendStatus, health map[uuid.UUID]database.AccountHealth) []gin.H {
	ids := make([]uuid.UUID, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
	}
	remaining, _ := database.BatchCalculateRemainingGifts(db, ids)
	slots, _ := database.BatchGetGiftSlotStatus(db, ids)
	friendStates, _ := database.GetFriendsStates(db, ids)
	synced, _ := database.GetPavosSyncedAt(db, ids)
	pavos, _ := database.GetPavosOf(db, ids)

	type row struct {
		rank       int
		giftableAt time.Time
		remaining  int
		body       gin.H
	}
	rows := make([]row, 0, len(accounts))
	for _, a := range accounts {
		st := statuses[a.ID]
		hexID, _ := utils.ConvertUUIDToString(a.ID)
		rem, ok := remaining[a.ID]
		if !ok {
			rem = a.RemainingGifts
		}
		p, ok := pavos[a.ID]
		if !ok {
			p = a.PaVos
		}
		body := gin.H{
			"id":             hexID,
			"displayName":    a.DisplayName,
			"status":         st.Status,
			"since":          st.Since,
			"giftableAt":     st.GiftableAt,
			"checkedAt":      st.CheckedAt,
			"live":           st.Live,
			"problem":        st.Problem,
			"remainingGifts": rem,
			"nextSlotAt":     slots[a.ID]["next_slot_available"],
			"pavos":          p,
			"needsRelink":    health[a.ID].NeedsRelink,
			"friendsMax":     maxFriends(),
			"friendsFull":    friendStates[a.ID].Full,
		}
		if fs := friendStates[a.ID]; fs.Count != nil {
			body["friendsCount"] = *fs.Count
		}
		if t, ok := synced[a.ID]; ok {
			body["pavosSyncedAt"] = t
		}
		r := row{rank: statusRank[st.Status], remaining: rem, body: body}
		if health[a.ID].NeedsRelink {
			r.rank += len(statusRank) // cannot do anything until linked again: last
		}
		if st.GiftableAt != nil {
			r.giftableAt = *st.GiftableAt
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].rank != rows[j].rank {
			return rows[i].rank < rows[j].rank
		}
		if !rows[i].giftableAt.Equal(rows[j].giftableAt) {
			return rows[i].giftableAt.Before(rows[j].giftableAt)
		}
		return rows[i].remaining > rows[j].remaining
	})
	list := make([]gin.H, len(rows))
	for i, r := range rows {
		list[i] = r.body
	}
	return list
}

// autoGiftPlan says which accounts can gift a customer an item right now and,
// when none can, why and when it is worth looking again.
type autoGiftPlan struct {
	// candidates: friends for 48 h, a free gift slot, enough pavos and still
	// connected; best first.
	candidates []types.GameAccount
	// why explains, in words for the operator, why there is no candidate.
	why string
	// retryAt is the first moment one of the accounts may be able to gift it
	// (the 48 h of a friendship are over, a gift slot frees up); zero when
	// nothing is known to change by itself (no friend account, no pavos...).
	retryAt time.Time
}

// planAutoGift looks for the accounts that can gift receiverHex an item of the
// given price right now (see autoGiftPlan). prefer goes first when it
// qualifies (keeps an order of several items on one sender).
func planAutoGift(db *sql.DB, accounts []types.GameAccount, receiverHex string, price int, prefer uuid.UUID) autoGiftPlan {
	if len(accounts) == 0 {
		return autoGiftPlan{why: "No tienes cuentas de Fortnite vinculadas."}
	}
	ids := make([]uuid.UUID, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
	}
	now := time.Now()
	health, _ := database.GetAccountsHealth(db, ids)
	statuses := friendStatuses(db, accounts, health, receiverHex, false, now)
	health, _ = database.GetAccountsHealth(db, ids)
	remaining, _ := database.BatchCalculateRemainingGifts(db, ids)
	pavos, _ := database.GetPavosOf(db, ids)
	slots, _ := database.BatchGetGiftSlotStatus(db, ids)

	var plan autoGiftPlan
	soonest := func(t time.Time) {
		if t.After(now) && (plan.retryAt.IsZero() || t.Before(plan.retryAt)) {
			plan.retryAt = t
		}
	}

	type cand struct {
		acc       types.GameAccount
		remaining int
		pavos     int
	}
	var good []cand
	var noSlots, noPavos, waiting, pending, broken, unknown int
	var firstWait *time.Time
	for _, a := range accounts {
		st := statuses[a.ID]
		rem, ok := remaining[a.ID]
		if !ok {
			rem = a.RemainingGifts
		}
		p, ok := pavos[a.ID]
		if !ok {
			p = a.PaVos
		}
		switch {
		case health[a.ID].NeedsRelink:
			// Only worth mentioning when it could otherwise gift this customer.
			if st.Status == FriendStatusGiftable {
				broken++
			}
		case st.Status == FriendStatusGiftable && rem <= 0:
			noSlots++
			if next, ok := slots[a.ID]["next_slot_available"].(time.Time); ok && p >= price {
				soonest(next)
			}
		case st.Status == FriendStatusGiftable && p < price:
			noPavos++
		case st.Status == FriendStatusGiftable:
			good = append(good, cand{a, rem, p})
		case st.Status == FriendStatusWaiting:
			waiting++
			if st.GiftableAt != nil && (firstWait == nil || st.GiftableAt.Before(*firstWait)) {
				firstWait = st.GiftableAt
			}
			if st.GiftableAt != nil && p >= price {
				soonest(*st.GiftableAt)
			}
		case st.Status == FriendStatusPending:
			pending++
		case st.Status == FriendStatusUnknown:
			unknown++
		}
	}
	sort.SliceStable(good, func(i, j int) bool {
		if (good[i].acc.ID == prefer) != (good[j].acc.ID == prefer) {
			return good[i].acc.ID == prefer
		}
		if good[i].remaining != good[j].remaining {
			return good[i].remaining > good[j].remaining
		}
		if good[i].pavos != good[j].pavos {
			return good[i].pavos > good[j].pavos
		}
		return good[i].acc.DisplayName < good[j].acc.DisplayName
	})
	for _, g := range good {
		plan.candidates = append(plan.candidates, g.acc)
	}
	if len(plan.candidates) > 0 {
		plan.retryAt = time.Time{}
		return plan
	}

	var parts []string
	if noSlots > 0 {
		parts = append(parts, fmt.Sprintf("%s ya %s sus %d regalos de las últimas 24 h", plural(noSlots, "cuenta amiga", "cuentas amigas"), pick(noSlots, "usó", "usaron"), database.MaxGiftsPer24h))
	}
	if noPavos > 0 {
		parts = append(parts, fmt.Sprintf("%s sin pavos suficientes para este objeto", plural(noPavos, "cuenta amiga", "cuentas amigas")))
	}
	if waiting > 0 {
		s := fmt.Sprintf("%s aún sin cumplir las 48 h de amistad", plural(waiting, "cuenta", "cuentas"))
		if firstWait != nil {
			s += fmt.Sprintf(" (la primera podrá regalar en %s)", humanDuration(firstWait.Sub(now)))
		}
		parts = append(parts, s)
	}
	if pending > 0 {
		parts = append(parts, fmt.Sprintf("%s con su solicitud sin aceptar (cuenta llena)", plural(pending, "cuenta", "cuentas")))
	}
	if broken > 0 {
		parts = append(parts, fmt.Sprintf("%s del cliente %s (vuelve a vincularlas para usarlas)", plural(broken, "cuenta amiga", "cuentas amigas"), pick(broken, "desconectada", "desconectadas")))
	}
	if unknown > 0 {
		parts = append(parts, fmt.Sprintf("%s que no se pudieron comprobar con Epic", plural(unknown, "cuenta", "cuentas")))
	}
	if len(parts) == 0 {
		plan.why = "El cliente no tiene agregada ninguna de tus cuentas."
	} else {
		plan.why = "Hay " + strings.Join(parts, "; ") + "."
	}
	return plan
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func pick(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// humanDuration writes a wait such as "5 h 20 min" or "12 min".
func humanDuration(d time.Duration) string {
	if d < time.Minute {
		return "menos de 1 min"
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	if h == 0 {
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}
