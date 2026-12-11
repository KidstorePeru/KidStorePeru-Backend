package fortnite

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/types"
	"KidStoreBotBE/src/utils"
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Customer directory and profiles: what each customer bought, which of the
// shop's accounts they have added, their scheduled orders and a note.

// defaultCentsPer100 is the soles rate (céntimos per 100 pavos) used for sales
// that did not record their price when the web does not send its own.
const defaultCentsPer100 = 130

// centsRate reads the ?rate= the web prices with (céntimos per 100 pavos).
func centsRate(c *gin.Context) int {
	if r, err := strconv.Atoi(c.Query("rate")); err == nil && r > 0 && r <= 100000 {
		return r
	}
	return defaultCentsPer100
}

// customerScope is whose sales the caller sees (every account for an admin,
// their own otherwise), whose scheduled orders, and the accounts whose
// friendships the profile shows. On failure it writes the response.
func customerScope(c *gin.Context, db *sql.DB) (database.SalesScope, *uuid.UUID, []types.GameAccount, bool) {
	_, userID, err := utils.GetUserIdFromToken(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": "Tu sesión no es válida. Vuelve a iniciar sesión."})
		return database.SalesScope{}, nil, nil, false
	}
	if utils.IsTokenAdmin(c) {
		accounts, err := database.GetAllGameAccounts(db)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer las cuentas", "details": err.Error()})
			return database.SalesScope{}, nil, nil, false
		}
		return database.SalesScope{All: true}, nil, accounts, true
	}
	accounts, err := database.GetGameAccountsByOwnerLimited(db, userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer tus cuentas", "details": err.Error()})
		return database.SalesScope{}, nil, nil, false
	}
	ids := make([]uuid.UUID, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
	}
	return database.SalesScope{AccountIDs: ids}, &userID, accounts, true
}

// HandlerListCustomers lists the customers: what each bought (in pavos and
// soles), when, their orders still to send and whether there is a note.
func HandlerListCustomers(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		scope, createdBy, _, ok := customerScope(c, db)
		if !ok {
			return
		}
		list, err := database.ListCustomers(db, scope, centsRate(c))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo leer la lista de clientes", "details": err.Error()})
			return
		}
		pending, pendingNames, _ := database.PendingScheduledByCustomer(db, createdBy)
		notes, _ := database.CustomersWithNotes(db)

		out := make([]gin.H, 0, len(list)+len(pending))
		seen := make(map[string]bool, len(list))
		for _, cu := range list {
			seen[cu.ID] = true
			out = append(out, gin.H{
				"id": cu.ID, "name": cu.Name, "gifts": cu.Gifts, "pavos": cu.Pavos, "cents": cu.Cents,
				"firstAt": cu.FirstAt, "lastAt": cu.LastAt, "pending": pending[cu.ID], "hasNote": notes[cu.ID],
			})
		}
		// Customers whose first order is still scheduled.
		for id, n := range pending {
			if seen[id] {
				continue
			}
			out = append(out, gin.H{
				"id": id, "name": pendingNames[id], "gifts": 0, "pavos": 0, "cents": 0,
				"firstAt": nil, "lastAt": nil, "pending": n, "hasNote": notes[id],
			})
		}
		c.JSON(http.StatusOK, gin.H{"success": true, "customers": out})
	}
}

// customerHistoryLimit bounds the gifts listed in a profile.
const customerHistoryLimit = 500

// HandlerCustomerProfile shows one customer (by Epic id): totals, the names
// they used, every gift they received, their scheduled orders, the note, and
// which accounts they have added (from the cached friend lists: no call to
// Epic; the checker confirms it live).
func HandlerCustomerProfile(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		id := normalizeEpicID(c.Param("id"))
		if !epicIDPattern.MatchString(id) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Identificador de cliente inválido"})
			return
		}
		scope, createdBy, accounts, ok := customerScope(c, db)
		if !ok {
			return
		}
		summary, names, err := database.CustomerSales(db, scope, id, centsRate(c))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo leer el cliente", "details": err.Error()})
			return
		}
		history, err := database.CustomerHistory(db, scope, id, customerHistoryLimit)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo leer el historial del cliente", "details": err.Error()})
			return
		}
		scheduled, err := database.ListScheduledGifts(db, database.ScheduledFilter{CreatedBy: createdBy, ReceiverID: id, Limit: 300})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer sus pedidos programados", "details": err.Error()})
			return
		}
		note, _ := database.GetCustomerNote(db, id)

		name := summary.Name
		if name == "" && len(scheduled) > 0 {
			name = scheduled[0].ReceiverName
		}
		gameGifts := 0
		for _, tx := range history {
			if tx.ObjectStoreID == database.EpicHistoryID {
				gameGifts++
			}
		}
		accountNamesMap := accountNames(db, scheduled)
		sched := make([]gin.H, len(scheduled))
		for i, g := range scheduled {
			sched[i] = scheduledJSON(g, accountNamesMap)
		}

		ids := make([]uuid.UUID, len(accounts))
		for i, a := range accounts {
			ids[i] = a.ID
		}
		health, _ := database.GetAccountsHealth(db, ids)
		friends := friendRows(db, accounts, cachedFriendStatuses(db, accounts, health, id, time.Now()), health)

		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"customer": gin.H{
				"id": id, "name": name, "names": names,
				"gifts": summary.Gifts, "pavos": summary.Pavos, "cents": summary.Cents,
				"firstAt": nullTime(summary.FirstAt), "lastAt": nullTime(summary.LastAt),
				"gameGifts": gameGifts,
			},
			"note":      note,
			"history":   history,
			"scheduled": sched,
			"accounts":  friends,
		})
	}
}

// maxNoteLength bounds a customer note.
const maxNoteLength = 1000

// HandlerSaveCustomerNote saves the shop's note about a customer ({note}; an
// empty one deletes it).
func HandlerSaveCustomerNote(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		id := normalizeEpicID(c.Param("id"))
		if !epicIDPattern.MatchString(id) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Identificador de cliente inválido"})
			return
		}
		var req struct {
			Note string `json:"note"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Nota inválida"})
			return
		}
		note := strings.TrimSpace(req.Note)
		if utf8.RuneCountInString(note) > maxNoteLength {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "La nota es demasiado larga (máximo 1000 caracteres)"})
			return
		}
		actor, ok := callerActor(c, db)
		if !ok {
			return
		}
		if err := database.SetCustomerNote(db, id, note, actor.Name); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo guardar la nota", "details": err.Error()})
			return
		}
		saved, _ := database.GetCustomerNote(db, id)
		c.JSON(http.StatusOK, gin.H{"success": true, "note": saved})
	}
}

// cachedFriendStatuses tells each account's friendship with the player from
// the cached friend lists only (never asks Epic), with how old the answer is.
func cachedFriendStatuses(db *sql.DB, accounts []types.GameAccount, health map[uuid.UUID]database.AccountHealth, targetHex string, now time.Time) map[uuid.UUID]friendStatus {
	ids := make([]uuid.UUID, len(accounts))
	for i, a := range accounts {
		ids[i] = a.ID
	}
	cached, _ := database.FriendshipsWith(db, ids, targetHex)
	states, _ := database.GetFriendsStates(db, ids)
	out := make(map[uuid.UUID]friendStatus, len(accounts))
	for _, a := range accounts {
		var st friendStatus
		if entry, ok := cached[a.ID]; ok {
			st = classifyFriendship(entry.Status, entry.Since, now)
			t := entry.CheckedAt
			st.CheckedAt = &t
		} else if ls := states[a.ID].ListSyncedAt; ls != nil {
			st = friendStatus{Status: FriendStatusNone, CheckedAt: ls}
		} else {
			st = friendStatus{Status: FriendStatusUnknown, Problem: "Aún no se leyó la lista de amigos de esta cuenta."}
		}
		if health[a.ID].NeedsRelink {
			st.Problem = "La cuenta está desconectada: vuelve a vincularla."
		}
		out[a.ID] = st
	}
	return out
}

// nullTime is nil for the zero time (JSON null instead of year 1).
func nullTime(t time.Time) interface{} {
	if t.IsZero() {
		return nil
	}
	return t
}
