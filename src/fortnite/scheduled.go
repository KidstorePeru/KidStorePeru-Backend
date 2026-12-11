package fortnite

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/types"
	"KidStoreBotBE/src/utils"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Scheduled gifts: an order the server sends by itself as soon as one of the
// user's accounts can gift the customer (friends for 48 h, a free gift slot,
// enough pavos), so nobody has to come back to the web to send it.

const (
	// scheduledTick is how often the queue is looked at (a new order wakes it
	// up at once).
	scheduledTick = 30 * time.Second
	// scheduledPerRound bounds the gifts sent in one round, so a long queue
	// does not keep the job busy for ages.
	scheduledPerRound = 25
	// maxScheduledAttempts is how many refusals from Epic a gift gets before
	// it is given up (purchase_not_allowed has many causes, some temporary).
	maxScheduledAttempts = 3
	// scheduledRecheck: nothing is known to change by itself (no account the
	// customer added, no pavos...), so look again after this long.
	scheduledRecheck = 15 * time.Minute
	// scheduledMaxSleep: never wait longer than this without looking again
	// (the customer may add another account, pavos may be recharged...).
	scheduledMaxSleep = 6 * time.Hour
	// scheduledAfterRefusal / scheduledAfterAccountProblem: retry delays after
	// Epic refused the gift / after every candidate account had a problem.
	scheduledAfterRefusal        = 20 * time.Minute
	scheduledAfterAccountProblem = 5 * time.Minute
	// scheduledClockSlack: Epic's clock and ours may differ a little; wait this
	// much past the 48 h (or the slot) before asking.
	scheduledClockSlack = 30 * time.Second
	// maxScheduledItems is the largest order that can be scheduled at once.
	maxScheduledItems = 20
)

var schedulerWake = make(chan struct{}, 1)

// wakeScheduler makes the queue be looked at now instead of at the next tick.
func wakeScheduler() {
	select {
	case schedulerWake <- struct{}{}:
	default:
	}
}

// StartScheduledGifts sends the scheduled gifts when their time comes. Blocks
// forever; run it with GoSafe.
func StartScheduledGifts(db *sql.DB) {
	if n, err := database.RecoverInterruptedScheduledGifts(db); err != nil {
		fmt.Printf("Scheduled gifts: could not check interrupted gifts: %v\n", err)
	} else if n > 0 {
		fmt.Printf("Scheduled gifts: %d were being sent when the server stopped; marked to be checked\n", n)
	}
	fmt.Printf("Scheduled gifts: checking the queue every %s\n", scheduledTick)
	ticker := time.NewTicker(scheduledTick)
	defer ticker.Stop()
	for {
		processDueScheduledGifts(db)
		select {
		case <-ticker.C:
		case <-schedulerWake:
		}
	}
}

// processDueScheduledGifts handles, one at a time, the gifts whose time has
// come. Returns how many it handled.
func processDueScheduledGifts(db *sql.DB) int {
	n := 0
	for ; n < scheduledPerRound; n++ {
		g, err := database.ClaimNextDueScheduledGift(db)
		if err != nil {
			fmt.Printf("Scheduled gifts: could not read the queue: %v\n", err)
			break
		}
		if g == nil {
			break
		}
		processScheduledGiftSafely(db, *g)
	}
	return n
}

// processScheduledGiftSafely keeps a panic on one gift from stopping the queue.
func processScheduledGiftSafely(db *sql.DB, g database.ScheduledGift) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("PANIC sending scheduled gift %s: %v\n", g.ID, r)
			_ = database.MarkScheduledFailed(db, g.ID, "Error interno al enviarlo. Revisa el historial del cliente antes de reintentar.", false)
		}
	}()
	processScheduledGift(db, g)
}

func processScheduledGift(db *sql.DB, g database.ScheduledGift) {
	now := time.Now()
	logf := func(format string, args ...interface{}) {
		fmt.Printf("Scheduled gift %s (%s → %s): %s\n", g.ID, g.ItemName, g.ReceiverName, fmt.Sprintf(format, args...))
	}
	wait := func(next time.Time, reason string, attempted bool, lastErr string) {
		if err := database.MarkScheduledWaiting(db, g.ID, next, reason, attempted, lastErr); err != nil {
			logf("could not put it back in the queue: %v", err)
		}
	}
	fail := func(reason string, attempted bool) {
		logf("given up: %s", reason)
		if err := database.MarkScheduledFailed(db, g.ID, reason, attempted); err != nil {
			logf("could not mark it failed: %v", err)
		}
	}

	if g.ExpiresAt != nil && !now.Before(*g.ExpiresAt) {
		fail("El objeto salió de la tienda antes de que una cuenta pudiera enviarlo.", false)
		return
	}

	var accounts []types.GameAccount
	if g.AccountID != nil {
		acc, err := database.GetGameAccount(db, *g.AccountID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				fail("La cuenta elegida para enviarlo ya no está vinculada.", false)
				return
			}
			wait(now.Add(scheduledAfterAccountProblem), "No se pudo leer la cuenta elegida; se volverá a intentar.", false, "")
			return
		}
		accounts = []types.GameAccount{acc}
	} else {
		var err error
		accounts, err = database.GetGameAccountsByOwnerLimited(db, g.CreatedBy)
		if err != nil {
			wait(now.Add(scheduledAfterAccountProblem), "No se pudieron leer las cuentas; se volverá a intentar.", false, "")
			return
		}
	}

	req := types.GiftRequest{
		ReceiverID: g.ReceiverID, ReceiverName: g.ReceiverName,
		GiftId: g.OfferID, GiftPrice: g.Price, GiftName: g.ItemName, GiftImage: g.ItemImage,
		Message: g.Message,
	}
	if g.PriceCents != nil {
		req.PriceCents = *g.PriceCents
	}
	actor := giftActor{UserID: g.CreatedBy, Name: g.CreatedByName}
	out, plan := autoSend(db, accounts, req, database.LastSenderOfOrder(db, g.OrderID), actor)

	switch {
	case out.sent:
		logf("sent from %s", out.account.DisplayName)
		if err := database.MarkScheduledSent(db, g.ID, out.account.ID, out.account.DisplayName, out.txID); err != nil {
			logf("SENT but could not be marked as sent: %v", err)
		}
	case len(plan.candidates) == 0:
		next, reason := scheduledWait(plan, now)
		next, reason = capToExpiry(next, reason, g.ExpiresAt)
		wait(next, reason, false, "")
	case out.tryAnother:
		// Every account tried had a problem of its own once read from Epic (no
		// free slot, not enough pavos, disconnected): the next round sees it.
		details := giftOutcomeDetails(out)
		wait(now.Add(scheduledAfterAccountProblem), "Las cuentas que podían enviarlo tuvieron un problema ("+details+"). Se volverá a intentar en unos minutos.", true, details)
	case out.rejectKind == rejectedPrice:
		fail("El precio del objeto cambió en la tienda. Vuelve a programarlo desde la tienda con el precio nuevo.", true)
	default:
		details := giftOutcomeDetails(out)
		if g.Attempts+1 >= maxScheduledAttempts {
			fail(fmt.Sprintf("Epic no permitió el regalo después de %d intentos. %s", maxScheduledAttempts, details), true)
			return
		}
		wait(now.Add(scheduledAfterRefusal), fmt.Sprintf("Epic no permitió el regalo (intento %d de %d); se volverá a intentar. %s", g.Attempts+1, maxScheduledAttempts, details), true, details)
	}
}

// giftOutcomeDetails is the reason of a failed gift, for the operator.
func giftOutcomeDetails(out giftOutcome) string {
	msg := strings.TrimSpace(fmt.Sprint(out.body["error"]))
	if d, ok := out.body["details"]; ok && d != nil && fmt.Sprint(d) != "" {
		msg += ": " + fmt.Sprint(d)
	}
	return msg
}

// scheduledWait decides when to look at a gift again when no account can send
// it now, and says why it waits.
func scheduledWait(plan autoGiftPlan, now time.Time) (time.Time, string) {
	next := now.Add(scheduledRecheck)
	if !plan.retryAt.IsZero() {
		next = plan.retryAt.Add(scheduledClockSlack)
	}
	if next.Sub(now) > scheduledMaxSleep {
		next = now.Add(scheduledMaxSleep)
	}
	if next.Before(now.Add(time.Minute)) {
		next = now.Add(time.Minute)
	}
	return next, plan.why
}

// capToExpiry makes a gift be looked at again no later than the moment its item
// leaves the shop (it is given up then), and warns about it.
func capToExpiry(next time.Time, reason string, expires *time.Time) (time.Time, string) {
	if expires == nil || !next.After(*expires) {
		return next, reason
	}
	return *expires, strings.TrimSpace(reason + " Ojo: el objeto sale de la tienda antes de que una cuenta pueda enviarlo.")
}

// ---------------------------------------------------------------- HTTP

// epicIDPattern is an Epic account id as the web stores it.
var epicIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type scheduleItem struct {
	GiftID     string     `json:"gift_id" binding:"required,max=300"`
	GiftName   string     `json:"gift_name" binding:"required,max=200"`
	GiftImage  string     `json:"gift_image" binding:"max=2000"`
	GiftPrice  int        `json:"gift_price" binding:"required,gt=0,lte=100000"`
	PriceCents int        `json:"price_cents" binding:"gte=0,lte=10000000"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

type scheduleRequest struct {
	ReceiverID   string `json:"receiver_id" binding:"required"`
	ReceiverName string `json:"receiver_username" binding:"required,max=100"`
	// AccountID: send everything from this account; empty = from any of the
	// user's accounts that can.
	AccountID string         `json:"account_id"`
	Message   string         `json:"message" binding:"max=300"`
	Items     []scheduleItem `json:"items" binding:"required,min=1,dive"`
}

// HandlerScheduleGifts stores an order to be sent by the server as soon as an
// account can (right away if one already can).
func HandlerScheduleGifts(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		var req scheduleRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Faltan datos del pedido o son inválidos. Recarga la tienda e inténtalo de nuevo.", "details": err.Error()})
			return
		}
		if len(req.Items) > maxScheduledItems {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": fmt.Sprintf("Se pueden programar hasta %d objetos por pedido", maxScheduledItems)})
			return
		}
		actor, ok := callerActor(c, db)
		if !ok {
			return
		}
		if actor.UserID == uuid.Nil {
			// The order is kept in the user's name: it must exist.
			c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": "No se pudo leer tu usuario. Vuelve a iniciar sesión."})
			return
		}
		receiver := normalizeEpicID(req.ReceiverID)
		if !epicIDPattern.MatchString(receiver) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "No se reconoce al cliente. Búscalo de nuevo por su nombre."})
			return
		}
		name := strings.TrimSpace(req.ReceiverName)

		var accounts []types.GameAccount
		var fixed *uuid.UUID
		if strings.TrimSpace(req.AccountID) != "" {
			id, err := uuid.Parse(req.AccountID)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "El identificador de la cuenta no es válido"})
				return
			}
			acc, err := database.GetGameAccount(db, id)
			if err != nil {
				c.JSON(http.StatusNotFound, gin.H{"success": false, "error": "No se encontró la cuenta de Fortnite"})
				return
			}
			if !authorizeAccountAccess(c, acc) {
				return
			}
			fixed = &id
			accounts = []types.GameAccount{acc}
		} else {
			var err error
			accounts, err = database.GetGameAccountsByOwnerLimited(db, actor.UserID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer tus cuentas", "details": err.Error()})
				return
			}
			if len(accounts) == 0 {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "No tienes cuentas de Fortnite vinculadas"})
				return
			}
		}

		now := time.Now()
		maxPrice := 0
		for _, it := range req.Items {
			if it.ExpiresAt != nil && !it.ExpiresAt.After(now) {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": fmt.Sprintf("%s ya salió de la tienda", strings.TrimSpace(it.GiftName))})
				return
			}
			if it.GiftPrice > maxPrice {
				maxPrice = it.GiftPrice
			}
		}

		// When it can go out now the queue sends it within seconds; otherwise
		// it says from the start why it waits and until when.
		plan := planAutoGift(db, accounts, receiver, maxPrice, uuid.Nil)
		next, reason := now, ""
		if len(plan.candidates) == 0 {
			next, reason = scheduledWait(plan, now)
		}

		order := uuid.New()
		items := make([]database.ScheduledGift, len(req.Items))
		for i, it := range req.Items {
			g := database.ScheduledGift{
				ID: uuid.New(), OrderID: order, Position: i,
				CreatedBy: actor.UserID, CreatedByName: actor.Name,
				ReceiverID: receiver, ReceiverName: name, AccountID: fixed,
				OfferID: strings.TrimSpace(it.GiftID), ItemName: strings.TrimSpace(it.GiftName), ItemImage: strings.TrimSpace(it.GiftImage),
				Price: it.GiftPrice, Message: strings.TrimSpace(req.Message),
				NextAttemptAt: next, WaitingReason: reason,
			}
			if it.PriceCents > 0 {
				cents := it.PriceCents
				g.PriceCents = &cents
			}
			if it.ExpiresAt != nil {
				exp := *it.ExpiresAt
				g.ExpiresAt = &exp
				g.NextAttemptAt, g.WaitingReason = capToExpiry(next, reason, &exp)
			}
			items[i] = g
		}
		if err := database.InsertScheduledGifts(db, items); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo guardar el pedido", "details": err.Error()})
			return
		}
		wakeScheduler()

		names := accountNames(db, items)
		list := make([]gin.H, len(items))
		for i, g := range items {
			g.Status, g.CreatedAt, g.UpdatedAt = database.ScheduledPending, now, now
			list[i] = scheduledJSON(g, names)
		}
		c.JSON(http.StatusCreated, gin.H{
			"success":       true,
			"orderId":       order.String(),
			"canSendNow":    len(plan.candidates) > 0,
			"nextAttemptAt": next,
			"waitingReason": reason,
			"items":         list,
		})
	}
}

// scheduledScope is whose scheduled gifts the caller sees: their own, or
// everybody's for an admin. On failure it writes the response and returns false.
func scheduledScope(c *gin.Context) (*uuid.UUID, bool) {
	_, userID, err := utils.GetUserIdFromToken(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": "Tu sesión no es válida. Vuelve a iniciar sesión."})
		return nil, false
	}
	if utils.IsTokenAdmin(c) {
		return nil, true
	}
	return &userID, true
}

// HandlerListScheduled lists scheduled gifts (?view=active|attention|done|all,
// ?receiver_id=) with the counts the menu shows.
func HandlerListScheduled(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		scope, ok := scheduledScope(c)
		if !ok {
			return
		}
		list, err := database.ListScheduledGifts(db, database.ScheduledFilter{
			CreatedBy: scope, View: c.Query("view"), ReceiverID: normalizeEpicID(c.Query("receiver_id")),
		})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer los pedidos programados", "details": err.Error()})
			return
		}
		active, failed, _ := database.CountScheduled(db, scope)
		names := accountNames(db, list)
		items := make([]gin.H, len(list))
		for i, g := range list {
			items[i] = scheduledJSON(g, names)
		}
		c.JSON(http.StatusOK, gin.H{"success": true, "items": items, "active": active, "failed": failed})
	}
}

// HandlerScheduledSummary tells the counts for the menu and what was sent or
// given up after ?since= (RFC 3339), for the notices of the web.
func HandlerScheduledSummary(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		scope, ok := scheduledScope(c)
		if !ok {
			return
		}
		now := time.Now()
		active, failed, err := database.CountScheduled(db, scope)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer los pedidos programados", "details": err.Error()})
			return
		}
		body := gin.H{"success": true, "active": active, "failed": failed, "now": now, "events": []gin.H{}}
		if s := c.Query("since"); s != "" {
			since, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Fecha inválida"})
				return
			}
			if oldest := now.Add(-7 * 24 * time.Hour); since.Before(oldest) {
				since = oldest
			}
			list, err := database.ScheduledFinishedSince(db, since, scope)
			if err == nil {
				names := accountNames(db, list)
				events := make([]gin.H, len(list))
				for i, g := range list {
					events[i] = scheduledJSON(g, names)
				}
				body["events"] = events
			}
		}
		c.JSON(http.StatusOK, body)
	}
}

// HandlerCancelScheduled cancels waiting or failed scheduled gifts ({ids}).
func HandlerCancelScheduled(db *sql.DB) gin.HandlerFunc {
	return scheduledAction(db, func(ids []uuid.UUID, scope *uuid.UUID) (int64, error) {
		return database.CancelScheduledGifts(db, ids, scope)
	}, "cancelled")
}

// HandlerRetryScheduled tries the given scheduled gifts again right away ({ids}).
func HandlerRetryScheduled(db *sql.DB) gin.HandlerFunc {
	return scheduledAction(db, func(ids []uuid.UUID, scope *uuid.UUID) (int64, error) {
		n, err := database.RetryScheduledGifts(db, ids, scope)
		if n > 0 {
			wakeScheduler()
		}
		return n, err
	}, "queued")
}

func scheduledAction(db *sql.DB, do func([]uuid.UUID, *uuid.UUID) (int64, error), key string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		var req struct {
			IDs []string `json:"ids" binding:"required,min=1,max=500"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "No se indicó ningún pedido"})
			return
		}
		ids := make([]uuid.UUID, 0, len(req.IDs))
		for _, s := range req.IDs {
			id, err := uuid.Parse(s)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Identificador de pedido inválido"})
				return
			}
			ids = append(ids, id)
		}
		scope, ok := scheduledScope(c)
		if !ok {
			return
		}
		n, err := do(ids, scope)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo actualizar el pedido", "details": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"success": true, key: n})
	}
}

// accountNames returns the names of the fixed sender accounts of the gifts.
func accountNames(db *sql.DB, list []database.ScheduledGift) map[uuid.UUID]string {
	out := map[uuid.UUID]string{}
	for _, g := range list {
		if g.AccountID == nil {
			continue
		}
		if _, done := out[*g.AccountID]; done {
			continue
		}
		name := ""
		if acc, err := database.GetGameAccount(db, *g.AccountID); err == nil {
			name = acc.DisplayName
		}
		out[*g.AccountID] = name
	}
	return out
}

// scheduledJSON is a scheduled gift as the web reads it (account ids in the
// same form as everywhere else: hex without dashes).
func scheduledJSON(g database.ScheduledGift, accountNames map[uuid.UUID]string) gin.H {
	hex := func(id *uuid.UUID) interface{} {
		if id == nil {
			return nil
		}
		s, _ := utils.ConvertUUIDToString(*id)
		return s
	}
	h := gin.H{
		"id":              g.ID.String(),
		"orderId":         g.OrderID.String(),
		"position":        g.Position,
		"createdByName":   g.CreatedByName,
		"receiverId":      g.ReceiverID,
		"receiverName":    g.ReceiverName,
		"accountId":       hex(g.AccountID),
		"accountName":     nil,
		"offerId":         g.OfferID,
		"itemName":        g.ItemName,
		"itemImage":       g.ItemImage,
		"price":           g.Price,
		"priceCents":      g.PriceCents,
		"message":         g.Message,
		"status":          g.Status,
		"nextAttemptAt":   g.NextAttemptAt,
		"expiresAt":       g.ExpiresAt,
		"attempts":        g.Attempts,
		"waitingReason":   g.WaitingReason,
		"lastError":       g.LastError,
		"sentAccountId":   hex(g.SentAccountID),
		"sentAccountName": g.SentAccount,
		"transactionId":   nil,
		"createdAt":       g.CreatedAt,
		"finishedAt":      g.FinishedAt,
	}
	if g.AccountID != nil {
		h["accountName"] = accountNames[*g.AccountID]
	}
	if g.TransactionID != nil {
		h["transactionId"] = g.TransactionID.String()
	}
	return h
}
