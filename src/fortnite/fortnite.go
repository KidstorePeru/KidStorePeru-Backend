package fortnite

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/types"
	"KidStoreBotBE/src/utils"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// UpdatePavosGameAccountManually lowers the stored pavos by amountToSubtract
// (clamped at zero). It is the immediate, offline estimate applied right after
// a gift; the next sync with Epic replaces it with the real balance.
func UpdatePavosGameAccountManually(db *sql.DB, accountID uuid.UUID, amountToSubtract int) (int, error) {
	newPavos, err := database.SubtractPaVos(db, accountID, amountToSubtract)
	if err != nil {
		return 0, fmt.Errorf("could not update PaVos for account %s: %w", accountID, err)
	}
	fmt.Printf("PaVos of account %s lowered by %d -> %d (estimate until the next Epic sync)\n", accountID, amountToSubtract, newPavos)
	return newPavos, nil
}

// HandlerSendGift sends one gift. The sender is either the account given in
// the request, or (auto) the best of the caller's accounts that can gift the
// receiver right now.
func HandlerSendGift(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}

		var req types.GiftRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			fmt.Printf("Failed to bind JSON: %v\n", err)
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Faltan datos del regalo o son inválidos. Recarga la tienda e inténtalo de nuevo.", "details": err.Error()})
			return
		}
		req.ReceiverID = normalizeEpicID(req.ReceiverID)
		actor, ok := callerActor(c, db)
		if !ok {
			return
		}

		if req.Auto {
			sendGiftAuto(c, db, req, actor)
			return
		}

		accountID, err := uuid.Parse(req.AccountID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Elige la cuenta que envía el regalo", "details": err.Error()})
			return
		}
		// Only the account owner (or an admin) may gift from this account.
		account, err := database.GetGameAccount(db, accountID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"success": false, "error": "No se encontró la cuenta de Fortnite"})
			return
		}
		if !authorizeAccountAccess(c, account) {
			return
		}
		out := sendGiftFrom(db, account, req, false, actor)
		c.JSON(out.status, out.body)
	}
}

// giftActor is the web user a gift is sent for (recorded with the sale).
type giftActor struct {
	UserID uuid.UUID
	Name   string
}

// callerActor identifies the user of the request for the sales record. A user
// that cannot be read is simply not recorded: a gift must never fail because
// of the bookkeeping. On an invalid session it writes the response and
// returns false.
func callerActor(c *gin.Context, db *sql.DB) (giftActor, bool) {
	_, userID, err := utils.GetUserIdFromToken(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": "Tu sesión no es válida. Vuelve a iniciar sesión."})
		return giftActor{}, false
	}
	name, err := database.GetUsernameByID(db, userID)
	if err != nil {
		fmt.Printf("Could not read user %s for the sales record: %v\n", userID, err)
		return giftActor{}, true
	}
	return giftActor{UserID: userID, Name: name}, true
}

// maxAutoAttempts is how many accounts an automatic gift tries at most.
const maxAutoAttempts = 3

// sendGiftAuto picks the sender among the caller's own accounts (the ones on
// their gifts page) and sends the gift. If the chosen account turns out not to
// have a free slot or enough pavos once read from Epic, the next one is tried.
func sendGiftAuto(c *gin.Context, db *sql.DB, req types.GiftRequest, actor giftActor) {
	accounts, err := database.GetGameAccountsByOwnerLimited(db, actor.UserID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer tus cuentas", "details": err.Error()})
		return
	}
	prefer, _ := uuid.Parse(req.PreferAccountID)
	out, plan := autoSend(db, accounts, req, prefer, actor)
	if len(plan.candidates) == 0 {
		c.JSON(http.StatusConflict, gin.H{
			"success":    false,
			"error":      "Ninguna de tus cuentas puede enviarle este regalo ahora",
			"details":    plan.why,
			"no_account": true,
		})
		return
	}
	c.JSON(out.status, out.body)
}

// autoSend sends the gift from the best of the given accounts that can gift the
// receiver now, trying the next one (up to maxAutoAttempts) when the problem
// belongs to the account. With no candidate nothing is sent and the plan says
// why (and when to try again).
func autoSend(db *sql.DB, accounts []types.GameAccount, req types.GiftRequest, prefer uuid.UUID, actor giftActor) (giftOutcome, autoGiftPlan) {
	plan := planAutoGift(db, accounts, req.ReceiverID, req.GiftPrice, prefer)
	var out giftOutcome
	for i, account := range plan.candidates {
		if i == maxAutoAttempts {
			break
		}
		out = sendGiftFrom(db, account, req, true, actor)
		if out.sent || !out.tryAnother {
			break
		}
		fmt.Printf("Auto gift: %s could not send (%v), trying the next account\n", account.DisplayName, out.body["details"])
	}
	return out, plan
}

// giftOutcome is the result of trying to send one gift from one account.
type giftOutcome struct {
	status int
	body   gin.H
	sent   bool
	// tryAnother: the problem belongs to this account (no slot, not enough
	// pavos, credentials rejected), so another account may still succeed.
	tryAnother bool
	// rejectKind: Epic refused the gift (see rejectionKind); empty otherwise.
	rejectKind string
	// account / txID: who sent it and the recorded sale (when sent).
	account types.GameAccount
	txID    uuid.UUID
}

// sendGiftFrom sends the gift from the given account. It reads the account
// from Epic first, so gifts sent from inside the game are already counted, then,
// under the account's lock, checks its gift slots (and, with requirePavos, its
// pavos), sends the gift and records it.
func sendGiftFrom(db *sql.DB, account types.GameAccount, req types.GiftRequest, requirePavos bool, actor giftActor) giftOutcome {
	hexID, err := utils.ConvertUUIDToString(account.ID)
	if err != nil {
		return giftOutcome{status: http.StatusBadRequest, body: gin.H{"success": false, "error": "El identificador de la cuenta no es válido"}}
	}
	sender := account.DisplayName
	fail := func(status int, msg, details string, tryAnother bool) giftOutcome {
		body := gin.H{"success": false, "error": msg, "account_id": hexID, "account_name": sender}
		if details != "" {
			body["details"] = details
		}
		return giftOutcome{status: status, body: body, tryAnother: tryAnother, account: account}
	}

	// Best effort, and skipped if the account was read a moment ago. It takes
	// the account lock itself, so it must run before we lock it.
	freshenBeforeGift(db, account.ID)

	// Serialize gifts for this account so concurrent requests can't both pass
	// the slot check below.
	unlock := lockAccount(account.ID)
	defer unlock()

	remaining, err := database.CalculateRemainingGifts(db, account.ID)
	if err != nil {
		fmt.Printf("Error fetching remaining gifts: %v\n", err)
		return fail(http.StatusInternalServerError, "No se pudieron contar los regalos de la cuenta", err.Error(), false)
	}
	if remaining <= 0 {
		return fail(http.StatusConflict, fmt.Sprintf("La cuenta %s ya envió sus %d regalos de las últimas 24 h", sender, database.MaxGiftsPer24h), "", true)
	}
	if requirePavos {
		if pavos, err := database.GetPavos(db, account.ID); err == nil && pavos < req.GiftPrice {
			return fail(http.StatusConflict, fmt.Sprintf("La cuenta %s no tiene pavos suficientes", sender), fmt.Sprintf("Tiene %d pavos y el objeto cuesta %d.", pavos, req.GiftPrice), true)
		}
	}

	message := strings.TrimSpace(req.Message)
	if message == "" {
		message = fmt.Sprintf("¡Disfruta tu regalo de %s!", sender)
	}

	// Send the gift. This returns an error unless Epic actually accepted it, so
	// nothing below runs (and no slot/pavos is spent) on a failed gift.
	if err := sendGiftRequest(db, hexID, account.ID, req.ReceiverID, req.GiftId, req.GiftPrice, &sender, message); err != nil {
		fmt.Printf("Gift send FAILED for account %s -> %s: %v\n", account.ID, req.ReceiverID, err)
		out := fail(http.StatusBadGateway, "No se pudo enviar el regalo", describeAccountError(err), false)
		var rejected *giftRejectedError
		switch {
		case errors.Is(err, ErrNeedsRelink):
			out.body["needs_relink"] = true
			out.tryAnother = true
		case errors.As(err, &rejected):
			// Read the real state from Epic (pavos, gifts sent in the last 24h)
			// so the account's numbers are correct after a rejection.
			scheduleSyncAfterGift(db, account.ID)
			out.tryAnother = rejected.insufficientFunds()
			out.rejectKind = rejectionKind(rejected.Code)
		}
		return out
	}

	// ---- Epic accepted the gift. Everything below is bookkeeping: if it fails
	//      the gift still went through, so we answer 202 with warnings, never an
	//      error. ----
	var warnings []string
	txID := uuid.New()
	sale := types.Transaction{
		ID:              txID,
		GameAccountID:   account.ID,
		SenderName:      &sender,
		ReceiverID:      &req.ReceiverID,
		ReceiverName:    &req.ReceiverName,
		ObjectStoreID:   req.GiftId,
		ObjectStoreName: req.GiftName,
		RegularPrice:    float64(req.GiftPrice),
		FinalPrice:      float64(req.GiftPrice),
		GiftImage:       req.GiftImage,
		CreatedAt:       time.Now(),
	}
	if actor.UserID != uuid.Nil {
		sale.SentByUserID = &actor.UserID
		sale.SentByName = &actor.Name
	}
	if req.PriceCents > 0 {
		sale.PriceCents = &req.PriceCents
	}
	if err := database.AddTransaction(db, sale); err != nil {
		fmt.Printf("Warning: could not record gift transaction: %v\n", err)
		warnings = append(warnings, "no se pudo registrar la transacción")
	}

	// Immediate estimate (the price of the gift), replaced by the real balance
	// from Epic a few seconds later.
	if _, err := UpdatePavosGameAccountManually(db, account.ID, req.GiftPrice); err != nil {
		fmt.Printf("Warning: could not update pavos: %v\n", err)
		warnings = append(warnings, "no se pudieron actualizar los pavos")
	}
	scheduleSyncAfterGift(db, account.ID)

	// Recompute the cached counter from the 24h transaction history so it stays
	// consistent with the source of truth.
	newRemaining, calcErr := database.CalculateRemainingGifts(db, account.ID)
	if calcErr != nil {
		newRemaining = remaining - 1
	}
	if err := database.UpdateRemainingGifts(db, account.ID, newRemaining); err != nil {
		fmt.Printf("Warning: could not update remaining-gifts counter: %v\n", err)
		warnings = append(warnings, "no se pudo actualizar el contador de regalos")
	}

	fmt.Printf("Gift sent successfully from %s to %s\n", hexID, req.ReceiverID)
	body := gin.H{
		"success":      true,
		"message":      "Regalo enviado exitosamente",
		"account_id":   hexID,
		"account_name": sender,
		"giftInfo": gin.H{
			"senderName":   sender,
			"receiverName": req.ReceiverName,
			"giftName":     req.GiftName,
			"giftPrice":    req.GiftPrice,
			"giftImage":    req.GiftImage,
			"giftId":       req.GiftId,
		},
	}
	status := http.StatusOK
	if len(warnings) > 0 {
		body["warnings"] = warnings
		status = http.StatusAccepted
	}
	return giftOutcome{status: status, body: body, sent: true, account: account, txID: txID}
}

// sendGiftRequest sends the gift to Epic. It returns nil ONLY if Epic accepted
// the gift (2xx). Every rejection — bad price, ineligible receiver, cooldown,
// auth failure, etc. — comes back as an error so the caller does not record a
// transaction or deduct pavos for a gift that never left.
func sendGiftRequest(db *sql.DB, accountIDStr string, accountID uuid.UUID, receiverUserID, giftItem string, giftPrice int, senderName *string, personalMessage string) error {
	// Epic rejects personal messages longer than 100 characters.
	if utf8.RuneCountInString(personalMessage) > 100 {
		personalMessage = string([]rune(personalMessage)[:100])
	}

	payload := map[string]interface{}{
		"offerId":            giftItem,
		"currency":           "MtxCurrency",
		"currencySubType":    "",
		"expectedTotalPrice": giftPrice,
		"gameContext":        "Frontend.CatabaScreen",
		"receiverAccountIds": []string{receiverUserID},
		"giftWrapTemplateId": "",
		"personalMessage":    personalMessage,
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("could not build gift payload: %w", err)
	}

	url := fmt.Sprintf("%s/fortnite/api/game/v2/profile/%s/client/GiftCatalogEntry?profileId=common_core", epicMCPBase, accountIDStr)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonPayload))
	if err != nil {
		return fmt.Errorf("could not create gift request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := ExecuteOperationWithRefresh(req, db, accountID, "gift")
	if err != nil {
		return fmt.Errorf("could not reach Epic: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("Gift response for account %s: HTTP %d\n", accountID, resp.StatusCode)

	// 2xx = Epic accepted the gift.
	if resp.StatusCode >= 200 && resp.StatusCode <= 204 {
		return nil
	}

	// Rejection: keep Epic's reason, and never invent gift records from it.
	rejection := parseEpicError(resp.StatusCode, body)
	fmt.Printf("Gift rejected for account %s: HTTP %d code=%q message=%q\n", accountID, resp.StatusCode, rejection.Code, rejection.Message)
	return &giftRejectedError{Status: rejection.Status, Code: rejection.Code, Message: rejection.Message}
}

// giftRejectedError is Epic refusing a gift (as opposed to a network problem).
type giftRejectedError struct {
	Status  int
	Code    string
	Message string
}

func (e *giftRejectedError) Error() string {
	return explainGiftRejection(e.Status, e.Code, e.Message)
}

// insufficientFunds reports whether Epic refused the gift because the sending
// account does not have enough V-Bucks (another account may still send it).
func (e *giftRejectedError) insufficientFunds() bool {
	return rejectionKind(e.Code) == rejectedFunds
}

// Kinds of gift rejection, from Epic's error code.
const (
	rejectedNotAllowed = "not_allowed"
	rejectedPrice      = "price"
	rejectedFunds      = "funds"
	rejectedOther      = "other"
)

func rejectionKind(code string) string {
	lc := strings.ToLower(code)
	switch {
	case strings.Contains(lc, "purchase_not_allowed"):
		return rejectedNotAllowed
	case strings.Contains(lc, "mismatch") || strings.Contains(lc, "price"):
		return rejectedPrice
	case strings.Contains(lc, "insufficient") || strings.Contains(lc, "not_enough") || strings.Contains(lc, "balance"):
		return rejectedFunds
	default:
		return rejectedOther
	}
}

// explainGiftRejection turns Epic's error into a message the operator can act
// on. purchase_not_allowed is a catch-all in Epic's API: it is returned when
// the receiver already owns the item, when the accounts have not been friends
// for 48h, when the sender reached the daily gift limit, when the item left the
// shop... so it must NOT be read as "the account used all its gifts".
func explainGiftRejection(status int, code, message string) string {
	msg := strings.TrimSpace(message)
	switch rejectionKind(code) {
	case rejectedNotAllowed:
		return "Epic no permitió este regalo (purchase_not_allowed). Puede ser porque: el receptor ya tiene el objeto, " +
			"no son amigos desde hace 48 h, la cuenta ya envió sus 5 regalos de las últimas 24 h, o el objeto ya no está en la tienda. " +
			"Detalle de Epic: " + msg
	case rejectedPrice:
		return "El precio del objeto cambió en Epic. Recarga la tienda e inténtalo de nuevo. Detalle de Epic: " + msg
	case rejectedFunds:
		return "La cuenta no tiene pavos suficientes para este regalo. Detalle de Epic: " + msg
	}
	switch {
	case msg != "":
		return fmt.Sprintf("Epic rechazó el regalo [%s]: %s", code, msg)
	default:
		return fmt.Sprintf("Epic rechazó el regalo (HTTP %d)", status)
	}
}

// UpdateRemainingGiftsInAccounts periodically recalculates every account's
// remaining gift slots from the 24h transaction history. It runs forever and is
// meant to be started as a goroutine.
func UpdateRemainingGiftsInAccounts(db *sql.DB) {
	const interval = 5 * time.Minute

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		if err := database.UpdateAllRemainingGifts(db); err != nil {
			fmt.Printf("Gift slot refresh failed: %v\n", err)
			continue
		}
		fmt.Println("Gift slot refresh completed successfully")
	}
}

// HandlerRefreshPavosForAccount handles refreshing pavos for a specific game account
func HandlerRefreshPavosForAccount(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		result := utils.ProtectedEndpointHandler(c)
		if result != 200 {
			return
		}

		var req struct {
			AccountID string `json:"account_id" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "La solicitud no es válida",
				"details": err.Error(),
			})
			return
		}

		// Parse the account ID
		accountID, err := uuid.Parse(req.AccountID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "El identificador de la cuenta no es válido",
				"details": err.Error(),
			})
			return
		}

		// Check if the account exists and user has access to it
		gameAccount, err := database.GetGameAccount(db, accountID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"error":   "No se encontró la cuenta de Fortnite",
				"details": err.Error(),
			})
			return
		}

		if !authorizeAccountAccess(c, gameAccount) {
			return
		}

		// Several tabs (and the gifts page's own live refresh) can ask for the
		// same account at once: within refreshMinInterval of the last read the
		// stored values are returned instead of asking Epic again.
		var res *SyncResult
		if syncedWithin(db, accountID, refreshMinInterval) {
			if pavos, perr := database.GetPavos(db, accountID); perr == nil {
				res = &SyncResult{Pavos: pavos}
			}
		}
		if res == nil {
			// Read the real pavos (and gift history) from Epic.
			res, err = SyncAccountFromEpic(db, accountID)
			if err != nil {
				resp := gin.H{
					"success": false,
					"error":   "No se pudieron leer los pavos desde Epic",
					"details": describeAccountError(err),
				}
				if errors.Is(err, ErrNeedsRelink) {
					resp["needs_relink"] = true
				}
				c.JSON(http.StatusBadGateway, resp)
				return
			}
		}

		// Also keep the friend-list count fresh (at most every 2 minutes);
		// best effort, it never fails the refresh.
		if _, ferr := RefreshFriendsState(db, accountID, 2*time.Minute); ferr != nil {
			fmt.Printf("Friend count for %s: %v\n", accountID, ferr)
		}

		data := gin.H{
			"account_id":   accountID.String(),
			"display_name": gameAccount.DisplayName,
			"pavos":        res.Pavos,
		}
		if res.GiftsKnown {
			data["gifts_sent_24h"] = res.GiftsLast24h
		}
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "Pavos refreshed successfully",
			"data":    data,
		})
	}
}

// HandlerGetGiftSlotStatus returns detailed gift slot information for an account
func HandlerGetGiftSlotStatus(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		result := utils.ProtectedEndpointHandler(c)
		if result != 200 {
			return
		}

		var req struct {
			AccountID string `json:"account_id" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "La solicitud no es válida",
				"details": err.Error(),
			})
			return
		}

		// Parse the account ID
		accountID, err := uuid.Parse(req.AccountID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "El identificador de la cuenta no es válido",
				"details": err.Error(),
			})
			return
		}

		// Check if the account exists and user has access to it
		gameAccount, err := database.GetGameAccount(db, accountID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"error":   "No se encontró la cuenta de Fortnite",
				"details": err.Error(),
			})
			return
		}

		if !authorizeAccountAccess(c, gameAccount) {
			return
		}

		// Get gift slot status
		status, err := database.GetGiftSlotStatus(db, accountID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"error":   "No se pudo leer el estado de los regalos",
				"details": err.Error(),
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"data": gin.H{
				"account_id":   accountID.String(),
				"display_name": gameAccount.DisplayName,
				"gift_status":  status,
			},
		})
	}
}

// HandlerUpdatePavosForAccount handles updating pavos for a specific game account
func HandlerUpdatePavosForAccount(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		result := utils.ProtectedEndpointHandler(c)
		if result != 200 {
			return
		}

		var req types.UpdatePavosRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "La solicitud no es válida",
				"details": err.Error(),
			})
			return
		}

		// Parse the account ID
		accountID, err := uuid.Parse(req.AccountID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "El identificador de la cuenta no es válido",
				"details": err.Error(),
			})
			return
		}

		// Validate type parameter
		if req.Type != "override" && req.Type != "add" {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"error":   "Operación no válida",
			})
			return
		}

		// Check if the account exists and user has access to it
		gameAccount, err := database.GetGameAccount(db, accountID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"error":   "No se encontró la cuenta de Fortnite",
				"details": err.Error(),
			})
			return
		}

		if !authorizeAccountAccess(c, gameAccount) {
			return
		}

		// Get current pavos
		currentPavos, err := database.GetPavos(db, accountID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"error":   "No se pudieron leer los pavos de la cuenta",
				"details": err.Error(),
			})
			return
		}

		const maxManualPavos = 100_000_000
		if req.Amount > maxManualPavos || req.Amount < -maxManualPavos {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "La cantidad está fuera de rango"})
			return
		}

		// A manual change is applied on top of what is stored; the periodic
		// sync with Epic will replace it with the real balance.
		var newPavos int
		if req.Type == "override" {
			newPavos = req.Amount
			if newPavos < 0 {
				newPavos = 0
			}
			err = database.UpdatePaVos(db, accountID, newPavos)
		} else {
			newPavos, err = database.AddPaVos(db, accountID, req.Amount)
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"error":   "No se pudieron actualizar los pavos",
				"details": err.Error(),
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "Pavos updated successfully",
			"data": gin.H{
				"account_id":     accountID.String(),
				"display_name":   gameAccount.DisplayName,
				"previous_pavos": currentPavos,
				"new_pavos":      newPavos,
				"operation":      req.Type,
				"amount":         req.Amount,
			},
		})
	}

}

// HandlerUpdateRemainingGifts allows manually adjusting remaining gifts for an account.
// When subtracting slots, it also inserts fake transactions so the 24h cooldown
// is calculated identically to real gifts by the backend.
func HandlerUpdateRemainingGifts(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		result := utils.ProtectedEndpointHandler(c)
		if result != 200 {
			return
		}

		var req struct {
			AccountID string `json:"account_id" binding:"required"`
			Type      string `json:"type" binding:"required"` // "add" | "subtract" | "override"
			Amount    int    `json:"amount"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "La solicitud no es válida", "details": err.Error()})
			return
		}

		if req.Type != "add" && req.Type != "subtract" && req.Type != "override" {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Operación no válida"})
			return
		}

		accountID, err := uuid.Parse(req.AccountID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "El identificador de la cuenta no es válido"})
			return
		}

		gameAccount, err := database.GetGameAccount(db, accountID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"success": false, "error": "No se encontró la cuenta de Fortnite"})
			return
		}

		if !authorizeAccountAccess(c, gameAccount) {
			return
		}

		if req.Amount < 0 || req.Amount > database.MaxGiftsPer24h {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": fmt.Sprintf("Amount must be between 0 and %d", database.MaxGiftsPer24h)})
			return
		}

		// Serialize with gift sending / history syncs for this account, and start
		// from the real (24h history based) count, not the cached column.
		unlock := lockAccount(accountID)
		defer unlock()
		current, err := database.CalculateRemainingGifts(db, accountID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron contar los regalos de la cuenta"})
			return
		}
		var newVal int
		switch req.Type {
		case "add":
			newVal = current + req.Amount
		case "subtract":
			newVal = current - req.Amount
			if newVal < 0 {
				newVal = 0
			}
		case "override":
			newVal = req.Amount
		}
		if newVal > database.MaxGiftsPer24h {
			newVal = database.MaxGiftsPer24h
		}

		// Calcular cuántos slots se están usando (restando)
		slotsUsed := current - newVal

		// Si se están restando slots, insertar transacciones ficticias
		// para que el cooldown de 24h funcione igual que con regalos reales
		if slotsUsed > 0 {
			senderName := gameAccount.DisplayName
			for i := 0; i < slotsUsed; i++ {
				fakeTx := types.Transaction{
					ID:              uuid.New(),
					GameAccountID:   accountID,
					SenderName:      &senderName,
					ReceiverID:      strPtr(database.ManualAdjustmentID),
					ReceiverName:    strPtr("Ajuste manual"),
					ObjectStoreID:   database.ManualAdjustmentID,
					ObjectStoreName: "Ajuste manual",
					RegularPrice:    0,
					FinalPrice:      0,
					GiftImage:       "",
				}
				if err := database.AddTransaction(db, fakeTx); err != nil {
					fmt.Printf("Warning: could not insert fake transaction: %v\n", err)
				}
			}
		}

		// Si se están agregando slots (add/override con más slots),
		// eliminar transacciones ficticias para liberar slots
		slotsFreed := newVal - current
		if slotsFreed > 0 {
			database.DeleteOldestFakeTransactions(db, accountID, slotsFreed)
		}

		// Store what the history now says (it is the source of truth).
		if recalculated, cerr := database.CalculateRemainingGifts(db, accountID); cerr == nil {
			newVal = recalculated
		}
		if err := database.UpdateRemainingGifts(db, accountID, newVal); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo actualizar el contador de regalos"})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"success":            true,
			"previous_remaining": current,
			"new_remaining":      newVal,
			"account_id":         req.AccountID,
			"display_name":       gameAccount.DisplayName,
		})
	}
}

// strPtr returns a pointer to a string value
func strPtr(s string) *string {
	return &s
}
