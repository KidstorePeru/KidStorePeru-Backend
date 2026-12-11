package page

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/utils"
	"database/sql"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	// maxReportSpan is the longest period one report covers.
	maxReportSpan = 400 * 24 * time.Hour
	// defaultReportTZ: the shop's days start at midnight in Lima.
	defaultReportTZ = "America/Lima"
	// defaultCentsPer100 is the soles rate for sales without a recorded price
	// when the web does not send its own (S/ 1.30 per 100 pavos).
	defaultCentsPer100 = 130
)

var (
	tzPattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+\-]*(/[A-Za-z0-9_+\-]+)*$`)
	knownZones sync.Map // map[string]bool: answers of database.ValidTimeZone
)

func validTimeZone(db *sql.DB, tz string) bool {
	if len(tz) > 64 || !tzPattern.MatchString(tz) {
		return false
	}
	if v, ok := knownZones.Load(tz); ok {
		return v.(bool)
	}
	ok := database.ValidTimeZone(db, tz)
	knownZones.Store(tz, ok)
	return ok
}

// HandlerSalesReport sums the sales of a period: totals, per day / week /
// month, per web user, per account, best customers and items, and (rows=1)
// every sale for the spreadsheet export. Admins see every account; a user, the
// sales of their accounts.
//
// Query: from, to (RFC 3339; default the last 30 days), tz (America/Lima),
// group (day|week|month), rate (céntimos per 100 pavos for sales without a
// recorded price), worker (user id | "none"), account (account id), rows=1.
func HandlerSalesReport(db *sql.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if utils.ProtectedEndpointHandler(c) != http.StatusOK {
			return
		}
		_, userID, err := utils.GetUserIdFromToken(c)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"success": false, "error": "Tu sesión no es válida. Vuelve a iniciar sesión."})
			return
		}
		scope := database.SalesScope{All: utils.IsTokenAdmin(c)}
		if !scope.All {
			accounts, err := database.GetGameAccountsByOwnerLimited(db, userID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudieron leer tus cuentas", "details": err.Error()})
				return
			}
			for _, a := range accounts {
				scope.AccountIDs = append(scope.AccountIDs, a.ID)
			}
		}

		now := time.Now()
		to, from := now, now.Add(-30*24*time.Hour)
		if s := c.Query("to"); s != "" {
			if to, err = time.Parse(time.RFC3339Nano, s); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "La fecha final no es válida"})
				return
			}
		}
		if s := c.Query("from"); s != "" {
			if from, err = time.Parse(time.RFC3339Nano, s); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "La fecha inicial no es válida"})
				return
			}
		}
		if !from.Before(to) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "La fecha inicial debe ser anterior a la final"})
			return
		}
		if to.Sub(from) > maxReportSpan {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "El periodo es demasiado largo (máximo 400 días)"})
			return
		}

		tz := c.DefaultQuery("tz", defaultReportTZ)
		if !validTimeZone(db, tz) {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Zona horaria desconocida"})
			return
		}
		group := c.DefaultQuery("group", "day")
		if group != "day" && group != "week" && group != "month" {
			c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Agrupación inválida (day, week o month)"})
			return
		}
		rate := defaultCentsPer100
		if r, err := strconv.Atoi(c.Query("rate")); err == nil && r > 0 && r <= 100000 {
			rate = r
		}
		switch w := strings.TrimSpace(c.Query("worker")); w {
		case "":
		case "none":
			scope.NoWorker = true
		default:
			id, err := uuid.Parse(w)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Usuario inválido"})
				return
			}
			scope.WorkerID = &id
		}
		if a := strings.TrimSpace(c.Query("account")); a != "" {
			id, err := uuid.Parse(a)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"success": false, "error": "Cuenta inválida"})
				return
			}
			scope.AccountID = &id
		}

		report, err := database.BuildSalesReport(db, scope, database.ReportOptions{
			From: from, To: to, TimeZone: tz, Group: group, CentsPer100: rate,
			TopN: 10, WithRows: c.Query("rows") == "1",
		})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"success": false, "error": "No se pudo calcular el reporte", "details": err.Error()})
			return
		}

		hex := func(id uuid.UUID) string { s, _ := utils.ConvertUUIDToString(id); return s }
		workers := make([]gin.H, len(report.Workers))
		for i, w := range report.Workers {
			var id interface{}
			if w.UserID != nil {
				id = hex(*w.UserID)
			}
			workers[i] = gin.H{"userId": id, "name": w.Name, "gifts": w.Gifts, "pavos": w.Pavos, "cents": w.Cents, "customers": w.Customers}
		}
		accounts := make([]gin.H, len(report.Accounts))
		for i, a := range report.Accounts {
			accounts[i] = gin.H{"accountId": hex(a.AccountID), "name": a.Name, "gifts": a.Gifts, "pavos": a.Pavos, "cents": a.Cents}
		}
		body := gin.H{
			"success": true, "from": from, "to": to, "tz": tz, "group": group, "rate": rate,
			"totals": report.Totals, "periods": report.Periods, "workers": workers, "accounts": accounts,
			"customers": report.Customers, "items": report.Items,
		}
		if report.Rows != nil {
			body["rows"] = report.Rows
		}
		c.JSON(http.StatusOK, body)
	}
}
