package main

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/fortnite"
	page "KidStoreBotBE/src/page"
	"KidStoreBotBE/src/utils"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	_ "github.com/lib/pq"
)

// ============================ MAIN ============================
func main() {
	gin.SetMode(gin.ReleaseMode)

	// Configuration (including .env loading) is processed once in
	// utils' package init(). See src/utils/config.go.
	if err := utils.ValidateConfig(); err != nil {
		log.Fatal(err)
	}
	cfg := utils.Config

	psqlInfo := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		cfg.Host, cfg.Port, cfg.User, cfg.Password, cfg.DBName, cfg.SSLMode)
	db, err := sql.Open("postgres", psqlInfo)
	if err != nil {
		panic(err)
	}
	defer db.Close()

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		fmt.Printf("Error connecting to the database: %v\n", err)
		panic(err)
	}

	if err := database.EnsureSchema(db); err != nil {
		// Not fatal: the app works without the new column, it just cannot show
		// when the pavos were last synced.
		fmt.Printf("Warning: %v\n", err)
	}
	// Refresh the stored gift counters right away (the startup cleanup may have
	// removed phantom rows that were blocking gift slots).
	if err := database.UpdateAllRemainingGifts(db); err != nil {
		fmt.Printf("Warning: could not refresh gift counters: %v\n", err)
	}

	router := gin.Default() // includes Logger + Recovery
	router.Use(utils.SecurityHeaders())
	router.Use(utils.LimitBodySize(1 << 20)) // 1 MiB is far more than any JSON we accept

	allowedOrigins := make(map[string]bool, len(cfg.AllowedOrigins))
	for _, origin := range cfg.AllowedOrigins {
		if o := strings.TrimSpace(origin); o != "" {
			allowedOrigins[o] = true
		}
	}

	router.Use(cors.New(cors.Config{
		AllowOriginFunc: func(origin string) bool {
			return allowedOrigins[origin]
		},
		AllowMethods:     []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Content-Length", "Accept", "Authorization"},
		ExposeHeaders:    []string{"X-Total-Count"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	router.Use(utils.GenericMiddleware)

	authorized := router.Group("/", utils.AuthMiddleware())

	router.GET("/", func(c *gin.Context) {
		c.String(http.StatusOK, "Welcome Gin Server")
	})

	authorized.GET("/protected", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"success": true, "message": "Welcome to the protected area"})
	})

	// login endpoint
	router.POST("/loginform", page.HandlerLoginForm(db, cfg.AdminUser))

	// user endpoints
	authorized.POST("/addnewuser", page.HandlerAddNewUser(db))
	authorized.POST("/removeusers", page.HandlerRemoveUsers(db))
	authorized.POST("/updateuser", page.HandlerUpdateUser(db))
	authorized.GET("/getalluser", page.HandlerGetAllUsers(db))
	authorized.GET("/fortniteaccountsofuser", page.HandlerGetGameAccountsByOwner(db))
	authorized.GET("/allfortniteaccounts", page.HandlerGetAllGameAccounts(db))

	// fortnite account endpoints
	authorized.POST("/connectfaccount", fortnite.HandlerConnectFortniteAccount(db))
	authorized.POST("/finishconnectfaccount", fortnite.HandlerFinishConnectFortniteAccount(db))
	authorized.POST("/disconnectfortniteaccount", fortnite.HandlerDisconnectFAccount(db))
	authorized.POST("/sendGift", fortnite.HandlerSendGift(db))
	authorized.POST("/searchfortnitefriend", fortnite.HandlerSearchOnlineFortniteAccount(db))
	authorized.POST("/friendcheck", fortnite.HandlerFriendCheck(db))
	authorized.POST("/sendfriendrequest", fortnite.HandlerSendFriendRequestFromAllAccounts(db))
	authorized.POST("/refreshpavos", fortnite.HandlerRefreshPavosForAccount(db))
	authorized.POST("/giftslotstatus", fortnite.HandlerGetGiftSlotStatus(db))
	authorized.POST("/updatepavos", fortnite.HandlerUpdatePavosForAccount(db))
	authorized.POST("/updateremaininggifts", fortnite.HandlerUpdateRemainingGifts(db)) // nueva ruta

	// fetch transactions
	authorized.GET("/transactions", page.HandlerGetTransactionsByAccount(db))
	authorized.GET("/alltransactions", page.HandlerGetTransactionsAdmin(db))

	// sales reports and customers
	authorized.GET("/reports/sales", page.HandlerSalesReport(db))
	authorized.GET("/customers", fortnite.HandlerListCustomers(db))
	authorized.GET("/customers/:id", fortnite.HandlerCustomerProfile(db))
	authorized.PUT("/customers/:id/note", fortnite.HandlerSaveCustomerNote(db))

	// gifts sent by the server as soon as an account can
	authorized.POST("/scheduled", fortnite.HandlerScheduleGifts(db))
	authorized.GET("/scheduled", fortnite.HandlerListScheduled(db))
	authorized.GET("/scheduled/summary", fortnite.HandlerScheduledSummary(db))
	authorized.POST("/scheduled/cancel", fortnite.HandlerCancelScheduled(db))
	authorized.POST("/scheduled/retry", fortnite.HandlerRetryScheduled(db))

	fortnite.GoSafe("friend-requests", func() { fortnite.StartFriendRequestHandler(db, cfg.AcceptFriendsInSeconds) })
	fortnite.GoSafe("gift-slots", func() { fortnite.UpdateRemainingGiftsInAccounts(db) })
	fortnite.GoSafe("scheduled-gifts", func() { fortnite.StartScheduledGifts(db) })
	fortnite.GoSafe("pavos-sync", func() {
		fortnite.StartPavosSync(db, time.Duration(cfg.PavosSyncMinutes)*time.Minute)
	})

	srv := &http.Server{
		Addr:              ":" + cfg.Port_HTTP,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			panic(err)
		}
	}()
	fmt.Printf("listening on :%s\n", cfg.Port_HTTP)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit
	fmt.Println("shutting down...")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		fmt.Printf("forced shutdown: %v\n", err)
	}
}
