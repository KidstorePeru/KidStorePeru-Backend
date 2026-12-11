package types

import (
	"time"

	"github.com/google/uuid"
)

// General backend
type EnvConfigType struct {
	Host                   string `envconfig:"DB_HOST" default:"postgres.railway.internal"`
	Port                   int    `envconfig:"DB_PORT" default:"5432"`
	User                   string `envconfig:"DB_USER"`
	Password               string `envconfig:"DB_PASSWORD"`
	DBName                 string `envconfig:"DB_NAME"`
	SSLMode                string `envconfig:"DB_SSLMODE" default:"disable"`
	SecretKey              string `envconfig:"SECRET_KEY"`
	AdminUser              string `envconfig:"ADMIN_USER"`
	AcceptFriendsInSeconds int    `envconfig:"ACCEPT_FRIENDS_IN_SECONDS" default:"5"`
	Epic_client            string `envconfig:"EPIC_CLIENT" default:""`
	Epic_secret            string `envconfig:"EPIC_SECRET" default:""`
	// Every PAVOS_SYNC_MINUTES the real pavos (and gift history) of each linked
	// account are read from Epic. 0 disables the periodic sync.
	PavosSyncMinutes int `envconfig:"PAVOS_SYNC_MINUTES" default:"10"`
	// Reconcile the 24h gift cooldown with the gifts Epic says the account sent.
	GiftHistorySync bool `envconfig:"GIFT_HISTORY_SYNC" default:"true"`
	// Friend-list capacity of an Epic account. Accounts at this many friends are
	// skipped by the automatic friend-request acceptance.
	MaxFriends int `envconfig:"MAX_FRIENDS" default:"1000"`

	// Comma-separated list of origins allowed by CORS.
	AllowedOrigins []string `envconfig:"ALLOWED_ORIGINS" default:"http://localhost:5173,http://localhost:3000,https://kidstoreperu-frontend-react-production.up.railway.app,chrome-extension://gmmkjpcadciiokjpikmkkmapphbmdjok"`

	// Port the HTTP server listens on. Railway and most PaaS set $PORT.
	Port_HTTP string `envconfig:"PORT" default:"8080"`
}

// response from deviceAuthorization
type DeviceResultResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationUriComplete string `json:"verification_uri_complete"`
	Expires_in              int    `json:"expires_in"`
}

// request from page for device code grant
type DeviceCodeRequest struct {
	DeviceCode string `json:"device_code"`
}

// response from device code grant
type LoginResultResponse struct {
	AccessToken                string `json:"access_token"`
	AccessTokenExpiration      int    `json:"expires_in"`
	AccessTokenExpirationDate  string `json:"expires_at"`
	RefreshToken               string `json:"refresh_token"`
	RefreshTokenExpiration     int    `json:"refresh_expires"`
	RefreshTokenExpirationDate string `json:"refresh_expires_at"`
	AccountId                  string `json:"account_id"`
	DisplayName                string `json:"displayName"`
	InAppId                    string `json:"in_app_id"`
}

// response from Account Device secrets grant
type DeviceSecretsResponse struct {
	DeviceId  string `json:"deviceId"`
	AccountId string `json:"accountId"`
	Secret    string `json:"secret"`
}

// Fortnite Account

// DB models
type User struct {
	ID        uuid.UUID
	Username  string
	Email     *string
	Password  string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type GameAccount struct {
	ID                  uuid.UUID
	DisplayName         string
	RemainingGifts      int
	PaVos               int
	AccessToken         string
	AccessTokenExp      int
	AccessTokenExpDate  time.Time
	RefreshToken        string
	RefreshTokenExp     int
	RefreshTokenExpDate time.Time
	OwnerUserID         uuid.UUID
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type GameAccountSecrets struct {
	Owner_user_id uuid.UUID
	DeviceId      string
	AccountId     string
	Secret        string
}

type Transaction struct {
	ID              uuid.UUID
	GameAccountID   uuid.UUID
	SenderName      *string
	ReceiverID      *string
	ReceiverName    *string
	ObjectStoreID   string
	ObjectStoreName string
	RegularPrice    float64
	FinalPrice      float64
	GiftImage       string
	CreatedAt       time.Time
	// SentByUserID / SentByName: the web user who sent it (nil for gifts sent
	// before this was recorded, and for gifts sent from inside the game).
	SentByUserID *uuid.UUID
	SentByName   *string
	// PriceCents is what the customer paid in céntimos when it was sent (nil
	// before prices were recorded: the current rate is used for those).
	PriceCents *int
	// SlotFreed: its gift slot was given back (it no longer counts in the 5
	// gifts per 24 h) but it is still a gift of the history.
	SlotFreed bool
}

type FriendRequest struct {
	AccountID string `json:"accountId"`
	Groups    []any  `json:"groups"`
	Mutual    int    `json:"mutual"`
	Alias     string `json:"alias"`
	Note      string `json:"note"`
	Favorite  bool   `json:"favorite"`
	Created   string `json:"created"`
}

// Map to simplified response
type SimplifiedAccount struct {
	ID             string                 `json:"id"`
	DisplayName    string                 `json:"displayName"`
	Pavos          int                    `json:"pavos"`
	RemainingGifts int                    `json:"remainingGifts"`
	GiftSlotStatus map[string]interface{} `json:"giftSlotStatus,omitempty"`
	// PavosSyncedAt is when the pavos were last read from Epic (absent if never).
	PavosSyncedAt *time.Time `json:"pavosSyncedAt,omitempty"`
	// Friend-list state: count (absent if unknown), capacity and whether the
	// account cannot accept more friends.
	FriendsCount *int `json:"friendsCount,omitempty"`
	FriendsMax   int  `json:"friendsMax"`
	FriendsFull  bool `json:"friendsFull"`
	// DeviceAuth is false when the account has no permanent device-auth
	// credentials and so depends on a refresh token Epic can revoke at any time.
	DeviceAuth bool `json:"deviceAuth"`
	// NeedsRelink is true when Epic rejected the account's credentials: it
	// cannot be used until it is linked again. AuthError is Epic's answer and
	// AuthErrorAt when it was first noticed.
	NeedsRelink bool       `json:"needsRelink"`
	AuthError   string     `json:"authError,omitempty"`
	AuthErrorAt *time.Time `json:"authErrorAt,omitempty"`
}

type GameFriendRequest struct {
	DisplayName string `json:"display_name" binding:"required"`
	AccountId   string `json:"account_id" binding:"required"`
}

type PublicAccountResult struct {
	AccountId   string `json:"id"`
	DisplayName string `json:"displayName"`
}

type FriendResult struct {
	AccountId string `json:"accountId"`
	Alias     string `json:"alias"`
	Created   string `json:"created"`
}

type Login struct {
	User     string `form:"user" json:"user" xml:"user" binding:"required"`
	Password string `form:"password" json:"password" xml:"password" binding:"required"`
}

type GiftRequest struct {
	// AccountID is the account that sends the gift. Not needed with Auto.
	AccountID string `json:"account_id"`
	// Auto lets the server pick the sender among the caller's accounts that can
	// gift the receiver right now (friends for 48 h, a free slot, enough pavos).
	Auto bool `json:"auto"`
	// PreferAccountID (Auto): try this account first, so the items of one
	// order come from the same sender when possible.
	PreferAccountID string `json:"prefer_account_id"`
	// SenderName is informative only: the account's own name is used.
	SenderName   string `json:"sender_username"`
	ReceiverID   string `json:"receiver_id" binding:"required"`
	ReceiverName string `json:"receiver_username" binding:"required"`
	GiftId       string `json:"gift_id" binding:"required"`
	GiftPrice    int    `json:"gift_price" binding:"required,gt=0"`
	GiftName     string `json:"gift_name" binding:"required"`
	// Message is the note the receiver sees; by default "¡Disfruta tu regalo
	// de <account>!".
	Message string `json:"message"`
	// GiftImage only illustrates the history; a shop item without a picture can
	// still be gifted.
	GiftImage string `json:"gift_image"`
	// PriceCents is the price the customer pays in céntimos (the web's soles
	// price list), stored with the sale so later rate changes do not rewrite
	// old sales. Optional.
	PriceCents int `json:"price_cents" binding:"gte=0,lte=10000000"`
}

type UpdatePavosRequest struct {
	AccountID string `json:"account_id" binding:"required"`
	Type      string `json:"type" binding:"required"` // "override" or "add"
	Amount    int    `json:"amount"`
}
