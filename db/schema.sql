-- KidStorePeru backend — database schema.
-- Apply once to a fresh database:  psql "$DATABASE_URL" -f db/schema.sql

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS users (
    id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username   TEXT UNIQUE NOT NULL,
    email      TEXT,
    password   TEXT NOT NULL,               -- bcrypt hash
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS game_accounts (
    id                     UUID PRIMARY KEY NOT NULL,
    display_name           TEXT NOT NULL,
    remaining_gifts        INTEGER DEFAULT 0,
    pavos                  INTEGER DEFAULT 0,
    pavos_synced_at        TIMESTAMPTZ,            -- last time pavos were read from Epic
    friends_count          INTEGER,                -- friends the account has (NULL = unknown)
    friends_full           BOOLEAN NOT NULL DEFAULT false, -- cannot accept more friends
    friends_synced_at      TIMESTAMPTZ,
    friend_list_synced_at  TIMESTAMPTZ,            -- last time the friend list was cached in account_friends
    needs_relink           BOOLEAN NOT NULL DEFAULT false, -- Epic rejected the credentials: link it again
    auth_error             TEXT,                   -- Epic's answer when that happened
    auth_error_at          TIMESTAMPTZ,            -- ...and when it was first noticed
    owner_user_id          UUID REFERENCES users(id) ON DELETE CASCADE,
    access_token           TEXT NOT NULL,
    access_token_exp       INTEGER DEFAULT 0,
    access_token_exp_date  TIMESTAMPTZ DEFAULT now(),
    refresh_token          TEXT NOT NULL,
    refresh_token_exp      INTEGER DEFAULT 0,
    refresh_token_exp_date TIMESTAMPTZ DEFAULT now(),
    created_at             TIMESTAMPTZ DEFAULT now(),
    updated_at             TIMESTAMPTZ DEFAULT now(),
    CONSTRAINT unique_game_account_per_user UNIQUE (display_name, owner_user_id)
);

-- No FK on game_account_id: rows are kept for cooldown history even after an
-- account is disconnected.
CREATE TABLE IF NOT EXISTS transactions (
    id                UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    game_account_id   UUID,
    sender_name       TEXT,
    receiver_id       TEXT,
    receiver_username TEXT,
    object_store_id   TEXT NOT NULL,
    object_store_name TEXT NOT NULL,
    regular_price     NUMERIC NOT NULL,
    final_price       NUMERIC NOT NULL,
    gift_image        TEXT NOT NULL,
    created_at        TIMESTAMPTZ DEFAULT now(),
    sent_by_user_id   UUID REFERENCES users(id) ON DELETE SET NULL, -- web user who sent it
    sent_by_name      TEXT,                   -- ...and their name at the time
    price_cents       INTEGER,                -- customer's price in céntimos (NULL: older sale)
    slot_freed        BOOLEAN NOT NULL DEFAULT false -- its gift slot was given back (still a sale)
);

-- Speeds up the 24h cooldown / remaining-slots queries.
CREATE INDEX IF NOT EXISTS idx_transactions_account_created
    ON transactions (game_account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_transactions_created ON transactions (created_at);
CREATE INDEX IF NOT EXISTS idx_transactions_receiver_key ON transactions (lower(replace(receiver_id, '-', '')));

-- Orders the server sends by itself as soon as an account can gift the customer.
CREATE TABLE IF NOT EXISTS scheduled_gifts (
    id                UUID PRIMARY KEY,
    order_id          UUID NOT NULL,          -- items scheduled together
    position          INTEGER NOT NULL DEFAULT 0,
    created_by        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_by_name   TEXT NOT NULL,
    receiver_id       TEXT NOT NULL,          -- customer's Epic id (lower-case hex)
    receiver_name     TEXT NOT NULL,
    account_id        UUID,                   -- fixed sender (NULL: any account that can)
    offer_id          TEXT NOT NULL,
    item_name         TEXT NOT NULL,
    item_image        TEXT NOT NULL DEFAULT '',
    price             INTEGER NOT NULL,       -- pavos
    price_cents       INTEGER,
    message           TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'pending', -- pending | sending | sent | failed | cancelled
    next_attempt_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ,            -- the item leaves the shop
    attempts          INTEGER NOT NULL DEFAULT 0,
    waiting_reason    TEXT NOT NULL DEFAULT '',
    last_error        TEXT NOT NULL DEFAULT '',
    sent_account_id   UUID,
    sent_account_name TEXT,
    transaction_id    UUID,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_scheduled_gifts_due ON scheduled_gifts (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_scheduled_gifts_receiver ON scheduled_gifts (receiver_id);
CREATE INDEX IF NOT EXISTS idx_scheduled_gifts_finished ON scheduled_gifts (finished_at);

-- The shop's note about a customer.
CREATE TABLE IF NOT EXISTS customer_notes (
    receiver_id     TEXT PRIMARY KEY,
    note            TEXT NOT NULL DEFAULT '',
    updated_by_name TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Cached friend lists (refreshed every ~10 min by the friend-request job), so
-- the web can tell at once which accounts can gift a customer.
CREATE TABLE IF NOT EXISTS account_friends (
    game_account_id UUID NOT NULL REFERENCES game_accounts(id) ON DELETE CASCADE,
    friend_id       TEXT NOT NULL,          -- the other player's Epic id (lower-case hex)
    status          TEXT NOT NULL,          -- friend | incoming (request not accepted) | none (checked live)
    since           TIMESTAMPTZ,            -- when the friendship or request was created
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (game_account_id, friend_id)
);
CREATE INDEX IF NOT EXISTS idx_account_friends_friend ON account_friends (friend_id);

CREATE TABLE IF NOT EXISTS secrets (
    account_id    TEXT PRIMARY KEY,
    owner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id     TEXT NOT NULL,
    secret        TEXT NOT NULL
);

-- Seed the admin user. Replace the username with $ADMIN_USER and generate the
-- bcrypt hash yourself, e.g.:
--   htpasswd -bnBC 10 "" 'your-password' | tr -d ':\n' | sed 's/$2y/$2b/'
-- (a plaintext value here still works and is upgraded to bcrypt on first login).
-- INSERT INTO users (username, password) VALUES ('admin', '<bcrypt-hash>');
