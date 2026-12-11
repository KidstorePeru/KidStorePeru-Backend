# KidStorePeru — Backend

Go + Gin API that powers the KidStorePeru Fortnite gifting dashboard. It manages
users, connected Fortnite (Epic) accounts, gift sending with a 24h per-account
cooldown, pavos (V-Bucks) tracking and transaction history.

## Stack

- Go 1.26, [Gin](https://github.com/gin-gonic/gin)
- PostgreSQL (`lib/pq`)
- JWT auth (`golang-jwt/jwt/v5`), bcrypt password hashing
- Epic Games OAuth (device-code + device-auth grants)

## Running locally

```bash
cp .env.example .env      # then fill in the values
go run .
```

The server listens on `$PORT` (default `8080`).

Database schema: [`db/schema.sql`](db/schema.sql).

## Configuration

All configuration comes from the environment (or `.env` locally). See
[`.env.example`](.env.example) for the full list. Required:

`DB_HOST` `DB_PORT` `DB_USER` `DB_PASSWORD` `DB_NAME` `SECRET_KEY`
`EPIC_CLIENT` `EPIC_SECRET`

### Real pavos and gift history

When an account is linked, and then every `PAVOS_SYNC_MINUTES` (default 10, `0`
disables it), the backend reads the account's `common_core` profile from Epic:

- **Pavos**: sum of the spendable `Currency:MtxPurchased` / `MtxPurchaseBonus`
  balances (platform-locked and Save-the-World V-Bucks are excluded). The value
  replaces whatever is stored, including manual edits, so the number shown is
  always what Epic reports; the manual +/- tools still exist for when Epic
  cannot be reached.
- **Gifts sent** (`GIFT_HISTORY_SYNC`): gifts an account sent from inside the
  game are added to the 24h cooldown with their real time. Only ever adds
  information: web gifts are matched (±30 min) and never duplicated, and an
  implausible history (>10 gifts / 24h) is ignored.

After every gift the account is re-read from Epic (6 s and 60 s later), and an
account is also read right before a gift is sent, so gifts sent from inside the
game are already counted. Epic calls are spaced out and use one shared,
per-account serialized token refresh. A failed or malformed Epic response never
overwrites stored data. `POST /refreshpavos` answers from the stored values if
the account was read less than 10 s ago, so several open tabs cannot flood Epic.

### Friends

Linked accounts accept pending friend requests automatically. An account whose
friend list is full (`MAX_FRIENDS`, default 1000, or Epic's
`invitee_friendships_limit_exceeded`) is skipped, and re-checked every 10
minutes so it resumes by itself once friends are removed by hand. Epic
throttling (429) stops the batch for that round without marking the account as
full. The friend count is part of the account list (`friendsCount`,
`friendsMax`, `friendsFull`).

The friend lists themselves (accepted friends and pending requests) are cached
in `account_friends` from the same read, so `POST /friendcheck` answers at once
which accounts can gift a customer:

- `giftable` (friends for 48 h), `waiting` (with `giftableAt`), `pending` (the
  customer's request was not accepted, usually a full account), `none`, or
  `unknown`; plus each account's free gift slots and pavos.
- Accounts whose cached answer is missing or older than 30 min are checked with
  Epic on the spot; `live: true` checks every account.

### Gifts from any account

`POST /sendGift` with `auto: true` (and no `account_id`) picks the sender among
the caller's accounts that can gift the receiver right now: friends for 48 h, a
free slot and enough pavos, still connected. `prefer_account_id` keeps the items
of one order on the same sender when possible. If the chosen account, once read
from Epic, has no slot or not enough pavos (or Epic says so), the next one is
tried (at most 3). The response says which account sent it; `409` with
`no_account` explains why none could.

### Scheduled gifts

`POST /scheduled` stores an order (`receiver_id`, `receiver_username`, optional
`account_id`, `items[]` with `gift_id`, `gift_name`, `gift_price`,
`price_cents`, `expires_at`) that the server sends by itself (job
`scheduled-gifts`, every 30 s) as soon as one of the user's accounts can: right
away if one already can, otherwise when the 48 h of friendship are over or a
gift slot frees up (re-checked at least every 6 h, every 15 min when nothing is
known to change). Epic refusals are retried 3 times; a price change or an item
that left the shop (`expires_at`) gives up at once. A gift that was being sent
when the server stopped is marked failed for a person to check (never resent
blindly). `GET /scheduled` lists them, `GET /scheduled/summary?since=` gives the
counts and what finished since (the web's notices), `POST /scheduled/cancel` and
`/scheduled/retry` take `{ids}`. Users see their own orders; admins see all.

### Sales records, customers and reports

Every gift records the web user who sent it (`sent_by_user_id`,
`sent_by_name`) and the customer's price in céntimos (`price_cents`, sent by the
web; older sales are valued at the current rate). Giving back a gift slot no
longer deletes the gift: it is flagged `slot_freed` and stays in the history
and the reports (manual adjustments are still deleted).

- `GET /customers`: every customer with what they bought (pavos, céntimos),
  first/last purchase, orders still scheduled and whether there is a note.
- `GET /customers/:id`: one customer (Epic id): totals, names used, every gift
  received (also those sent from the game), scheduled orders, the note, and
  which accounts they have added (from the cached friend lists; no Epic call).
- `PUT /customers/:id/note`: the shop's note about the customer (`{note}`).
- `GET /reports/sales`: totals, per day/week/month (days of `tz`, default
  America/Lima), per web user, per account, top customers and items; `rows=1`
  adds every sale (spreadsheet export). Filters: `from`, `to`, `group`,
  `rate`, `worker` (user id or `none`), `account`.

Admins see every account; a user sees the sales of their own accounts.

### Account credentials

Linking creates permanent Epic *device-auth* credentials (stored in `secrets`),
which survive the account signing in to the game. An account without them
depends on a refresh token that Epic can revoke at any time; the account list
reports this as `deviceAuth: false` and the dashboard flags it. If Epic rejects
the stored credentials for good the account is **kept** and reported as
needing to be linked again (`needs_relink`); it is never deleted automatically.
The flag is stored as soon as any request or background job hits the rejection
(`needsRelink`, `authError`, `authErrorAt` in the account list), so the web warns
without the operator having to try the account; it clears when Epic accepts the
account again or it is linked again. Background jobs leave a rejected account
alone for 30 minutes at a time. Errors of the app's own credentials
(`EPIC_CLIENT`/`EPIC_SECRET`) never flag the accounts.

## Tests

`go test ./...` runs unit tests plus integration tests against a throw-away
PostgreSQL (downloaded and started automatically by `src/testutil`) and a fake
Epic server. Set `SKIP_PG_TESTS=1` to run only the unit tests.

## Layout

```
main.go                 server bootstrap, routing, CORS, graceful shutdown
src/types/              config + DTO structs
src/utils/              config loading, JWT, password hashing, auth middleware
src/db/                 all SQL
src/page/               auth + user/account/transaction handlers
src/fortnite/           Epic OAuth, gifting, pavos, friends, per-account locks
pavos_updater/          standalone CLI to refresh pavos for every account
```

## Deployment

Deployed on Railway, built with Railpack (auto-detects the Go version from
`go.mod`). Set the environment variables listed above in the service settings.
For the database, prefer the private network host (`postgres.railway.internal`,
port `5432`) over the public proxy.

## API

All routes except `GET /` and `POST /loginform` require
`Authorization: Bearer <jwt>`. Admin-only routes additionally require a token
with the `admin` claim (issued when logging in as `ADMIN_USER`).

| Method | Path | Notes |
|---|---|---|
| POST | `/loginform` | returns `{ token }` |
| GET | `/fortniteaccountsofuser` | caller's connected accounts |
| POST | `/connectfaccount` / `/finishconnectfaccount` | Epic device-code flow |
| POST | `/disconnectfortniteaccount` | owner/admin only |
| POST | `/sendGift` | owner/admin only, 5 gifts / 24h / account; `auto: true` picks the account |
| POST | `/searchfortnitefriend` | owner/admin only |
| POST | `/friendcheck` | which of the caller's accounts can gift a customer (see above) |
| POST | `/refreshpavos` / `/updatepavos` / `/giftslotstatus` / `/updateremaininggifts` | owner/admin only |
| GET | `/transactions` | caller's transactions |
| POST/GET | `/scheduled`, GET `/scheduled/summary`, POST `/scheduled/cancel` `/scheduled/retry` | scheduled gifts (see above) |
| GET | `/customers`, `/customers/:id`, PUT `/customers/:id/note` | customer directory and profiles |
| GET | `/reports/sales` | sales report (see above) |
| POST | `/sendfriendrequest` | **admin only** (fans out over all accounts) |
| POST | `/addnewuser` `/removeusers` `/updateuser`, GET `/getalluser` `/allfortniteaccounts` `/alltransactions` | **admin only** |
