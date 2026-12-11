package fortnite

import (
	database "KidStoreBotBE/src/db"
	"KidStoreBotBE/src/utils"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	// A full account is checked again this often (to notice friends removed by
	// hand); friend counts of the others are refreshed at the same pace.
	friendsRecheckEvery = 10 * time.Minute
)

func maxFriends() int { return utils.MaxFriends() }

// isFriendsFullError reports whether Epic refused to accept a friend request
// because the account's own friend list is full.
func isFriendsFullError(err error) bool {
	var ee *epicError
	return errors.As(err, &ee) && strings.Contains(ee.Code, "invitee_friendships_limit_exceeded")
}

func isThrottledError(err error) bool {
	var ee *epicError
	return errors.As(err, &ee) && ee.Status == http.StatusTooManyRequests
}

// summaryEntry is one player in Epic's friends summary.
type summaryEntry struct {
	AccountID string `json:"accountId"`
	Created   string `json:"created"`
}

// friendsSummary is the part of Epic's friends summary this app uses.
type friendsSummary struct {
	Friends       []summaryEntry `json:"friends"`
	Incoming      []summaryEntry `json:"incoming"`
	LimitsReached struct {
		Accepted bool `json:"accepted"`
	} `json:"limitsReached"`
}

// fetchFriendsSummary reads the account's friends and pending requests.
func fetchFriendsSummary(db *sql.DB, accountID uuid.UUID) (*friendsSummary, error) {
	hexID, err := utils.ConvertUUIDToString(accountID)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/friends/api/v1/%s/summary", epicFriendsBase, hexID), nil)
	resp, err := ExecuteOperationWithRefresh(req, db, accountID, "friendsSummary")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, parseEpicError(resp.StatusCode, body)
	}
	var s friendsSummary
	if err := json.Unmarshal(body, &s); err != nil || s.Friends == nil {
		return nil, fmt.Errorf("unexpected friends summary response")
	}
	return &s, nil
}

// friendEntries turns the summary into rows for the friend-list cache:
// accepted friends first, then the pending incoming requests.
func (s *friendsSummary) friendEntries() []database.FriendEntry {
	out := make([]database.FriendEntry, 0, len(s.Friends)+len(s.Incoming))
	add := func(list []summaryEntry, status string) {
		for _, e := range list {
			id := normalizeEpicID(e.AccountID)
			if id == "" {
				continue
			}
			entry := database.FriendEntry{FriendID: id, Status: status}
			if t, err := parseEpicTime(e.Created); err == nil {
				entry.Since = &t
			}
			out = append(out, entry)
		}
	}
	add(s.Friends, database.FriendAccepted)
	add(s.Incoming, database.FriendIncoming)
	return out
}

// normalizeEpicID writes an Epic account id the way it is stored: lower-case
// hex without dashes.
func normalizeEpicID(id string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(id), "-", ""))
}

// RefreshFriendsState reads the account's friend list from Epic and stores the
// count, the "full" flag and the list itself (used to tell which accounts can
// gift a customer). Skipped when the stored state is younger than minAge.
// Returns whether the account is full according to the stored/refreshed state.
func RefreshFriendsState(db *sql.DB, accountID uuid.UUID, minAge time.Duration) (full bool, err error) {
	states, _ := database.GetFriendsStates(db, []uuid.UUID{accountID})
	st := states[accountID]
	if st.SyncedAt != nil && time.Since(*st.SyncedAt) < minAge {
		return st.Full, nil
	}
	summary, err := fetchFriendsSummary(db, accountID)
	if err != nil {
		return st.Full, err
	}
	count := len(summary.Friends)
	full = count >= maxFriends() || summary.LimitsReached.Accepted
	if err := database.SetFriendsState(db, accountID, count, full); err != nil {
		return st.Full, err
	}
	if err := database.ReplaceFriendList(db, accountID, summary.friendEntries()); err != nil {
		fmt.Printf("Could not cache the friend list of %s: %v\n", accountID, err)
	}
	return full, nil
}

// friendsAttempts remembers when the friend count was last tried, so an account
// whose summary cannot be read is not retried on every accepting round.
var friendsAttempts sync.Map // map[uuid.UUID]time.Time

// friendsCheckDue reports whether the account's friend list should be checked
// again (never checked, or last check older than friendsRecheckEvery).
func friendsCheckDue(id uuid.UUID, st database.FriendsState) bool {
	last := time.Time{}
	if st.SyncedAt != nil {
		last = *st.SyncedAt
	}
	if v, ok := friendsAttempts.Load(id); ok {
		if t := v.(time.Time); t.After(last) {
			last = t
		}
	}
	return time.Since(last) >= friendsRecheckEvery
}
