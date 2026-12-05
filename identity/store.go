package main

// Single-file JSON store, good for one user and a handful of devices.
// Swap for SQLite/Postgres if this ever grows beyond personal use.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type User struct {
	XID       string    `json:"x_id"`
	Username  string    `json:"username"`
	AvatarURL string    `json:"avatar_url,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type RefreshToken struct {
	XID       string    `json:"x_id"`
	Device    string    `json:"device,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// errAccountGone is the answer to issuing a credential for an account with no
// user record, or one whose deletion is in progress (account_delete.go).
var errAccountGone = errors.New("account deleted or being deleted")

type Store struct {
	mu   sync.Mutex
	path string
	// deleting counts the deletions in progress per X id (BeginDelete). Not
	// saved: a restart ends any request that set it.
	deleting map[string]int
	Data     struct {
		Users         map[string]User         `json:"users"`          // keyed by X user id
		RefreshTokens map[string]RefreshToken `json:"refresh_tokens"` // keyed by sha256(token) hex
		WebSignIns    map[string]WebSignIn    `json:"web_sign_ins"`   // keyed by sha256(sign-in ID) hex (ADR 0014)
	}
}

// WebSignIn is one browser signed in to id.ngp.one (ADR 0014): what the
// privacy page's Web sign-ins bullet discloses, and nothing more. No IP
// address and no User-Agent: Label is one of browserLabel's fixed strings.
type WebSignIn struct {
	XID      string    `json:"x_id"`
	LoginAt  time.Time `json:"login_at"`  // when X login finished, UTC, whole seconds; never changed
	LastUsed string    `json:"last_used"` // the UTC day it was last used, "2006-01-02"
	Label    string    `json:"label"`
}

const (
	// webSignInIdle: a sign-in unused for longer than this is gone. It equals
	// the cookie's lifetime, after which the browser has dropped the cookie.
	webSignInIdle = 400 * 24 * time.Hour
	// webSignInCap is the most web sign-ins one account keeps; one more drops
	// the least recently used.
	webSignInCap = 50
	dayLayout    = "2006-01-02"
)

func utcDay(t time.Time) string { return t.UTC().Format(dayLayout) }

// webSignInIdleAt reports whether a sign-in last used on day is idle at now:
// its last-used day is more than 400 days before now's day.
func webSignInIdleAt(day string, now time.Time) bool {
	d, err := time.Parse(dayLayout, day)
	if err != nil {
		return true
	}
	today, _ := time.Parse(dayLayout, utcDay(now))
	return today.Sub(d) > webSignInIdle
}

func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: path}
	s.Data.Users = map[string]User{}
	s.Data.RefreshTokens = map[string]RefreshToken{}
	b, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(b, &s.Data); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.Data.WebSignIns == nil { // a file from before ADR 0014, or "null"
		s.Data.WebSignIns = map[string]WebSignIn{}
	}
	return s, nil
}

// save must be called with s.mu held.
func (s *Store) save() error {
	b, err := json.MarshalIndent(&s.Data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) UpsertUser(xid, username string) error {
	return s.UpsertUserWithAvatar(xid, username, "")
}

func (s *Store) UpsertUserWithAvatar(xid, username, avatarURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.Data.Users[xid]
	if !ok {
		u = User{XID: xid, CreatedAt: time.Now().UTC()}
	}
	u.Username = username
	if avatarURL != "" {
		u.AvatarURL = avatarURL
	}
	s.Data.Users[xid] = u
	return s.save()
}

// GetUser returns the stored user for an X id, if any.
func (s *Store) GetUser(xid string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.Data.Users[xid]
	return u, ok
}

// liveLocked reports whether xid has a user record and no deletion in
// progress. The caller holds s.mu.
func (s *Store) liveLocked(xid string) bool {
	_, ok := s.Data.Users[xid]
	return ok && s.deleting[xid] == 0
}

// BeginDelete marks xid's deletion as in progress: until the matching
// EndDelete, IssueRefreshToken and IssueTime refuse it. Delete my account
// calls it before go-sync's wipe starts, so no credential minted after the
// wipe began can carry an iat later than go-sync's deletion marker.
func (s *Store) BeginDelete(xid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleting == nil {
		s.deleting = map[string]int{}
	}
	s.deleting[xid]++
}

// EndDelete ends one BeginDelete of xid, whether the deletion finished or not.
func (s *Store) EndDelete(xid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleting[xid] <= 1 {
		delete(s.deleting, xid)
	} else {
		s.deleting[xid]--
	}
}

// IssueTime is the time to put in a new access token's iat for xid, read
// under the store lock, or false when xid has no user record or is being
// deleted. Read under the same lock as BeginDelete, so any time it returns is
// before a deletion of xid began.
func (s *Store) IssueTime(xid string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.liveLocked(xid) {
		return time.Time{}, false
	}
	return time.Now(), true
}

// IssueRefreshToken returns the plaintext token; only its hash is stored. It
// refuses (errAccountGone) an X id with no user record or being deleted.
func (s *Store) IssueRefreshToken(xid, device string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.liveLocked(xid) {
		return "", errAccountGone
	}
	tok := "ngpr_" + randHex(32)
	s.Data.RefreshTokens[hashToken(tok)] = RefreshToken{
		XID:       xid,
		Device:    device,
		CreatedAt: time.Now().UTC(),
	}
	if err := s.save(); err != nil {
		return "", err
	}
	return tok, nil
}

func (s *Store) LookupRefreshToken(tok string) (xid string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt, ok := s.Data.RefreshTokens[hashToken(tok)]
	if !ok {
		return "", false
	}
	return rt.XID, true
}

// DeviceInfo describes one linked device (a refresh token) for the account UI.
// ID is the token's sha256 hash (the store's map key) — safe to show and to
// accept back as a revoke target: it is a hash, not the token itself.
type DeviceInfo struct {
	ID      string
	Device  string
	Created time.Time
}

// ListDevices returns the account's linked devices, newest first.
func (s *Store) ListDevices(xid string) []DeviceInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []DeviceInfo
	for hash, rt := range s.Data.RefreshTokens {
		if rt.XID == xid {
			out = append(out, DeviceInfo{ID: hash, Device: rt.Device, Created: rt.CreatedAt})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// RevokeDevice removes one refresh token by its hash id, but only if it belongs
// to xid. Returns true if a token was removed.
func (s *Store) RevokeDevice(xid, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt, ok := s.Data.RefreshTokens[id]
	if !ok || rt.XID != xid {
		return false, nil
	}
	delete(s.Data.RefreshTokens, id)
	return true, s.save()
}

// RevokeAllDevices removes every refresh token for xid. Returns the count removed.
func (s *Store) RevokeAllDevices(xid string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for hash, rt := range s.Data.RefreshTokens {
		if rt.XID == xid {
			delete(s.Data.RefreshTokens, hash)
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return n, s.save()
}

// DeleteAccount removes the user record of xid and every refresh token issued
// to it, in one save (Delete my account, account_delete.go). The next X login
// of the same person makes a new user with a new join date.
//
// When the save fails, memory is put back as it was and the error returned:
// the file still holds the account, so memory must too, or a later save of
// another account would write the half-deletion, and the person could not
// retry (the session would find no user record).
func (s *Store) DeleteAccount(xid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, hadUser := s.Data.Users[xid]
	tokens := map[string]RefreshToken{}
	delete(s.Data.Users, xid)
	for hash, rt := range s.Data.RefreshTokens {
		if rt.XID == xid {
			tokens[hash] = rt
			delete(s.Data.RefreshTokens, hash)
		}
	}
	signIns := s.takeWebSignInsLocked(func(_ string, w WebSignIn) bool { return w.XID == xid })
	if err := s.save(); err != nil {
		if hadUser {
			s.Data.Users[xid] = user
		}
		for hash, rt := range tokens {
			s.Data.RefreshTokens[hash] = rt
		}
		s.putWebSignInsLocked(signIns)
		return err
	}
	return nil
}

// ---- Web sign-ins (ADR 0014) ----------------------------------------------
//
// Every method that changes them puts memory back when its save fails, so the
// file and memory never disagree.

// takeWebSignInsLocked deletes and returns the web sign-ins match picks. The
// caller holds s.mu.
func (s *Store) takeWebSignInsLocked(match func(key string, w WebSignIn) bool) map[string]WebSignIn {
	taken := map[string]WebSignIn{}
	for k, w := range s.Data.WebSignIns {
		if match(k, w) {
			taken[k] = w
			delete(s.Data.WebSignIns, k)
		}
	}
	return taken
}

// putWebSignInsLocked puts taken sign-ins back. The caller holds s.mu.
func (s *Store) putWebSignInsLocked(taken map[string]WebSignIn) {
	for k, w := range taken {
		s.Data.WebSignIns[k] = w
	}
}

// CreateWebSignIn records a new web sign-in of xid and returns its ID (only
// the ID's hash is stored) and its login time. It refuses (errAccountGone) an
// xid with no user record. replaceKey, when not "", is the key of a sign-in of
// xid this one replaces (signing in again in the same browser): it is deleted
// in the same save. Past webSignInCap, the account's least recently used
// sign-ins are dropped.
func (s *Store) CreateWebSignIn(xid, label, replaceKey string) (id string, loginAt time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Data.Users[xid]; !ok {
		return "", time.Time{}, errAccountGone
	}
	now := time.Now().UTC().Truncate(time.Second)
	taken := s.takeWebSignInsLocked(func(k string, w WebSignIn) bool {
		return w.XID == xid && (k == replaceKey || webSignInIdleAt(w.LastUsed, now))
	})
	for {
		oldest, n := "", 0
		for k, w := range s.Data.WebSignIns {
			if w.XID != xid {
				continue
			}
			n++
			if o, ok := s.Data.WebSignIns[oldest]; oldest == "" || !ok || lessRecent(w, o) {
				oldest = k
			}
		}
		if n < webSignInCap {
			break
		}
		taken[oldest] = s.Data.WebSignIns[oldest]
		delete(s.Data.WebSignIns, oldest)
	}
	id = randHex(32)
	key := hashToken(id)
	s.Data.WebSignIns[key] = WebSignIn{XID: xid, LoginAt: now, LastUsed: utcDay(now), Label: label}
	if err := s.save(); err != nil {
		delete(s.Data.WebSignIns, key)
		s.putWebSignInsLocked(taken)
		return "", time.Time{}, err
	}
	return id, now, nil
}

// lessRecent orders sign-ins by last use, then login time: a before b.
func lessRecent(a, b WebSignIn) bool {
	if a.LastUsed != b.LastUsed {
		return a.LastUsed < b.LastUsed // "2006-01-02" sorts as a date
	}
	return a.LoginAt.Before(b.LoginAt)
}

// WebSignIn returns the sign-in with this key, or false when it is missing,
// idle, or its account has no user record.
func (s *Store) WebSignIn(key string) (WebSignIn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.Data.WebSignIns[key]
	if !ok || webSignInIdleAt(w.LastUsed, time.Now()) {
		return WebSignIn{}, false
	}
	if _, ok := s.Data.Users[w.XID]; !ok {
		return WebSignIn{}, false
	}
	return w, true
}

// TouchWebSignIn sets the sign-in's last-used day to today and reports whether
// it changed. It saves only on a change: at most once per sign-in per day.
func (s *Store) TouchWebSignIn(key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.Data.WebSignIns[key]
	today := utcDay(time.Now())
	if !ok || w.LastUsed == today {
		return false, nil
	}
	before := w
	w.LastUsed = today
	s.Data.WebSignIns[key] = w
	if err := s.save(); err != nil {
		s.Data.WebSignIns[key] = before
		return false, err
	}
	return true, nil
}

// WebSignInInfo is one web sign-in for the account page. Key is the ID's
// hash (the store's map key): safe to show and to accept back as a Remove
// target.
type WebSignInInfo struct {
	Key string
	WebSignIn
}

// ListWebSignIns returns xid's live web sign-ins, newest login first.
func (s *Store) ListWebSignIns(xid string) []WebSignInInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var out []WebSignInInfo
	for k, w := range s.Data.WebSignIns {
		if w.XID == xid && !webSignInIdleAt(w.LastUsed, now) {
			out = append(out, WebSignInInfo{Key: k, WebSignIn: w})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LoginAt.Equal(out[j].LoginAt) {
			return out[i].LoginAt.After(out[j].LoginAt)
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// RemoveWebSignIn removes one web sign-in by its key, but only if it belongs
// to xid, like RevokeDevice. Returns true if one was removed.
func (s *Store) RemoveWebSignIn(xid, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	taken := s.takeWebSignInsLocked(func(k string, w WebSignIn) bool { return k == key && w.XID == xid })
	if len(taken) == 0 {
		return false, nil
	}
	if err := s.save(); err != nil {
		s.putWebSignInsLocked(taken)
		return false, err
	}
	return true, nil
}

// RemoveAllWebSignIns removes every web sign-in of xid (Sign out everywhere).
// Returns the count removed.
func (s *Store) RemoveAllWebSignIns(xid string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	taken := s.takeWebSignInsLocked(func(_ string, w WebSignIn) bool { return w.XID == xid })
	if len(taken) == 0 {
		return 0, nil
	}
	if err := s.save(); err != nil {
		s.putWebSignInsLocked(taken)
		return 0, err
	}
	return len(taken), nil
}

// DropIdleWebSignIns deletes every sign-in idle at now (the janitor), saving
// only when it dropped something. Returns the count dropped.
func (s *Store) DropIdleWebSignIns(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	taken := s.takeWebSignInsLocked(func(_ string, w WebSignIn) bool { return webSignInIdleAt(w.LastUsed, now) })
	if len(taken) == 0 {
		return 0, nil
	}
	if err := s.save(); err != nil {
		s.putWebSignInsLocked(taken)
		return 0, err
	}
	return len(taken), nil
}

// errDeviceGone is the answer to a sign-in whose device (the token's dev
// claim) is not, or is no longer, one of the account's refresh tokens.
var errDeviceGone = errors.New("device removed")

// errNoUser is the answer to a ClientID that no user record has.
var errNoUser = errors.New("no user record has that client id")

// WithSignIn runs fn under the store lock, only when an access token for xid
// issued at iat (unix seconds) belongs to the account that exists now
// (currentAccount's rule) with no deletion in progress, and, when dev is not
// "", dev is one of the account's devices. Otherwise it returns errAccountGone
// or errDeviceGone without calling fn. The vault's unwrap runs its own checks
// and its get-or-create inside fn, so a delete cannot begin between the check
// and the create (BeginDelete takes this lock). fn may take the vault's lock,
// which comes after this one, and nothing else.
func (s *Store) WithSignIn(xid string, iat int64, dev string, fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.Data.Users[xid]
	if !ok || s.deleting[xid] > 0 || iat < u.CreatedAt.Unix() {
		return errAccountGone
	}
	if dev != "" {
		if rt, ok := s.Data.RefreshTokens[dev]; !ok || rt.XID != xid {
			return errDeviceGone
		}
	}
	return fn()
}

// WithClientID runs fn under the store lock with the X id whose sync ClientID
// is clientID, or returns errNoUser when no user record has it or its deletion
// is in progress. fn may take the vault's lock and nothing else.
func (s *Store) WithClientID(clientID string, fn func(xid string) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for xid := range s.Data.Users {
		if syncClientID(xid) == clientID {
			if s.deleting[xid] > 0 {
				return errNoUser
			}
			return fn(xid)
		}
	}
	return errNoUser
}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system CSPRNG failing is not recoverable
	}
	return hex.EncodeToString(b)
}
