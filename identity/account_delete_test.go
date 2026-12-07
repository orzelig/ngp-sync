package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAdminSecret = "test-admin-secret"

// standIn is go-sync's admin endpoint for identity's tests: it records each
// call, and what identity's store held at that moment.
type standIn struct {
	srv *httptest.Server

	mu     sync.Mutex
	status int
	calls  []standInCall
	during func() // run inside the wipe, before it answers
}

type standInCall struct {
	Method, Path, Auth, Body string
	Devices                  int  // the account's devices when go-sync was called
	UserPresent              bool // whether the user record was still there
}

func (e *testEnv) withSyncAdmin(status int) *standIn {
	e.t.Helper()
	s := &standIn{status: status}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, user := e.app.store.GetUser(testXID)
		s.mu.Lock()
		s.calls = append(s.calls, standInCall{
			Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Body: string(b),
			Devices: len(e.app.store.ListDevices(testXID)), UserPresent: user,
		})
		code, during := s.status, s.during
		s.mu.Unlock()
		if during != nil {
			during()
		}
		w.WriteHeader(code)
		if code == http.StatusOK {
			_, _ = io.WriteString(w, `{"account_id":"x:`+testXID+`","deleted_items":3,"deleted_at":1}`)
		}
	}))
	e.t.Cleanup(s.srv.Close)
	e.app.syncAdmin = &syncAdminClient{url: s.srv.URL, secret: testAdminSecret, http: s.srv.Client()}
	e.app.registerAccountDeleteRoutes(e.mux)
	return s
}

func (s *standIn) setStatus(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = code
}

func (s *standIn) callList() []standInCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]standInCall(nil), s.calls...)
}

func (e *testEnv) deleteAccount() *httptest.ResponseRecorder {
	return e.postForm("/account/delete", testBase, url.Values{"csrf": {e.app.csrfToken(testXID)}}, true)
}

// seedDevices links two browsers to the test account and returns a refresh
// token and a 90-day access token of it.
func (e *testEnv) seedDevices() (refresh, access string) {
	e.t.Helper()
	refresh, err := e.app.store.IssueRefreshToken(testXID, "laptop")
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.app.store.IssueRefreshToken(testXID, "desktop"); err != nil {
		e.t.Fatal(err)
	}
	access, err = e.app.mintAccessToken(testXID, "test-device", 90*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	return refresh, access
}

func sessionCleared(rec *httptest.ResponseRecorder) bool {
	for _, c := range rec.Result().Cookies() {
		if (c.Name == webSessionCookiePlain || c.Name == webSessionCookieHost) && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

// 1: the account page links to the confirmation step and does not delete;
// the confirmation page has the form, the CSRF token and says it is final.
func TestAccountDeleteConfirmationStep(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)

	page := e.accountPage()
	if !strings.Contains(page, `<a class="danger" href="/account/delete">Delete my account</a>`) {
		t.Error("account page has no Delete my account link")
	}
	if regexp.MustCompile(`<form[^>]*action="/account/delete"`).MatchString(page) {
		t.Error("account page posts to /account/delete directly")
	}

	req := httptest.NewRequest("GET", "/account/delete", nil)
	req.AddCookie(e.sessionCookie())
	rec := e.do(req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /account/delete: %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	body := rec.Body.String()
	form := regexp.MustCompile(`(?s)<form method="post" action="/account/delete">(.*?)</form>`).FindStringSubmatch(body)
	if form == nil || !strings.Contains(form[1], `name="csrf" value="`+e.app.csrfToken(testXID)+`"`) {
		t.Fatalf("no form with the CSRF token: %s", body)
	}
	for _, want := range []string{
		"Delete your NGP account?",
		"Your account record: your X id, handle, picture link and join date.",
		"Every linked device. Each one is signed out and stops syncing.",
		"All your synced data on sync.ngp.one.",
		"can&rsquo;t be undone",
		"Delete my account permanently",
		`<a href="/account">Cancel</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("confirmation page lacks %q", want)
		}
	}

	// No session: to X login, and back here.
	rec = e.do(httptest.NewRequest("GET", "/account/delete", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?next=/account/delete" {
		t.Errorf("signed out: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if safeNext("/account/delete") != "/account/delete" {
		t.Error("login would not come back to /account/delete")
	}
}

// 2, 3: the stand-in gets one call with the secret and the account id, after
// the devices are gone and while the user record is still there; then the
// account is gone, the session cleared, and the person lands on the deleted page.
func TestAccountDeleteSuccess(t *testing.T) {
	e := newTestApp(t)
	s := e.withSyncAdmin(http.StatusOK)
	e.seedDevices()

	rec := e.deleteAccount()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/deleted" {
		t.Fatalf("POST /account/delete: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if !sessionCleared(rec) {
		t.Error("session cookie not cleared")
	}
	calls := s.callList()
	if len(calls) != 1 {
		t.Fatalf("go-sync called %d times", len(calls))
	}
	c := calls[0]
	if c.Method != "POST" || c.Path != "/admin/account/delete" || c.Auth != "Bearer "+testAdminSecret {
		t.Errorf("call %+v", c)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(c.Body), &body); err != nil || len(body) != 1 || body["account_id"] != "x:"+testXID {
		t.Errorf("body %q", c.Body)
	}
	if c.Devices != 0 || !c.UserPresent {
		t.Errorf("at the wipe: %d devices, user present %v; want 0 and true", c.Devices, c.UserPresent)
	}
	if _, ok := e.app.store.GetUser(testXID); ok {
		t.Error("user record survived")
	}
	if n := e.devices(testXID); n != 0 {
		t.Errorf("%d devices survived", n)
	}

	page := e.do(httptest.NewRequest("GET", "/account/deleted", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Your account was deleted") ||
		strings.Contains(page.Body.String(), "alice") {
		t.Errorf("deleted page: %d %s", page.Code, page.Body)
	}
}

// 4: go-sync failing leaves the user record, with the devices signed out, and
// a retry against a healthy go-sync completes.
func TestAccountDeleteSyncFailure(t *testing.T) {
	e := newTestApp(t)
	s := e.withSyncAdmin(http.StatusInternalServerError)
	e.seedDevices()

	rec := e.deleteAccount()
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("go-sync 500: %d, want 502", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "We couldn&rsquo;t delete your account.") ||
		!strings.Contains(rec.Body.String(), "your account is still here") ||
		!strings.Contains(rec.Body.String(), `<a href="/account/delete">Try again</a>`) {
		t.Errorf("failure page: %s", rec.Body)
	}
	// The wipe may have deleted items before it failed: the page does not say
	// the synced data is still there.
	if strings.Contains(rec.Body.String(), "synced data") {
		t.Errorf("failure page claims the synced data is intact: %s", rec.Body)
	}
	if sessionCleared(rec) {
		t.Error("session cleared on failure")
	}
	if _, ok := e.app.store.GetUser(testXID); !ok {
		t.Fatal("user record deleted although the wipe failed")
	}
	if n := e.devices(testXID); n != 0 {
		t.Errorf("%d devices left; they are signed out first", n)
	}

	s.setStatus(http.StatusOK)
	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d", rec.Code)
	}
	if _, ok := e.app.store.GetUser(testXID); ok {
		t.Error("retry left the user record")
	}
}

func TestAccountDeleteSyncUnreachable(t *testing.T) {
	e := newTestApp(t)
	s := e.withSyncAdmin(http.StatusOK)
	s.srv.Close()
	if rec := e.deleteAccount(); rec.Code != http.StatusBadGateway {
		t.Fatalf("unreachable go-sync: %d, want 502", rec.Code)
	}
	if _, ok := e.app.store.GetUser(testXID); !ok {
		t.Fatal("user record deleted")
	}
}

// 5: not configured: 503, and nothing changes.
func TestAccountDeleteUnconfigured(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	e.app.syncAdmin = nil
	e.seedDevices()
	rec := e.deleteAccount()
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "Nothing was changed.") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if _, ok := e.app.store.GetUser(testXID); !ok {
		t.Error("user record deleted")
	}
	if n := e.devices(testXID); n != 2 {
		t.Errorf("%d devices, want 2", n)
	}
}

// 6: no session, a wrong CSRF token or a lookalike origin never reach go-sync.
func TestAccountDeleteRefusals(t *testing.T) {
	e := newTestApp(t)
	s := e.withSyncAdmin(http.StatusOK)
	e.seedDevices()
	csrf := url.Values{"csrf": {e.app.csrfToken(testXID)}}

	if rec := e.postForm("/account/delete", testBase, csrf, false); rec.Code != http.StatusFound ||
		rec.Header().Get("Location") != "/login" {
		t.Errorf("no session: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.postForm("/account/delete", testBase, url.Values{"csrf": {"wrong"}}, true); rec.Code != http.StatusForbidden {
		t.Errorf("wrong csrf: %d", rec.Code)
	}
	if rec := e.postForm("/account/delete", testBase, url.Values{}, true); rec.Code != http.StatusForbidden {
		t.Errorf("no csrf: %d", rec.Code)
	}
	if rec := e.postForm("/account/delete", testBase+".evil.com", csrf, true); rec.Code != http.StatusForbidden {
		t.Errorf("lookalike origin: %d", rec.Code)
	}
	if n := len(s.callList()); n != 0 {
		t.Errorf("go-sync called %d times", n)
	}
	if _, ok := e.app.store.GetUser(testXID); !ok || e.devices(testXID) != 2 {
		t.Error("a refused request changed the account")
	}
}

// 7, 8: afterwards the account's refresh and access tokens fail; another
// account's user, devices and tokens are untouched.
func TestAccountDeleteKillsTokensOnly(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	refresh, access := e.seedDevices()

	if err := e.app.store.UpsertUser("7", "bob"); err != nil {
		t.Fatal(err)
	}
	otherRefresh, err := e.app.store.IssueRefreshToken("7", "bob-laptop")
	if err != nil {
		t.Fatal(err)
	}
	otherAccess, _ := e.app.mintAccessToken("7", "test-device", time.Hour)

	if rec := e.getBearer("/me", access); rec.Code != 200 {
		t.Fatalf("before: /me %d", rec.Code)
	}
	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}

	if rec := e.postJSON("/token", map[string]string{"refresh_token": refresh}); rec.Code != http.StatusUnauthorized {
		t.Errorf("POST /token with the deleted account's refresh token: %d", rec.Code)
	}
	for _, p := range []string{"/me", "/verify"} {
		if rec := e.getBearer(p, access); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s with the deleted account's access token: %d", p, rec.Code)
		}
	}

	if _, ok := e.app.store.GetUser("7"); !ok {
		t.Error("other user deleted")
	}
	if n := e.devices("7"); n != 1 {
		t.Errorf("other account has %d devices", n)
	}
	if rec := e.postJSON("/token", map[string]string{"refresh_token": otherRefresh}); rec.Code != 200 {
		t.Errorf("other account's refresh token: %d", rec.Code)
	}
	for _, p := range []string{"/me", "/verify"} {
		if rec := e.getBearer(p, otherAccess); rec.Code != 200 {
			t.Errorf("other account's %s: %d", p, rec.Code)
		}
	}
}

// 9: a pending phone request, a confirmed one nobody collected, and a live
// link code are all gone after the delete.
func TestAccountDeleteDropsCodesAndPending(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	pending := e.redeemPending(e.mintedCode(), testPhone)
	confirmed := e.redeemPending(e.mintedCode(), "Other phone")
	e.confirm(hashToken(confirmed))
	e.app.mintLinkCode(testXID)
	e.mintedCode()
	if len(e.codes()) == 0 {
		t.Fatal("no live codes before the delete")
	}

	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	if codes := e.codes(); len(codes) != 0 {
		t.Errorf("link codes left: %v", codes)
	}
	assertPollStatus(t, e.poll(pending), http.StatusForbidden, "cancelled")
	assertPollStatus(t, e.poll(confirmed), http.StatusForbidden, "cancelled")
	if n := e.devices(testXID); n != 0 {
		t.Errorf("%d devices left", n)
	}
}

// 10: the old session cookie no longer acts for the account.
func TestAccountDeleteOldSessionRefused(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	rec := e.addPhone() // the same cookie, as another signed-in browser holds it
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" || !sessionCleared(rec) {
		t.Errorf("Add a phone after delete: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if codes := e.codes(); len(codes) != 0 {
		t.Errorf("a code was minted for a deleted account: %v", codes)
	}
	req := httptest.NewRequest("GET", "/account/delete", nil)
	req.AddCookie(e.sessionCookie())
	if rec := e.do(req); rec.Code != http.StatusFound {
		t.Errorf("confirmation page for a deleted account: %d", rec.Code)
	}
}

// 11: signing in again makes a new, empty account.
func TestAccountDeleteThenSignInAgain(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	e.seedDevices()
	u, _ := e.app.store.GetUser(testXID)
	u.CreatedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e.app.store.Data.Users[testXID] = u

	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	if err := e.app.store.UpsertUserWithAvatar(testXID, "alice", ""); err != nil {
		t.Fatal(err)
	}
	u, ok := e.app.store.GetUser(testXID)
	if !ok || !u.CreatedAt.After(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) || u.AvatarURL != "" {
		t.Errorf("signed in again: %+v", u)
	}
	if n := e.devices(testXID); n != 0 {
		t.Errorf("new account has %d devices", n)
	}
}

// 12: go-sync's admin port is never published and never proxied.
func TestSyncAdminPortNotPublic(t *testing.T) {
	compose, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range composePublishes(string(compose), 8296) {
		t.Errorf("docker-compose.yml publishes 8296: %q", m)
	}
	if !strings.Contains(string(compose), "SYNC_ADMIN_URL=http://gosync-backend:8296") {
		t.Error("identity is not pointed at gosync-backend:8296 on the backend network")
	}
	caddy, err := os.ReadFile("../caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(caddy), "8296") {
		t.Error("the Caddyfile names 8296")
	}
}

// 13: the deletion pages claim nothing about encryption.
func TestAccountDeletePagesClaimNoEncryption(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	var pages []string
	for _, tmpl := range []interface {
		Execute(io.Writer, any) error
	}{accountDeleteTmpl, accountDeletedTmpl, accountDeleteFailedTmpl, accountDeleteUnavailableTmpl} {
		var b strings.Builder
		if err := tmpl.Execute(&b, map[string]string{"CSRF": "x"}); err != nil {
			t.Fatal(err)
		}
		pages = append(pages, b.String())
	}
	for i, p := range pages {
		for _, bad := range []string{"end-to-end", "passphrase", "at rest", "encrypt"} {
			if strings.Contains(strings.ToLower(p), bad) {
				t.Errorf("page %d says %q", i, bad)
			}
		}
	}
}

// The client gives up before go-sync's 30-second write timeout.
func TestSyncAdminClientConfig(t *testing.T) {
	t.Setenv("SYNC_ADMIN_URL", "http://gosync:8296/")
	t.Setenv("SYNC_ADMIN_SECRET", "s")
	c := newSyncAdminFromEnv()
	if c == nil || c.url != "http://gosync:8296" || c.http.Timeout != 25*time.Second {
		t.Fatalf("client %+v", c)
	}
	t.Setenv("SYNC_ADMIN_SECRET", "")
	if newSyncAdminFromEnv() != nil {
		t.Error("client built without a secret")
	}
}

// oldAccessToken is an access token of testXID issued 10 seconds ago and
// valid for 90 days, as a browser linked before the delete holds one.
func (e *testEnv) oldAccessToken() string {
	e.t.Helper()
	iat := time.Now().Add(-10 * time.Second)
	tok, err := MintJWT(e.app.cfg.JWTSecret, Claims{
		Iss: testBase, Sub: "x:" + testXID, Aud: jwtAudience,
		Iat: iat.Unix(), Exp: iat.Add(90 * 24 * time.Hour).Unix(),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// Signing up again does not bring the deleted account's sign-ins back: a
// session cookie and an access token issued before the new account's
// CreatedAt are refused everywhere a session or a bearer token is read, and
// ones issued to the new account work.
func TestAccountDeleteSignUpAgainRefusesOldSignIns(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	oldCookie := e.sessionCookieAt(time.Now().Add(-10 * time.Second)) // another browser's
	oldToken := e.oldAccessToken()

	get := func(path string, c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if c != nil {
			req.AddCookie(c)
		}
		return e.do(req)
	}
	// Before the delete, both work.
	if rec := get("/account", oldCookie); rec.Code != 200 {
		t.Fatalf("before: GET /account with the old cookie: %d", rec.Code)
	}
	if rec := e.getBearer("/me", oldToken); rec.Code != 200 {
		t.Fatalf("before: /me with the old token: %d", rec.Code)
	}

	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	// The same person signs in with X again: a new user record.
	if err := e.app.store.UpsertUserWithAvatar(testXID, "alice", ""); err != nil {
		t.Fatal(err)
	}

	// The old cookie: every page and POST that reads a session refuses it.
	for _, p := range []string{"/account", "/account/delete", "/account/phone"} {
		rec := get(p, oldCookie)
		if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
			t.Errorf("GET %s with the old cookie: %d %q", p, rec.Code, rec.Header().Get("Location"))
		}
	}
	if !sessionCleared(get("/account", oldCookie)) {
		t.Error("GET /account did not clear the old cookie")
	}
	for _, p := range []string{"/account/phone", "/account/revoke-all", "/account/logout", "/account/delete"} {
		req := httptest.NewRequest("POST", p, strings.NewReader(url.Values{"csrf": {e.app.csrfToken(testXID)}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", testBase)
		req.AddCookie(oldCookie)
		rec := e.do(req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" || !sessionCleared(rec) {
			t.Errorf("POST %s with the old cookie: %d %q", p, rec.Code, rec.Header().Get("Location"))
		}
	}
	oldReq := httptest.NewRequest("GET", "/", nil)
	oldReq.AddCookie(oldCookie)
	if !e.app.sessionLoginAt(oldReq).IsZero() {
		t.Error("sessionLoginAt counts the old cookie")
	}
	if codes := e.codes(); len(codes) != 0 {
		t.Errorf("the old cookie minted a code: %v", codes)
	}

	// The old access token: /me and /verify refuse it.
	for _, p := range []string{"/me", "/verify"} {
		if rec := e.getBearer(p, oldToken); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s with the old token: %d", p, rec.Code)
		}
	}

	// The new account's own cookie and token work.
	if rec := get("/account", e.sessionCookie()); rec.Code != 200 {
		t.Errorf("GET /account with the new cookie: %d", rec.Code)
	}
	newToken, err := e.app.mintAccessToken(testXID, "test-device", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/me", "/verify"} {
		if rec := e.getBearer(p, newToken); rec.Code != 200 {
			t.Errorf("%s with the new token: %d", p, rec.Code)
		}
	}
}

// The check is in whole seconds: a credential issued in the same second as
// the account was created is the account's; one a second earlier is not.
func TestCurrentAccountWholeSeconds(t *testing.T) {
	e := newTestApp(t)
	created := time.Date(2026, 12, 3, 7, 0, 0, 900_000_000, time.UTC)
	u, _ := e.app.store.GetUser(testXID)
	u.CreatedAt = created
	e.app.store.Data.Users[testXID] = u
	if !e.app.currentAccount(testXID, created.Unix()) {
		t.Error("same second refused")
	}
	if e.app.currentAccount(testXID, created.Unix()-1) {
		t.Error("a second earlier accepted")
	}
	if e.app.currentAccount("nobody", created.Unix()) {
		t.Error("an X id with no user record accepted")
	}
}

// A failed save of the deletion leaves memory as the file has it: the user
// and devices are still there, and the same POST can finish.
func TestAccountDeleteSaveFailureKeepsTheAccount(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	e.seedDevices()
	path := e.app.store.path
	broken := filepath.Join(t.TempDir(), "missing", "identity.json")

	e.app.store.path = broken
	if err := e.app.store.DeleteAccount(testXID); err == nil {
		t.Fatal("DeleteAccount saved to a missing directory")
	}
	if _, ok := e.app.store.GetUser(testXID); !ok {
		t.Error("user gone from memory after a failed save")
	}
	if n := e.devices(testXID); n != 2 {
		t.Errorf("%d devices after a failed save, want 2", n)
	}

	// Through the handler: the devices are revoked with the store working,
	// then the record's save fails.
	e.app.store.path = path
	if _, err := e.app.store.RevokeAllDevices(testXID); err != nil {
		t.Fatal(err)
	}
	e.app.store.path = broken
	rec := e.deleteAccount()
	if rec.Code != http.StatusInternalServerError || sessionCleared(rec) {
		t.Fatalf("failed save: %d, session cleared %v", rec.Code, sessionCleared(rec))
	}
	if _, ok := e.app.store.GetUser(testXID); !ok {
		t.Fatal("user gone after a failed save")
	}
	e.app.store.path = path
	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.app.store.GetUser(testXID); ok {
		t.Error("retry left the user record")
	}
}

// Deleting the account deletes every web sign-in of it, in the one save, and
// a failed save keeps them all (ADR 0014).
func TestAccountDeleteRemovesWebSignIns(t *testing.T) {
	e := newTestApp(t)
	e.withSyncAdmin(http.StatusOK)
	c, _ := e.signInAs(testXID, time.Now(), time.Now())
	e.signInAs(testXID, time.Now().Add(-time.Hour), time.Now())
	_, otherKey := e.signInAs("other", time.Now(), time.Now())
	path := e.app.store.path

	e.app.store.path = filepath.Join(t.TempDir(), "missing", "identity.json")
	if err := e.app.store.DeleteAccount(testXID); err == nil {
		t.Fatal("DeleteAccount saved to a missing directory")
	}
	if n := len(e.app.store.ListWebSignIns(testXID)); n != 2 {
		t.Errorf("%d web sign-ins after a failed save, want 2", n)
	}

	e.app.store.path = path
	if rec := e.postAs("/account/delete", c, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	for key, rec := range e.fileSignIns() {
		if rec["x_id"] == testXID {
			t.Errorf("web sign-in %s of the deleted account is still in the file", key)
		}
	}
	if _, ok := e.fileSignIns()[otherKey]; !ok {
		t.Error("another account's web sign-in was deleted")
	}
	if rec := e.get("/account", c); !redirectsToLogin(rec) {
		t.Errorf("the deleted account's cookie: %d", rec.Code)
	}
}

// A browser link code redeemed while go-sync is wiping gets no token: no
// refresh token is stored and no access token minted, so none can carry an
// iat after go-sync's deletion marker. After a failed wipe, tokens are issued
// again.
func TestAccountDeleteNoTokenDuringWipe(t *testing.T) {
	e := newTestApp(t)
	s := e.withSyncAdmin(http.StatusOK)
	e.seedDevices()

	var during []int
	s.during = func() {
		// A browser link code taken before the delete dropped the codes.
		code := e.app.mintLinkCode(testXID)
		rec := e.postJSON("/device/link", map[string]any{"code": code, "device": "late browser", "ttl_days": 90})
		during = append(during, rec.Code)
		if _, err := e.app.store.IssueRefreshToken(testXID, "late"); !errors.Is(err, errAccountGone) {
			t.Errorf("IssueRefreshToken during the wipe: %v", err)
		}
		if tok, err := e.app.mintAccessToken(testXID, "test-device", time.Hour); !errors.Is(err, errAccountGone) {
			t.Errorf("mintAccessToken during the wipe: %q %v", tok, err)
		}
	}
	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	if len(during) != 1 || during[0] != http.StatusUnauthorized {
		t.Errorf("POST /device/link during the wipe: %v, want [401]", during)
	}
	if n := e.devices(testXID); n != 0 {
		t.Errorf("%d devices after the delete", n)
	}
	// After the delete, no user record: still nothing is issued.
	if _, err := e.app.store.IssueRefreshToken(testXID, "after"); !errors.Is(err, errAccountGone) {
		t.Errorf("IssueRefreshToken after the delete: %v", err)
	}

	// A failed wipe ends the refusal: the account stays and can link again.
	e2 := newTestApp(t)
	s2 := e2.withSyncAdmin(http.StatusInternalServerError)
	s2.during = func() {
		if _, err := e2.app.store.IssueRefreshToken(testXID, "late"); !errors.Is(err, errAccountGone) {
			t.Errorf("IssueRefreshToken during a failing wipe: %v", err)
		}
	}
	if rec := e2.deleteAccount(); rec.Code != http.StatusBadGateway {
		t.Fatalf("failing wipe: %d", rec.Code)
	}
	rec := e2.postJSON("/device/link", map[string]any{"code": e2.app.mintLinkCode(testXID), "device": "browser"})
	if rec.Code != 200 {
		t.Errorf("link after a failed wipe: %d %s", rec.Code, rec.Body)
	}
}

// ---- The vault's step (ADR 0010): the data key is destroyed after the wipe
// and before the record.

// unwrapKey is the test account's data key through /vault/unwrap, with a new
// device's token.
func (e *vaultEnv) unwrapKey() []byte {
	e.t.Helper()
	_, tok := e.device(time.Hour)
	_, k := decodeUnwrap(e.t, e.unwrap(tok))
	return k
}

// After a delete the entry and its wrapped key are gone from vault.json, and
// a new sign-in of the same person gets a different key.
func TestAccountDeleteDestroysTheDataKey(t *testing.T) {
	e := newVaultEnv(t)
	s := e.withSyncAdmin(http.StatusOK)
	cid := syncClientID(testXID)
	first := e.unwrapKey()
	wrapped := readVaultFile(t, e.path).Keys[cid].Wrapped
	var atWipe bool
	s.during = func() { atWipe, _ = e.v.hasEntry(cid) }

	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if !atWipe {
		t.Error("the entry was gone before go-sync wiped")
	}
	file := string(e.fileBytes())
	if strings.Contains(file, cid) || strings.Contains(file, wrapped) {
		t.Error("vault.json still holds the account's entry")
	}

	// The same person signs in with X again: a new account, a new key.
	if err := e.app.store.UpsertUser(testXID, "alice"); err != nil {
		t.Fatal(err)
	}
	if again := e.unwrapKey(); bytes.Equal(again, first) {
		t.Error("the new account got the deleted account's key")
	}
}

// A failed wipe leaves the entry.
func TestAccountDeleteFailedWipeKeepsTheDataKey(t *testing.T) {
	e := newVaultEnv(t)
	e.withSyncAdmin(http.StatusInternalServerError)
	first := e.unwrapKey()
	if rec := e.deleteAccount(); rec.Code != http.StatusBadGateway {
		t.Fatalf("delete: %d", rec.Code)
	}
	if !bytes.Equal(e.unwrapKey(), first) {
		t.Error("the key changed after a failed wipe")
	}
}

// A failed destroy answers 500 and keeps the record and the session; with the
// fault gone, the same POST completes.
func TestAccountDeleteFailedDestroy(t *testing.T) {
	e := newVaultEnv(t)
	s := e.withSyncAdmin(http.StatusOK)
	e.unwrapKey()
	e.v.path = filepath.Join(t.TempDir(), "missing", vaultFileName)
	rec := e.deleteAccount()
	if rec.Code != http.StatusInternalServerError || sessionCleared(rec) {
		t.Fatalf("failed destroy: %d, session cleared %v", rec.Code, sessionCleared(rec))
	}
	if _, ok := e.app.store.GetUser(testXID); !ok {
		t.Fatal("the record is gone after a failed destroy")
	}
	if has, _ := e.v.hasEntry(syncClientID(testXID)); !has {
		t.Fatal("the entry left memory after a failed destroy")
	}
	e.v.path = e.path
	rec = e.deleteAccount()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/deleted" {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(string(e.fileBytes()), syncClientID(testXID)) {
		t.Error("the entry survived the retry")
	}
	if n := len(s.callList()); n != 2 {
		t.Errorf("go-sync called %d times, want 2", n)
	}
}

// Where the vault's step meets web sign-ins (ADR 0014): a failed destroy keeps
// the account's web sign-ins with its record, so the same browser can retry;
// the retry then removes the entry and the web sign-ins together.
func TestAccountDeleteFailedDestroyKeepsWebSignIns(t *testing.T) {
	e := newVaultEnv(t)
	e.withSyncAdmin(http.StatusOK)
	c, key := e.signInAs(testXID, time.Now(), time.Now())
	e.unwrapKey()

	e.v.path = filepath.Join(t.TempDir(), "missing", vaultFileName)
	if rec := e.postAs("/account/delete", c, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed destroy: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.fileSignIns()[key]; !ok {
		t.Fatal("the web sign-in left the file after a failed destroy")
	}
	if rec := e.get("/account", c); rec.Code != http.StatusOK {
		t.Fatalf("the web sign-in no longer works after a failed destroy: %d", rec.Code)
	}

	e.v.path = e.path
	if rec := e.postAs("/account/delete", c, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.fileSignIns()[key]; ok {
		t.Error("the web sign-in survived the retry")
	}
	if strings.Contains(string(e.fileBytes()), syncClientID(testXID)) {
		t.Error("the entry survived the retry")
	}
	if rec := e.get("/account", c); !redirectsToLogin(rec) {
		t.Errorf("the deleted account's cookie: %d", rec.Code)
	}
}

// With the vault off (no master key), the delete still destroys the entry.
func TestAccountDeleteDestroysWithTheVaultOff(t *testing.T) {
	e := newVaultEnv(t)
	e.withSyncAdmin(http.StatusOK)
	e.unwrapKey()
	off := openVault(vaultConfig{Path: e.path})
	if off.Ready() {
		t.Fatal("ready with no key")
	}
	e.app.vault = off
	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	f := readVaultFile(t, e.path)
	if _, ok := f.Keys[syncClientID(testXID)]; ok {
		t.Error("the off vault kept the entry")
	}
	if f.Cutover.IsZero() {
		t.Error("the destroy lost cutover")
	}

	// An App with no vault opened destroys in the file beside its store.
	e2 := newVaultEnv(t)
	e2.withSyncAdmin(http.StatusOK)
	e2.unwrapKey()
	e2.app.vault = nil
	if rec := e2.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	if strings.Contains(string(e2.fileBytes()), syncClientID(testXID)) {
		t.Error("the entry survived")
	}

	// A vault.json that does not parse stops the delete before the record.
	e3 := newVaultEnv(t)
	e3.withSyncAdmin(http.StatusOK)
	if err := os.WriteFile(e3.path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	e3.app.vault = offVault(e3.path)
	if rec := e3.deleteAccount(); rec.Code != http.StatusInternalServerError {
		t.Fatalf("delete over a broken vault.json: %d", rec.Code)
	}
	if _, ok := e3.app.store.GetUser(testXID); !ok {
		t.Error("the record is gone")
	}
}
