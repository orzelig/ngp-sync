package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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
		code := s.status
		s.mu.Unlock()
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
	access, err = e.app.mintAccessToken(testXID, 90*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	return refresh, access
}

func sessionCleared(rec *httptest.ResponseRecorder) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName && c.MaxAge < 0 {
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
		!strings.Contains(rec.Body.String(), `<a href="/account/delete">Try again</a>`) {
		t.Errorf("failure page: %s", rec.Body)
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
	otherAccess, _ := e.app.mintAccessToken("7", time.Hour)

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
	if m := regexp.MustCompile(`(?m)^\s*-\s*"?[0-9.:]*8296[0-9:]*"?\s*(#.*)?$`).FindString(string(compose)); m != "" {
		t.Errorf("docker-compose.yml publishes 8296: %q", m)
	}
	if !strings.Contains(string(compose), "SYNC_ADMIN_URL=http://gosync:8296") {
		t.Error("identity is not pointed at gosync:8296 on the compose network")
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
