package main

// Web sign-ins (ngp-sync#25, ADR 0014): server records with a host-only cookie
// that renews. The numbers are the design's acceptance checks.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	chromeMacUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	enrollXID   = "alicex" // an X id that cannot appear by chance in hex or base64url of hex
	day         = 24 * time.Hour
	maxAge400   = 400 * 24 * 60 * 60
)

// setCookies is the response's Set-Cookie lines, and fails the test if any
// name appears twice (check 16).
func setCookies(t *testing.T, rec *httptest.ResponseRecorder) []*http.Cookie {
	t.Helper()
	seen := map[string]bool{}
	var out []*http.Cookie
	for _, line := range rec.Header().Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatalf("bad Set-Cookie %q: %v", line, err)
		}
		if seen[c.Name] {
			t.Fatalf("two Set-Cookie lines for %s: %v", c.Name, rec.Header().Values("Set-Cookie"))
		}
		seen[c.Name] = true
		out = append(out, c)
	}
	return out
}

func hmacB64(key []byte, s string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// newEnrollApp is newTestApp with /dev/enroll, which logs in the way the X
// callback does (setSession).
func newEnrollApp(t *testing.T) *testEnv {
	e := newTestApp(t)
	e.mux.HandleFunc("GET /dev/enroll", e.app.handleDevEnroll)
	return e
}

// enrollOnce signs enrollXID in through /dev/enroll with this User-Agent,
// carrying c when it is not nil.
func (e *testEnv) enrollOnce(ua string, c *http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/dev/enroll?x_id="+enrollXID, nil)
	req.Header.Set("User-Agent", ua)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if c != nil {
		req.AddCookie(c)
	}
	return e.do(req)
}

func (e *testEnv) get(path string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if c != nil {
		req.AddCookie(c)
	}
	return e.do(req)
}

// postAs sends a same-origin form POST with c and the test user's CSRF token.
func (e *testEnv) postAs(path string, c *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	if form == nil {
		form = url.Values{}
	}
	if _, ok := form["csrf"]; !ok {
		form.Set("csrf", e.app.csrfToken(testXID))
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.app.cfg.BaseURL)
	if c != nil {
		req.AddCookie(c)
	}
	return e.do(req)
}

func (e *testEnv) record(key string) (WebSignIn, bool) {
	s := e.app.store
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.Data.WebSignIns[key]
	return w, ok
}

func (e *testEnv) fileSignIns() map[string]map[string]any {
	e.t.Helper()
	b, err := os.ReadFile(e.app.store.path)
	if err != nil {
		e.t.Fatal(err)
	}
	var f struct {
		WebSignIns map[string]map[string]any `json:"web_sign_ins"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		e.t.Fatal(err)
	}
	return f.WebSignIns
}

func cleared(cs []*http.Cookie, name string) bool {
	for _, c := range cs {
		if c.Name == name && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

func redirectsToLogin(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusFound && strings.HasPrefix(rec.Header().Get("Location"), "/login")
}

// 1: the cookie's attributes, under https and on a plain-http stack.
func TestWebSignInCookieAttributes(t *testing.T) {
	e := newEnrollApp(t)
	e.app.cfg.BaseURL = "https://id.ngp.one"
	rec := e.enrollOnce(chromeMacUA, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("enroll: %d", rec.Code)
	}
	lines := rec.Header().Values("Set-Cookie")
	if len(lines) != 1 {
		t.Fatalf("Set-Cookie lines: %v, want one", lines)
	}
	c := setCookies(t, rec)[0]
	if c.Name != "__Host-ngp_session" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
		c.Path != "/" || c.Domain != "" || c.MaxAge != maxAge400 {
		t.Errorf("cookie: %q", lines[0])
	}
	if strings.Contains(strings.ToLower(lines[0]), "domain=") {
		t.Errorf("cookie has a Domain: %q", lines[0])
	}

	e2 := newEnrollApp(t)
	rec = e2.enrollOnce(chromeMacUA, nil, nil)
	cs := setCookies(t, rec)
	if len(cs) != 1 || cs[0].Name != "ngp_session" || cs[0].Secure || cs[0].MaxAge != maxAge400 {
		t.Errorf("plain-http cookie: %v", rec.Header().Values("Set-Cookie"))
	}
}

// 2 and 3: the cookie carries the sign-in ID and login time only; the file
// holds the ID's hash and a record of four fields, with no User-Agent or IP.
func TestWebSignInContents(t *testing.T) {
	e := newEnrollApp(t)
	rec := e.enrollOnce(chromeMacUA, nil, map[string]string{"X-Forwarded-For": "203.0.113.9"})
	c := setCookies(t, rec)[0]
	b64, _, _ := strings.Cut(c.Value, ".")
	msg, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`^([0-9a-f]{64})\|(\d+)$`).FindStringSubmatch(string(msg))
	if m == nil {
		t.Fatalf("cookie message %q", msg)
	}
	if strings.Contains(c.Value, enrollXID) || strings.Contains(string(msg), enrollXID) {
		t.Error("the X id is in the cookie")
	}
	raw, _ := os.ReadFile(e.app.store.path)
	file := string(raw)
	if strings.Contains(file, m[1]) || !strings.Contains(file, hashToken(m[1])) {
		t.Error("identity.json must hold the hash of the sign-in ID and not the ID")
	}
	if strings.Contains(file, chromeMacUA) || strings.Contains(file, "203.0.113.9") ||
		strings.Contains(file, "AppleWebKit") {
		t.Error("identity.json holds the User-Agent or the address")
	}
	recs := e.fileSignIns()
	r, ok := recs[hashToken(m[1])]
	if !ok || len(recs) != 1 {
		t.Fatalf("records: %v", recs)
	}
	if len(r) != 4 || r["x_id"] != enrollXID || r["label"] != "Chrome on macOS" || r["login_at"] == nil {
		t.Errorf("record: %v", r)
	}
	if lu, _ := r["last_used"].(string); !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(lu) {
		t.Errorf("last_used %q", lu)
	}
	at, _ := strconv.ParseInt(m[2], 10, 64)
	if w, _ := e.record(hashToken(m[1])); w.LoginAt.Unix() != at {
		t.Errorf("cookie login time %d, record %v", at, w.LoginAt)
	}
}

// 4: the label is one of a fixed set, whatever the User-Agent.
func TestBrowserLabel(t *testing.T) {
	cases := map[string]string{
		chromeMacUA: "Chrome on macOS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0":           "Edge on Windows",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15":                   "Safari on macOS",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1": "Safari on iOS",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1":  "Chrome on iOS",
		"Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0":                                                                  "Firefox on Linux",
		"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36":                   "Chrome on Android",
		"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36":                          "Chrome on ChromeOS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/115.0.0.0":           "Opera on Windows",
		"curl/8.7.1": "Web browser",
		"":           "Web browser",
	}
	shape := regexp.MustCompile(`^(Chrome|Safari|Firefox|Edge|Opera|Web browser)( on (macOS|Windows|Linux|Android|iOS|ChromeOS))?$`)
	for ua, want := range cases {
		if got := browserLabel(ua); got != want {
			t.Errorf("browserLabel(%.60q) = %q, want %q", ua, got, want)
		}
	}
	junk := strings.Repeat("<script>Firefox/ \x00 \"Domain=evil\" ", 10000/32+1)[:10000]
	for _, ua := range []string{"", junk, "Mozilla/5.0 (Evil; <b>) Firefox", strings.Repeat("A", 10000)} {
		if got := browserLabel(ua); !shape.MatchString(got) {
			t.Errorf("browserLabel(%.40q) = %q, outside the set", ua, got)
		}
	}
}

// 5 and 6: no 30-day cut-off; the cookie renews once a day with the same value
// and the login time does not move.
func TestWebSignInRenews(t *testing.T) {
	e := newTestApp(t)
	loginAt := time.Now().Add(-31 * day)
	c, key := e.signInAs(testXID, loginAt, time.Now().Add(-day))
	before, _ := e.record(key)

	rec := e.get("/account", c)
	if rec.Code != 200 {
		t.Fatalf("a 31-day-old sign-in: GET /account %d", rec.Code)
	}
	cs := setCookies(t, rec)
	if len(cs) != 1 || cs[0].Name != c.Name || cs[0].Value != c.Value || cs[0].MaxAge != maxAge400 {
		t.Fatalf("renewal: %v", rec.Header().Values("Set-Cookie"))
	}
	after, _ := e.record(key)
	if after.LastUsed != utcDay(time.Now()) || !after.LoginAt.Equal(before.LoginAt) {
		t.Errorf("record after renewal: %+v (before %+v)", after, before)
	}
	if on := e.fileSignIns()[key]; on["last_used"] != utcDay(time.Now()) {
		t.Errorf("renewal not saved: %v", on)
	}

	rec = e.get("/account", c)
	if rec.Code != 200 || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("second request the same day: %d %v", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	// A touch the same day does not save: with the store unable to save, it
	// still reports no change and no error.
	e.app.store.path = filepath.Join(t.TempDir(), "missing", "identity.json")
	if changed, err := e.app.store.TouchWebSignIn(key); changed || err != nil {
		t.Errorf("same-day touch: changed %v, err %v", changed, err)
	}
}

// A response withSession adds a cookie to is private, no-store, whatever the
// handler set (GET /avatar/{xid} sets public for a day), so no shared cache
// keeps a working sign-in. A response with no cookie from withSession keeps
// the handler's Cache-Control.
func TestWebSignInCookieNeverPubliclyCached(t *testing.T) {
	e := newTestApp(t)
	e.app.cfg.BaseURL = "https://id.ngp.one"
	const public = "public, max-age=86400"
	handlers := map[string]http.Handler{
		// Like png.Encode: the first Write sends the header.
		"Write": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", public)
			_, _ = w.Write([]byte("png"))
		}),
		"WriteHeader": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", public)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("png"))
		}),
		"nothing": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", public)
		}),
	}
	serve := func(h http.Handler, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/avatar/"+testXID, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		e.app.withSession(h).ServeHTTP(rec, req)
		return rec
	}
	for name, h := range handlers {
		// A renewal.
		c, _ := e.signInAs(testXID, time.Now().Add(-2*day), time.Now().Add(-day))
		rec := serve(h, c)
		cs := setCookies(t, rec)
		if len(cs) != 1 || cs[0].Name != c.Name || cs[0].Value != c.Value {
			t.Errorf("%s, renewal: cookie %v", name, rec.Header().Values("Set-Cookie"))
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store" {
			t.Errorf("%s, renewal: Cache-Control %q", name, cc)
		}

		// Only a leftover ngp_session to expire.
		rec = serve(h, &http.Cookie{Name: "ngp_session", Value: "x"})
		if !cleared(setCookies(t, rec), "ngp_session") {
			t.Errorf("%s, leftover: cookie %v", name, rec.Header().Values("Set-Cookie"))
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store" {
			t.Errorf("%s, leftover: Cache-Control %q", name, cc)
		}

		// The same sign-in again the same day: no cookie, the handler's header.
		rec = serve(h, c)
		if n := len(rec.Header().Values("Set-Cookie")); n != 0 {
			t.Errorf("%s, same day: %d Set-Cookie lines", name, n)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != public {
			t.Errorf("%s, same day: Cache-Control %q, want %q", name, cc, public)
		}
	}
}

// 7: a sign-in from 20 days ago, renewed today, still cannot Add a phone;
// logging in again in that browser can.
func TestWebSignInDay20CannotAddPhone(t *testing.T) {
	e := newEnrollApp(t)
	c, _ := e.signInAs(enrollXID, time.Now().Add(-20*day), time.Now().Add(-day))
	if err := e.app.store.UpsertUser(enrollXID, "devuser"); err != nil {
		t.Fatal(err)
	}
	e.setCreated(enrollXID, time.Now().AddDate(-1, 0, 0))

	rec := e.get("/account", c)
	cs := setCookies(t, rec)
	if rec.Code != 200 || len(cs) != 1 {
		t.Fatalf("renewal: %d %v", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	renewed := &http.Cookie{Name: cs[0].Name, Value: cs[0].Value}

	csrf := url.Values{"csrf": {e.app.csrfToken(enrollXID)}}
	rec = e.postAs("/account/phone", renewed, csrf)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?reauth=1&next=/account/phone" {
		t.Fatalf("day-20 Add a phone: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if codes := e.codes(); len(codes) != 0 {
		t.Fatalf("a renewed day-20 cookie minted %v", codes)
	}

	rec = e.enrollOnce(chromeMacUA, renewed, nil) // X login again in the same browser
	cs = setCookies(t, rec)
	if rec.Code != 200 || len(cs) != 1 {
		t.Fatalf("login again: %d", rec.Code)
	}
	fresh := &http.Cookie{Name: cs[0].Name, Value: cs[0].Value}
	rec = e.postAs("/account/phone", fresh, url.Values{"csrf": {e.app.csrfToken(enrollXID)}})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<code class="big">`) {
		t.Errorf("Add a phone after a fresh login: %d", rec.Code)
	}
}

func (e *testEnv) setCreated(xid string, at time.Time) {
	s := e.app.store
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.Data.Users[xid]
	u.CreatedAt = at.UTC()
	s.Data.Users[xid] = u
}

// 8: a sign-in unused for more than 400 days is gone, and the janitor reaps it.
func TestWebSignInIdle(t *testing.T) {
	e := newTestApp(t)
	e.setCreated(testXID, time.Now().Add(-600*day)) // the account predates the sign-ins
	idle, idleKey := e.signInAs(testXID, time.Now().Add(-500*day), time.Now().Add(-401*day))
	edge, edgeKey := e.signInAs(testXID, time.Now().Add(-500*day), time.Now().Add(-400*day))
	if rec := e.get("/account", idle); !redirectsToLogin(rec) {
		t.Errorf("401 days idle: %d", rec.Code)
	}
	if n, err := e.app.store.DropIdleWebSignIns(time.Now()); n != 1 || err != nil {
		t.Errorf("DropIdleWebSignIns: %d %v", n, err)
	}
	if _, ok := e.record(idleKey); ok {
		t.Error("the idle record was not dropped")
	}
	if _, ok := e.fileSignIns()[idleKey]; ok {
		t.Error("the idle record is still in the file")
	}
	if _, ok := e.record(edgeKey); !ok {
		t.Fatal("a sign-in 400 days idle was dropped")
	}
	if rec := e.get("/account", edge); rec.Code != 200 {
		t.Errorf("400 days idle: %d", rec.Code)
	}
	if n, _ := e.app.store.DropIdleWebSignIns(time.Now()); n != 0 {
		t.Errorf("a second reap dropped %d", n)
	}
}

// 9: a validly signed cookie whose record is gone is signed out.
func TestWebSignInRecordGone(t *testing.T) {
	e := newTestApp(t)
	c, key := e.signInAs(testXID, time.Now(), time.Now())
	if _, err := e.app.store.RemoveWebSignIn(testXID, key); err != nil {
		t.Fatal(err)
	}
	rec := e.get("/account", c)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?next=/account" ||
		!cleared(setCookies(t, rec), c.Name) {
		t.Errorf("GET /account: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = e.postAs("/account/revoke-all", c, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Errorf("postAuth: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// 10: a validly signed cookie naming a live record with another login time
// is signed out.
func TestWebSignInLoginTimeMustMatch(t *testing.T) {
	e := newTestApp(t)
	id, loginAt, err := e.app.store.CreateWebSignIn(testXID, "Chrome", "")
	if err != nil {
		t.Fatal(err)
	}
	good := &http.Cookie{Name: e.app.sessionCookieName(), Value: e.app.signSession(id, loginAt.Unix())}
	bad := &http.Cookie{Name: e.app.sessionCookieName(), Value: e.app.signSession(id, loginAt.Unix()-60)}
	if rec := e.get("/account", bad); !redirectsToLogin(rec) {
		t.Errorf("other login time: %d", rec.Code)
	}
	if rec := e.get("/account", good); rec.Code != 200 {
		t.Errorf("matching login time: %d", rec.Code)
	}
}

// 11: removing one sign-in signs that browser out and no other.
func TestWebSignInRemove(t *testing.T) {
	e := newTestApp(t)
	secret := string(e.app.cfg.JWTSecret)
	a, aKey := e.signInAs(testXID, time.Now(), time.Now())
	b, bKey := e.signInAs(testXID, time.Now(), time.Now())
	_, otherKey := e.signInAs("other", time.Now(), time.Now())

	// Refusals first: nothing is removed.
	noCSRF := url.Values{"id": {aKey}, "csrf": {""}}
	if rec := e.postAs("/account/signin/remove", b, noCSRF); rec.Code != http.StatusForbidden {
		t.Errorf("no CSRF: %d", rec.Code)
	}
	req := httptest.NewRequest("POST", "/account/signin/remove",
		strings.NewReader(url.Values{"id": {aKey}, "csrf": {e.app.csrfToken(testXID)}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(b)
	if rec := e.do(req); rec.Code != http.StatusForbidden {
		t.Errorf("other origin: %d", rec.Code)
	}
	if rec := e.postAs("/account/signin/remove", nil, url.Values{"id": {aKey}}); !redirectsToLogin(rec) {
		t.Errorf("no session: %d", rec.Code)
	}
	if rec := e.postAs("/account/signin/remove", b, url.Values{"id": {otherKey}}); rec.Code != http.StatusSeeOther {
		t.Errorf("another account's key: %d", rec.Code)
	}
	for _, k := range []string{aKey, bKey, otherKey} {
		if _, ok := e.record(k); !ok {
			t.Fatalf("a refused or foreign remove deleted %s", k)
		}
	}

	rec := e.postAs("/account/signin/remove", b, url.Values{"id": {aKey}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account" {
		t.Fatalf("remove A from B: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if len(setCookies(t, rec)) != 0 {
		t.Error("removing another sign-in touched this browser's cookie")
	}
	if rec := e.get("/account", a); !redirectsToLogin(rec) {
		t.Errorf("A after removal: %d", rec.Code)
	}
	if rec := e.get("/account", b); rec.Code != 200 {
		t.Errorf("B after removing A: %d", rec.Code)
	}
	if string(e.app.cfg.JWTSecret) != secret {
		t.Error("the signing secret changed")
	}
}

// 12: removing the current sign-in, and Sign out everywhere.
func TestWebSignInRemoveCurrentAndEverywhere(t *testing.T) {
	e := newTestApp(t)
	c, key := e.signInAs(testXID, time.Now(), time.Now())
	rec := e.postAs("/account/signin/remove", c, url.Values{"id": {key}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" || !cleared(setCookies(t, rec), c.Name) {
		t.Errorf("remove current: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	e.seedDevices()
	devices := e.app.store.ListDevices(testXID)
	c, _ = e.signInAs(testXID, time.Now(), time.Now())
	e.signInAs(testXID, time.Now(), time.Now())
	_, otherKey := e.signInAs("other", time.Now(), time.Now())
	rec = e.postAs("/account/signin/remove-all", c, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" || !cleared(setCookies(t, rec), c.Name) {
		t.Errorf("Sign out everywhere: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if got := e.app.store.ListWebSignIns(testXID); len(got) != 0 {
		t.Errorf("%d web sign-ins left", len(got))
	}
	if got := e.app.store.ListDevices(testXID); len(got) != len(devices) {
		t.Errorf("devices %d, want %d", len(got), len(devices))
	}
	if _, ok := e.record(otherKey); !ok {
		t.Error("Sign out everywhere removed another account's sign-in")
	}
}

// 13: log out deletes the record and clears the cookie.
func TestWebSignInLogout(t *testing.T) {
	e := newTestApp(t)
	id, loginAt, err := e.app.store.CreateWebSignIn(testXID, "Chrome", "")
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Cookie{Name: e.app.sessionCookieName(), Value: e.app.signSession(id, loginAt.Unix())}
	rec := e.postAs("/account/logout", c, nil)
	if rec.Code != http.StatusSeeOther || !cleared(setCookies(t, rec), c.Name) {
		t.Fatalf("logout: %d", rec.Code)
	}
	if _, ok := e.fileSignIns()[hashToken(id)]; ok {
		t.Error("the record is still in the file")
	}
	if rec := e.get("/account", c); !redirectsToLogin(rec) {
		t.Errorf("the old cookie after logout: %d", rec.Code)
	}
}

// 14: signing in again in the same browser replaces the sign-in.
func TestWebSignInSignInAgainReplaces(t *testing.T) {
	e := newEnrollApp(t)
	if err := e.app.store.UpsertUser(enrollXID, "devuser"); err != nil {
		t.Fatal(err)
	}
	e.setCreated(enrollXID, time.Now().AddDate(-1, 0, 0))
	c, oldKey := e.signInAs(enrollXID, time.Now().Add(-time.Hour), time.Now())
	old, _ := e.record(oldKey)
	rec := e.enrollOnce(chromeMacUA, c, nil)
	if rec.Code != 200 {
		t.Fatalf("enroll: %d", rec.Code)
	}
	list := e.app.store.ListWebSignIns(enrollXID)
	if len(list) != 1 || list[0].Key == oldKey || !list[0].LoginAt.After(old.LoginAt) {
		t.Errorf("after signing in again: %+v", list)
	}
	// Without a valid sign-in, a login adds one.
	e.enrollOnce(chromeMacUA, nil, nil)
	if n := len(e.app.store.ListWebSignIns(enrollXID)); n != 2 {
		t.Errorf("a second browser: %d sign-ins, want 2", n)
	}
}

// oldFormatCookie is the cookie value from before ADR 0014: "<xid>|<exp>"
// under the old HMAC prefix.
func oldFormatCookie(a *App, xid string) string {
	msg := xid + "|" + strconv.FormatInt(time.Now().Add(29*day).Unix(), 10)
	return base64.RawURLEncoding.EncodeToString([]byte(msg)) + "." + hmacB64(a.cfg.JWTSecret, "ngp-web-session|"+msg)
}

// 15: old cookies are signed out, and a leftover ngp_session is expired.
func TestWebSignInOldCookies(t *testing.T) {
	e := newTestApp(t)
	old := oldFormatCookie(e.app, testXID)
	if rec := e.get("/account", &http.Cookie{Name: "ngp_session", Value: old}); !redirectsToLogin(rec) {
		t.Errorf("http, old cookie: %d", rec.Code)
	}

	e.app.cfg.BaseURL = "https://id.ngp.one"
	if rec := e.get("/account", &http.Cookie{Name: "__Host-ngp_session", Value: old}); !redirectsToLogin(rec) {
		t.Errorf("https, old value under the new name: %d", rec.Code)
	}
	rec := e.get("/account", &http.Cookie{Name: "ngp_session", Value: old})
	if !redirectsToLogin(rec) || !cleared(setCookies(t, rec), "ngp_session") {
		t.Errorf("https, leftover ngp_session: %d %v", rec.Code, rec.Header().Values("Set-Cookie"))
	}

	// A valid sign-in with a leftover: signed in, and the leftover expired.
	c, _ := e.signInAs(testXID, time.Now(), time.Now())
	req := httptest.NewRequest("GET", "/account", nil)
	req.AddCookie(c)
	req.AddCookie(&http.Cookie{Name: "ngp_session", Value: old})
	rec = e.do(req)
	if rec.Code != 200 || !cleared(setCookies(t, rec), "ngp_session") || cleared(setCookies(t, rec), c.Name) {
		t.Errorf("valid sign-in with a leftover: %d %v", rec.Code, rec.Header().Values("Set-Cookie"))
	}
}

// 16: identity sets one cookie, and only in session.go.
func TestOnlySessionGoSetsCookies(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if path != "session.go" && (strings.Contains(string(b), "SetCookie(") || strings.Contains(string(b), "Set-Cookie")) {
			t.Errorf("%s sets a cookie; only session.go may", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// writeCookie replaces an earlier line of the same name.
	rec := httptest.NewRecorder()
	writeCookie(rec, &http.Cookie{Name: "ngp_session", Value: "a"})
	writeCookie(rec, &http.Cookie{Name: "other", Value: "b"})
	writeCookie(rec, &http.Cookie{Name: "ngp_session", Value: "c"})
	if got := rec.Header().Values("Set-Cookie"); len(got) != 2 || got[0] != "other=b" || got[1] != "ngp_session=c" {
		t.Errorf("Set-Cookie: %v", got)
	}
}

// 17: the account page lists the sign-ins, marks this browser, and each row
// posts its key with the CSRF token.
func TestAccountPageListsWebSignIns(t *testing.T) {
	e := newTestApp(t)
	c, cur := e.signInAs(testXID, time.Now(), time.Now())
	_, other := e.signInAs(testXID, time.Now().Add(-time.Hour), time.Now())
	rec := e.get("/account", c)
	if rec.Code != 200 {
		t.Fatalf("GET /account: %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /account Cache-Control %q, want no-store", cc)
	}
	page := rec.Body.String()
	if !strings.Contains(page, "Web sign-ins (2)") {
		t.Error("no Web sign-ins (2) heading")
	}
	if n := strings.Count(page, "This browser"); n != 1 {
		t.Errorf("This browser appears %d times", n)
	}
	rows := regexp.MustCompile(`(?s)<div class="card row">\s*<div class="grow">\s*<div class="name">([^<]*)</div>.*?<form class="inline" method="post" action="/account/signin/remove">(.*?)</form>`).FindAllStringSubmatch(page, -1)
	if len(rows) != 2 {
		t.Fatalf("%d remove forms, want 2", len(rows))
	}
	for i, key := range []string{cur, other} {
		if !strings.Contains(rows[i][2], `name="csrf" value="`+e.app.csrfToken(testXID)+`"`) ||
			!strings.Contains(rows[i][2], `name="id" value="`+key+`"`) {
			t.Errorf("row %d form: %s", i, rows[i][2])
		}
	}
	if !strings.Contains(rows[0][1], "This browser") || strings.Contains(rows[1][1], "This browser") {
		t.Errorf("This browser on the wrong row: %q / %q", rows[0][1], rows[1][1])
	}
	if !regexp.MustCompile(`(?s)<form class="actions" method="post" action="/account/signin/remove-all">\s*<input type="hidden" name="csrf" value="` +
		regexp.QuoteMeta(e.app.csrfToken(testXID)) + `">\s*<button type="submit">Sign out everywhere</button>`).MatchString(page) {
		t.Error("no Sign out everywhere form with the CSRF token")
	}
}

// 19: failed saves.
func TestWebSignInFailedSaves(t *testing.T) {
	e := newEnrollApp(t)
	path := e.app.store.path
	broken := filepath.Join(t.TempDir(), "missing", "identity.json")

	// Login: no cookie, 500.
	e.app.store.path = broken
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	if err := e.app.setSession(rec, req, testXID); err == nil || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("setSession on a failed save: err %v, %v", err, rec.Header().Values("Set-Cookie"))
	}
	if n := len(e.app.store.ListWebSignIns(testXID)); n != 0 {
		t.Errorf("a failed save left %d sign-ins in memory", n)
	}
	if rec := e.enrollOnce(chromeMacUA, nil, nil); rec.Code != http.StatusInternalServerError || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("login on a failed save: %d %v", rec.Code, rec.Header().Values("Set-Cookie"))
	}

	// Remove: 500, still listed.
	e.app.store.path = path
	c, _ := e.signInAs(testXID, time.Now(), time.Now())
	_, otherKey := e.signInAs(testXID, time.Now(), time.Now())
	e.app.store.path = broken
	if rec := e.postAs("/account/signin/remove", c, url.Values{"id": {otherKey}}); rec.Code != http.StatusInternalServerError {
		t.Errorf("remove on a failed save: %d", rec.Code)
	}
	if rec := e.postAs("/account/signin/remove-all", c, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("remove-all on a failed save: %d", rec.Code)
	}
	if n := len(e.app.store.ListWebSignIns(testXID)); n != 2 {
		t.Errorf("%d sign-ins after failed removes, want 2", n)
	}

	// A touch that cannot save: 200, no renewal, memory unchanged.
	stale, staleKey := e.signInAs(testXID, time.Now().Add(-3*day), time.Now().Add(-2*day))
	rec = e.get("/account", stale)
	if rec.Code != 200 || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("touch on a failed save: %d %v", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	if w, _ := e.record(staleKey); w.LastUsed != utcDay(time.Now().Add(-2*day)) {
		t.Errorf("a failed touch moved LastUsed to %s", w.LastUsed)
	}

	// Log out: the cookie is cleared even so; 500; the record stays.
	rec = e.postAs("/account/logout", c, nil)
	if rec.Code != http.StatusInternalServerError || !cleared(setCookies(t, rec), c.Name) {
		t.Errorf("logout on a failed save: %d", rec.Code)
	}
	if n := len(e.app.store.ListWebSignIns(testXID)); n != 3 {
		t.Errorf("%d sign-ins after a failed logout, want 3", n)
	}
	// Idle reaping on a failed save puts the record back.
	_, idleKey := e.signInAs(testXID, time.Now(), time.Now().Add(-500*day))
	if _, err := e.app.store.DropIdleWebSignIns(time.Now()); err == nil {
		t.Error("DropIdleWebSignIns saved to a missing directory")
	}
	if _, ok := e.record(idleKey); !ok {
		t.Error("a failed reap lost the record from memory")
	}
}

// 20: the 51st sign-in drops the least recently used.
func TestWebSignInCap(t *testing.T) {
	e := newTestApp(t)
	var oldest string
	for i := 1; i <= webSignInCap; i++ {
		_, key := e.signInAs(testXID, time.Now().Add(-100*day), time.Now().Add(-time.Duration(i)*day))
		if i == webSignInCap {
			oldest = key
		}
	}
	_, otherKey := e.signInAs("other", time.Now().Add(-100*day), time.Now().Add(-300*day))
	id, _, err := e.app.store.CreateWebSignIn(testXID, "Chrome", "")
	if err != nil {
		t.Fatal(err)
	}
	list := e.app.store.ListWebSignIns(testXID)
	if len(list) != webSignInCap {
		t.Errorf("%d sign-ins, want %d", len(list), webSignInCap)
	}
	if _, ok := e.record(oldest); ok {
		t.Error("the least recently used sign-in was kept")
	}
	if _, ok := e.record(hashToken(id)); !ok {
		t.Error("the new sign-in is missing")
	}
	if _, ok := e.record(otherKey); !ok {
		t.Error("another account's sign-in was dropped")
	}
}

// A store file from before ADR 0014 loads, with no web sign-ins.
func TestStoreLoadsWithoutWebSignIns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(path, []byte(`{"users":{"1":{"x_id":"1","username":"a","created_at":"2026-01-01T00:00:00Z"}},"refresh_tokens":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Data.WebSignIns == nil || len(s.Data.WebSignIns) != 0 {
		t.Fatalf("WebSignIns = %v", s.Data.WebSignIns)
	}
	if _, _, err := s.CreateWebSignIn("1", "Chrome", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateWebSignIn("nobody", "Chrome", ""); err != errAccountGone {
		t.Errorf("a sign-in for no user: %v", err)
	}
}
