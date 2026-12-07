package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// viewerEnv is a test App with a vault, a stand-in sync table and the
// viewer's routes on its mux, with recording seams.
type viewerEnv struct {
	*vaultEnv
	dyn   *dynStandIn
	view  *viewer
	calls []string
}

func newViewerEnv(t *testing.T) *viewerEnv {
	t.Helper()
	ve := newVaultEnv(t)
	dyn := newDynStandIn(t)
	ve.app.dynamo = dyn.client()
	e := &viewerEnv{vaultEnv: ve, dyn: dyn}
	dyn.calls = &e.calls
	v := newAppViewer(ve.app)
	session, key := v.session, v.key
	v.session = func(r *http.Request) string {
		e.calls = append(e.calls, "session")
		return session(r)
	}
	v.key = func(xid string) ([]byte, bool, bool, error) {
		e.calls = append(e.calls, "key")
		return key(xid)
	}
	e.view = v
	v.register(ve.mux)
	return e
}

var viewerPaths = []string{"/account/data", "/account/data/bookmarks", "/account/data/history", "/account/data/tabs", "/account/data/reading-list"}

var testCID = syncClientID(testXID)

// seedVisit is one visit time for every seeded history row, so two
// environments render the same page.
var seedVisit = time.Now().Add(-time.Hour)

// dataKey makes the test account's vault entry and returns its key.
func (e *viewerEnv) dataKey() []byte {
	e.t.Helper()
	k, err := e.v.create(testCID)
	if err != nil {
		e.t.Fatal(err)
	}
	return k
}

// seed puts a row for the test account, sealed with key when key is not nil
// (with Name and NonUniqueName inside the envelope, as go-sync does).
func (e *viewerEnv) seed(key []byte, id string, dt uint64, mtime int64, spec []byte, extra map[string]any) {
	if key != nil {
		name, nun := "name-"+id, "title-"+id
		spec = testSeal(key, testCID, id, &name, &nun, spec)
	}
	e.dyn.put(testCID, id, dt, mtime, spec, extra)
}

// seedAll puts one row of each kind.
func (e *viewerEnv) seedAll(key []byte) {
	bar := topFolders[0].uuid
	e.seed(key, "bm1", 32904, 1, bookmarkSpec("g1", bar, "A bookmark", "https://bm.example/", false, []byte{1}), nil)
	e.seed(key, "h1", 963985, 2, historySpec(seedVisit.UnixMicro(), "A visit", "https://visit.example/"), nil)
	e.seed(key, "th", 50119, 3, tabHeaderSpec("s1", "Laptop", 4), nil)
	e.seed(key, "t4", 50119, 4, tabSpec("s1", 4, 0, [2]string{"A tab", "https://tab.example/"}), nil)
	e.seed(key, "rl", 411028, 5, readingSpec("To read", "https://read.example/", readingListRead), nil)
}

func assertViewerHeaders(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	h := rec.Header()
	if !strings.Contains(h.Get("Cache-Control"), "no-store") || h.Get("Referrer-Policy") != "no-referrer" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Content-Security-Policy") != viewerCSP {
		t.Errorf("%s: headers %v", what, h)
	}
}

func assertNoActiveContent(t *testing.T, what, body string) {
	t.Helper()
	for _, bad := range []string{"<form", "<script", "<img", "style=\""} {
		if strings.Contains(strings.ToLower(body), bad) {
			t.Errorf("%s: body contains %s", what, bad)
		}
	}
}

// V (checks 1, 19): the five pages, other methods and paths, headers, the
// account page's link and the one registration in main.go.
func TestViewerRoutes(t *testing.T) {
	e := newViewerEnv(t)
	e.seedAll(e.dataKey())
	c := e.sessionCookie()
	for _, p := range viewerPaths {
		rec := e.get(p, c)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", p, rec.Code, rec.Body)
		}
		assertViewerHeaders(t, p, rec)
		assertNoActiveContent(t, p, rec.Body.String())
		for _, m := range []string{"POST", "PUT", "DELETE"} {
			rec := e.do(httptest.NewRequest(m, p, nil))
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d", m, p, rec.Code)
			}
			assertViewerHeaders(t, m+" "+p, rec)
		}
	}
	for _, p := range []string{"/account/data/passwords", "/account/data/x", "/account/data/"} {
		rec := e.get(p, c)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
		assertViewerHeaders(t, p, rec)
	}
	list := e.get("/account/data", c).Body.String()
	for _, k := range viewKinds {
		if !strings.Contains(list, `href="/account/data/`+k.path+`"`) {
			t.Errorf("the list page does not link %s", k.path)
		}
	}
	if !strings.Contains(list, `<span class="scount">2</span>`) { // two open-tab rows
		t.Error("the list page shows no row counts")
	}
	if body := e.get("/account", c).Body.String(); !strings.Contains(body, `href="/account/data"`) {
		t.Error("the account page does not link /account/data")
	}
	if n := strings.Count(readSource(t, "main.go"), "registerViewerRoutes(mux, app)"); n != 1 {
		t.Errorf("main.go calls registerViewerRoutes %d times", n)
	}
	if strings.Contains(readSource(t, "viewer.go"), "HandleFunc(\"POST") {
		t.Error("viewer.go registers a POST route")
	}
}

// V (checks 2, 4, 19): signed out is a redirect to the login, with no key,
// no table read and no change to vault.json.
func TestViewerSignedOut(t *testing.T) {
	e := newViewerEnv(t)
	gone, key := e.signInAs(testXID, time.Now(), time.Now())
	e.app.store.mu.Lock()
	delete(e.app.store.Data.WebSignIns, key)
	e.app.store.mu.Unlock()
	ghost, _ := e.signInAs("ghost", time.Now(), time.Now())
	before := e.fileBytes()
	for name, c := range map[string]*http.Cookie{"no cookie": nil, "record removed": gone, "no user record": ghost} {
		for _, p := range viewerPaths {
			e.calls = nil
			rec := e.get(p, c)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?next=/account/data" {
				t.Errorf("%s %s: %d %s", name, p, rec.Code, rec.Header().Get("Location"))
			}
			assertViewerHeaders(t, name+" "+p, rec)
			for _, call := range e.calls {
				if call != "session" {
					t.Errorf("%s %s: %v", name, p, e.calls)
				}
			}
		}
	}
	if e.dyn.requests() != 0 {
		t.Error("a signed-out request read the table")
	}
	if !bytes.Equal(before, e.fileBytes()) {
		t.Error("vault.json changed")
	}
}

// V (check 3): session, then key, then the table; the list page asks no key;
// no viewer file reaches the vault's HTTP routes or creates a key.
func TestViewerOrder(t *testing.T) {
	e := newViewerEnv(t)
	e.seedAll(e.dataKey())
	c := e.sessionCookie()
	for _, p := range viewerPaths[1:] {
		e.calls = nil
		if rec := e.get(p, c); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", p, rec.Code)
		}
		if len(e.calls) < 3 || e.calls[0] != "session" || e.calls[1] != "key" || e.calls[2] != "table" ||
			strings.Count(strings.Join(e.calls, ","), "key") != 1 {
			t.Errorf("%s: calls %v", p, e.calls)
		}
	}
	e.calls = nil
	e.get("/account/data", c)
	for _, call := range e.calls {
		if call == "key" {
			t.Error("the list page asked for a key")
		}
	}
	for _, f := range []string{"viewer.go", "viewer_read.go"} {
		src := readSource(t, f)
		for _, bad := range []string{"/vault/unwrap", "/vault/create", "GetOrCreate", "getOrCreate"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s contains %s", f, bad)
			}
		}
	}
}

// V (check 4): viewing an account with no vault entry makes none.
func TestViewerMakesNoKey(t *testing.T) {
	e := newViewerEnv(t)
	e.seedAll(nil)
	c := e.sessionCookie()
	before := e.fileBytes()
	for _, p := range viewerPaths {
		if rec := e.get(p, c); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body)
		}
	}
	if body := e.get("/account/data/bookmarks", c).Body.String(); !strings.Contains(body, "A bookmark") {
		t.Error("an unsealed row is not shown")
	}
	if !bytes.Equal(before, e.fileBytes()) {
		t.Fatal("vault.json changed")
	}
	if rec := e.vpost("/vault/create", testVaultAdmin, clientIDBody(testCID)); rec.Code != http.StatusCreated {
		t.Fatalf("create after viewing: %d", rec.Code)
	}
}

// V (check 5): a delete in progress is signed out.
func TestViewerDuringDelete(t *testing.T) {
	e := newViewerEnv(t)
	e.seedAll(e.dataKey())
	c := e.sessionCookie()
	e.app.store.BeginDelete(testXID)
	for _, p := range viewerPaths {
		rec := e.get(p, c)
		if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
			t.Errorf("%s during delete: %d", p, rec.Code)
		}
	}
	e.app.store.EndDelete(testXID)
	if e.dyn.requests() != 0 {
		t.Error("the table was read during a delete")
	}
}

var nextHref = regexp.MustCompile(`href="(/account/data/[a-z-]+\?[^"]+)">Next<`)

func countItems(body string) int { return strings.Count(body, "<li>") }

// V (check 7): paging over HTTP, bad after values, and an after naming
// another account's row.
func TestViewerPaging(t *testing.T) {
	e := newViewerEnv(t)
	for i := range 450 {
		e.seed(nil, fmt.Sprintf("r%03d", i), 411028, int64(1000+i), readingSpec(fmt.Sprintf("Item %d", i), "https://r.example/", 0), nil)
		e.seed(nil, fmt.Sprintf("b%03d", i), 32904, int64(1000+i), bookmarkSpec(fmt.Sprintf("g%d", i), topFolders[1].uuid, fmt.Sprintf("Mark %d", i), "https://b.example/", false, []byte{byte(i >> 8), byte(i)}), nil)
	}
	c := e.sessionCookie()
	path := "/account/data/reading-list"
	var sizes []int
	for range 3 {
		rec := e.get(path, c)
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		assertViewerHeaders(t, path, rec)
		sizes = append(sizes, countItems(rec.Body.String()))
		m := nextHref.FindStringSubmatch(rec.Body.String())
		if m == nil {
			break
		}
		path = strings.ReplaceAll(m[1], "&amp;", "&")
	}
	if fmt.Sprint(sizes) != "[200 200 50]" {
		t.Fatalf("reading list pages %v", sizes)
	}
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for _, bad := range []string{"%21%21", enc("12x|r001"), enc("1|" + strings.Repeat("y", 257))} {
		rec := e.get("/account/data/history?after="+bad, c)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("after %q: %d", bad, rec.Code)
		}
		assertViewerHeaders(t, "bad after", rec)
	}
	e.dyn.mu.Lock()
	e.dyn.queriedCID = nil
	e.dyn.mu.Unlock()
	if rec := e.get("/account/data/reading-list?after="+enc("1500|"+syncClientID("other")+"-row"), c); rec.Code != 200 {
		t.Fatalf("foreign after: %d", rec.Code)
	}
	e.dyn.mu.Lock()
	for _, cid := range e.dyn.queriedCID {
		if cid != testCID {
			t.Errorf("queried ClientID %s", cid)
		}
	}
	e.dyn.mu.Unlock()

	for i, want := range []int{200, 200, 50} {
		rec := e.get(fmt.Sprintf("/account/data/bookmarks?page=%d", i+1), c)
		if rec.Code != 200 || countItems(rec.Body.String()) != want {
			t.Errorf("bookmarks page %d: %d, %d items", i+1, rec.Code, countItems(rec.Body.String()))
		}
	}
	for _, p := range []string{"?page=4", "?page=0", "?page=x"} {
		rec := e.get("/account/data/bookmarks"+p, c)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
			t.Errorf("bookmarks %s: %d", p, rec.Code)
		}
	}
	if rec := e.get("/account/data/bookmarks?page=4", c); rec.Code != http.StatusNotFound {
		t.Errorf("page past the end: %d", rec.Code)
	}
}

// V (check 10): sealed and unsealed rows render the same page.
func TestViewerBothRowForms(t *testing.T) {
	sealed := newViewerEnv(t)
	sealed.seedAll(sealed.dataKey())
	plain := newViewerEnv(t)
	plain.seedAll(nil)
	for _, p := range viewerPaths[1:] {
		a := sealed.get(p, sealed.sessionCookie()).Body.String()
		b := plain.get(p, plain.sessionCookie()).Body.String()
		if a != b {
			t.Errorf("%s differs:\n%s\n---\n%s", p, a, b)
		}
		if strings.Contains(a, "could not be shown") {
			t.Errorf("%s: %s", p, a)
		}
	}
}

// V (check 15): Read and Unread.
func TestViewerReadingListStatus(t *testing.T) {
	e := newViewerEnv(t)
	e.seed(nil, "a", 411028, 3, readingSpec("Done", "https://done.example/", 1), nil)
	e.seed(nil, "b", 411028, 2, readingSpec("Unread one", "https://u.example/", 0), nil)
	e.seed(nil, "c", 411028, 1, readingSpec("Unseen one", "https://s.example/", 2), nil)
	body := e.get("/account/data/reading-list", e.sessionCookie()).Body.String()
	for _, want := range []string{
		`>Done</a><span class="url">https://done.example/</span><span class="meta">Read</span>`,
		`>Unread one</a><span class="url">https://u.example/</span><span class="meta">Unread</span>`,
		`>Unseen one</a><span class="url">https://s.example/</span><span class="meta">Unread</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in\n%s", want, body)
		}
	}
}

// Or's disclosure (2026-12-07, ADR 0013): the history page says, right under
// its heading and in the note style, that cleared history can show, with rows
// or without; no other viewer page says it.
func TestViewerHistoryClearedLine(t *testing.T) {
	const line = "History you clear in NGP can show here for up to 14 days."
	if historyClearedLine != line {
		t.Fatalf("the line is %q, want %q", historyClearedLine, line)
	}
	want := "<h1>History</h1>\n<p class=\"note\">" + line + "</p>"
	for _, seeded := range []bool{false, true} {
		e := newViewerEnv(t)
		if seeded {
			e.seedAll(e.dataKey())
		}
		c := e.sessionCookie()
		for _, p := range viewerPaths {
			rec := e.get(p, c)
			if rec.Code != http.StatusOK {
				t.Fatalf("seeded=%v GET %s: %d", seeded, p, rec.Code)
			}
			body := rec.Body.String()
			if p == "/account/data/history" {
				if !strings.Contains(body, want) {
					t.Errorf("seeded=%v: the history page lacks %q under its heading:\n%s", seeded, want, body)
				}
				if strings.Count(body, line) != 1 {
					t.Errorf("seeded=%v: the line appears %d times", seeded, strings.Count(body, line))
				}
			} else if strings.Contains(body, line) || strings.Contains(body, "History you clear") {
				t.Errorf("seeded=%v: %s carries the history line", seeded, p)
			}
		}
	}
}

// encodings of a marker a page must not hold in any form.
func leaks(body string, secrets ...[]byte) []string {
	var out []string
	for _, s := range secrets {
		for _, form := range []string{string(s), hex.EncodeToString(s), base64.StdEncoding.EncodeToString(s),
			base64.URLEncoding.EncodeToString(s), base64.RawStdEncoding.EncodeToString(s), base64.RawURLEncoding.EncodeToString(s)} {
			if len(form) >= 8 && strings.Contains(body, form) {
				out = append(out, form)
			}
		}
	}
	return out
}

// allPages fetches every page of every viewer path, following Next links.
func (e *viewerEnv) allPages(c *http.Cookie) []string {
	var out []string
	for _, p := range viewerPaths {
		for path := p; path != ""; {
			rec := e.get(path, c)
			body := rec.Body.String()
			out = append(out, body)
			path = ""
			if m := nextHref.FindStringSubmatch(body); m != nil {
				path = strings.ReplaceAll(m[1], "&amp;", "&")
			}
		}
	}
	return out
}

// V (checks 16, 21): passwords and payment methods are never fetched or
// shown, and a row whose own DataType is not the page's kind is dropped.
func TestViewerOnlyFourTypes(t *testing.T) {
	buf := captureLog(t)
	e := newViewerEnv(t)
	key := e.dataKey()
	e.seedAll(key)
	markers := [][]byte{[]byte("PASSWORD-MARKER-77"), []byte("PAYMENT-MARKER-88"), []byte("MISFILED-MARKER-99")}
	named := func(m []byte) map[string]any {
		return map[string]any{
			"Name":          map[string]string{"S": string(m) + "-name"},
			"NonUniqueName": map[string]string{"S": string(m) + "-title"},
		}
	}
	pw := pbMsg(45873, pbMsg(1, pbStr(1, string(markers[0]))))
	pay := pbMsg(306270, pbStr(1, string(markers[1])))
	e.seed(nil, "pw-plain", 45873, 10, pw, named(markers[0]))
	e.seed(key, "pw-sealed", 45873, 11, pw, nil)
	e.seed(nil, "pay-plain", 306270, 12, pay, named(markers[1]))
	e.seed(key, "pay-sealed", 306270, 13, pay, nil)
	misfiled := bookmarkSpec("g-mis", topFolders[0].uuid, string(markers[2]), "https://misfiled.example/", false, nil)
	e.dyn.putDTM(testCID, "misfiled", 45873, "32904#14", 14, misfiled, named(markers[2]))

	for _, body := range e.allPages(e.sessionCookie()) {
		if l := leaks(body, append(markers, []byte("Payment methods"))...); len(l) > 0 {
			t.Errorf("a page holds %q", l)
		}
		if strings.Contains(body, "could not be shown") {
			t.Error("a dropped row was counted")
		}
	}
	for _, id := range []string{"pw-plain", "pw-sealed", "pay-plain", "pay-sealed"} {
		if e.dyn.askedFor(testCID, id) {
			t.Errorf("the table was asked for %s", id)
		}
	}
	if l := leaks(buf.String(), append(markers, key)...); len(l) > 0 {
		t.Errorf("the log holds %q", l)
	}
}

// V (checks 17, 21): rows that cannot be shown are counted once and never
// printed.
func TestViewerCouldNotBeShown(t *testing.T) {
	buf := captureLog(t)
	secret := []byte("HIDDEN-ROW-MARKER")
	spec := bookmarkSpec("g-h", topFolders[0].uuid, string(secret), "https://hidden.example/", false, nil)
	otherKey := bytes.Repeat([]byte{7}, dataKeySize)
	sealedOther := testSeal(otherKey, testCID, "sealed", nil, nil, spec)
	flipped := testSeal(otherKey, testCID, "flipped", nil, nil, spec)
	flipped[len(flipped)-1] ^= 1
	encrypted := cat(pbMsg(1, pbStr(1, "key"), pbStr(2, string(secret))), spec)
	missing := pbMsg(963985, pbStr(1, string(secret)))
	bad := [][]byte{sealedOther, flipped, encrypted, missing}

	seedBad := func(e *viewerEnv, key []byte) {
		e.dyn.put(testCID, "sealed", 32904, 1, sealedOther, nil)
		e.dyn.put(testCID, "flipped", 32904, 2, flipped, nil)
		e.dyn.put(testCID, "enc", 32904, 3, encrypted, nil)
		e.dyn.put(testCID, "missing", 32904, 4, missing, nil)
		e.seed(key, "good", 32904, 5, bookmarkSpec("g-ok", topFolders[0].uuid, "Shown", "https://ok.example/", false, nil), nil)
	}

	// No vault entry: every sealed row fails, unsealed rows show.
	e := newViewerEnv(t)
	seedBad(e, nil)
	body := e.get("/account/data/bookmarks", e.sessionCookie()).Body.String()
	if strings.Count(body, "could not be shown") != 1 || !strings.Contains(body, "4 items could not be shown.") || !strings.Contains(body, "Shown") {
		t.Errorf("no entry:\n%s", body)
	}
	if l := leaks(body, append(bad, secret)...); len(l) > 0 {
		t.Errorf("the page holds %q", l)
	}

	// With an entry: the same four rows (sealed under another key).
	e2 := newViewerEnv(t)
	key := e2.dataKey()
	seedBad(e2, key)
	body = e2.get("/account/data/bookmarks", e2.sessionCookie()).Body.String()
	if !strings.Contains(body, "4 items could not be shown.") || !strings.Contains(body, "Shown") {
		t.Errorf("with entry:\n%s", body)
	}
	if l := leaks(body, append(bad, secret)...); len(l) > 0 {
		t.Errorf("the page holds %q", l)
	}

	// None: no line.
	e3 := newViewerEnv(t)
	e3.seedAll(e3.dataKey())
	for _, p := range viewerPaths {
		if strings.Contains(e3.get(p, e3.sessionCookie()).Body.String(), "could not be shown") {
			t.Errorf("%s has the line with nothing hidden", p)
		}
	}
	if l := leaks(buf.String(), append(bad, secret, key, []byte("https://ok.example/"))...); len(l) > 0 {
		t.Errorf("the log holds %q", l)
	}
}

// V (checks 18, 19, 21): the 503 page.
func TestViewerUnavailable(t *testing.T) {
	buf := captureLog(t)
	cases := map[string]func(e *viewerEnv){
		"vault off": func(e *viewerEnv) { e.app.vault = offVault(e.path) },
		"entry does not open": func(e *viewerEnv) {
			e.vaultEnv.v.mu.Lock()
			ent := e.vaultEnv.v.file.Keys[testCID]
			ent.Wrapped = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 60))
			e.vaultEnv.v.file.Keys[testCID] = ent
			e.vaultEnv.v.mu.Unlock()
		},
		"table 500":    func(e *viewerEnv) { e.dyn.setStatus(http.StatusInternalServerError) },
		"table closed": func(e *viewerEnv) { e.dyn.srv.Close() },
		"no table": func(e *viewerEnv) {
			e.app.dynamo = nil
			v := newAppViewer(e.app)
			e.mux = http.NewServeMux()
			v.register(e.mux)
		},
	}
	for name, breakIt := range cases {
		e := newViewerEnv(t)
		key := e.dataKey()
		e.seedAll(key)
		breakIt(e)
		for _, p := range viewerPaths[1:] {
			rec := e.get(p, e.sessionCookie())
			body := rec.Body.String()
			if rec.Code != http.StatusServiceUnavailable || !strings.Contains(body, "Your synced data can’t be shown right now. Try again in a few minutes.") || strings.Contains(body, "<li>") {
				t.Errorf("%s %s: %d\n%s", name, p, rec.Code, body)
			}
			assertViewerHeaders(t, name+" "+p, rec)
		}
		if l := leaks(buf.String(), key); len(l) > 0 {
			t.Errorf("%s: the log holds the key", name)
		}
	}
	for _, s := range []string{"A bookmark", "A visit", "A tab", "To read", "https://bm.example/"} {
		if strings.Contains(buf.String(), s) {
			t.Errorf("the log holds %q", s)
		}
	}
}

// V (check 19): the CSP allows exactly the served style block.
func TestViewerCSP(t *testing.T) {
	e := newViewerEnv(t)
	body := e.get("/account/data", e.sessionCookie()).Body.String()
	m := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindAllStringSubmatch(body, -1)
	if len(m) != 1 {
		t.Fatalf("%d style blocks", len(m))
	}
	sum := sha256.Sum256([]byte(m[0][1]))
	if !strings.Contains(viewerCSP, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Fatalf("CSP %q does not hash the style block", viewerCSP)
	}
	if !strings.HasPrefix(viewerCSP, "default-src 'none';") || strings.Contains(viewerCSP, "script-src") || strings.Contains(viewerCSP, "unsafe-inline") {
		t.Fatalf("CSP %q", viewerCSP)
	}
}

// V (check 20): titles are escaped and only http(s) URLs with a host are links.
func TestViewerEscapingAndLinks(t *testing.T) {
	e := newViewerEnv(t)
	bar := topFolders[0].uuid
	e.seed(nil, "x", 32904, 1, bookmarkSpec("g-x", bar, "<script>alert(1)</script>", "https://x.example/", false, []byte{1}), nil)
	for i, u := range []string{"javascript:alert(1)", "data:text/html,x", "chrome://settings", "HTTPS://Example.com/", "https:///nohost"} {
		e.seed(nil, fmt.Sprintf("u%d", i), 32904, int64(2+i), bookmarkSpec(fmt.Sprintf("g-u%d", i), bar, fmt.Sprintf("Link %d", i), u, false, []byte{byte(2 + i)}), nil)
	}
	body := e.get("/account/data/bookmarks", e.sessionCookie()).Body.String()
	if strings.Contains(body, "<script") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("not escaped:\n%s", body)
	}
	anchors := regexp.MustCompile(`<a class="item"[^>]*>`).FindAllString(body, -1)
	if len(anchors) != 2 { // x.example and Example.com
		t.Fatalf("item links %q", anchors)
	}
	for _, a := range anchors {
		if !strings.Contains(a, `rel="noreferrer noopener"`) || strings.Contains(a, "target") {
			t.Errorf("anchor %s", a)
		}
	}
	if !strings.Contains(body, `href="HTTPS://Example.com/"`) {
		t.Error("the HTTPS link is missing")
	}
	for _, bad := range []string{`href="javascript`, `href="data:`, `href="chrome:`, `href="https:///nohost`} {
		if strings.Contains(body, bad) {
			t.Errorf("body has %s", bad)
		}
	}
	for _, text := range []string{"javascript:alert(1)", "chrome://settings"} {
		if !strings.Contains(body, text) {
			t.Errorf("%s is not shown as text", text)
		}
	}
}

// V (check 23): no text of the viewer says or implies the server cannot read
// synced data.
func TestViewerWording(t *testing.T) {
	banned := regexp.MustCompile(`(?i)end-to-end|e2e|zero-knowledge|passphrase|at rest|locked|only you|cannot read|can['’]t read`)
	files := map[string]string{
		"viewer.go":      readSource(t, "viewer.go"),
		"viewer_read.go": readSource(t, "viewer_read.go"),
		"ADR 0013":       readSource(t, "../docs/adr/0013-the-web-viewer-reads-the-sync-table-inside-identity.md"),
	}
	var viewerLines []string
	for _, line := range strings.Split(readSource(t, "../AGENTS.md"), "\n") {
		if strings.Contains(strings.ToLower(line), "viewer") {
			viewerLines = append(viewerLines, line)
		}
	}
	if len(viewerLines) == 0 {
		t.Error("AGENTS.md says nothing about the viewer")
	}
	files["AGENTS.md's viewer lines"] = strings.Join(viewerLines, "\n")
	for name, src := range files {
		if m := banned.FindString(src); m != "" {
			t.Errorf("%s says %q", name, m)
		}
	}
	if _, err := os.Stat("../docs/adr/0013-the-web-viewer-reads-the-sync-table-inside-identity.md"); err != nil {
		t.Error(err)
	}
}

// One account holds at most one read slot, so it cannot take both; another
// account still gets the second. A cancelled wait answers at once.
func TestViewerOneSlotPerAccount(t *testing.T) {
	v := &viewer{
		slots:    make(chan struct{}, viewerReadSlots),
		slotWait: 50 * time.Millisecond,
		reading:  map[string]chan struct{}{},
	}
	ctx := context.Background()
	relA, err := v.acquire(ctx, "a")
	if err != nil {
		t.Fatalf("first read for a: %v", err)
	}
	if _, err := v.acquire(ctx, "a"); err != errNoSlot {
		t.Fatalf("second read for a while the first runs: %v, want errNoSlot", err)
	}
	if len(v.slots) != 1 {
		t.Fatalf("a holds %d process slots, want 1", len(v.slots))
	}
	relB, err := v.acquire(ctx, "b")
	if err != nil {
		t.Fatalf("read for b while a reads: %v", err)
	}
	if _, err := v.acquire(ctx, "c"); err != errNoSlot {
		t.Fatalf("third account with both slots taken: %v, want errNoSlot", err)
	}
	if _, taken := v.reading["c"]; taken {
		t.Fatal("c still marked reading after it gave up")
	}

	// a's second read waits for its first to end, then runs.
	done := make(chan error, 1)
	go func() {
		rel, err := v.acquire(ctx, "a")
		if err == nil {
			rel()
		}
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	relA()
	if err := <-done; err != nil {
		t.Fatalf("a after its first read ended: %v", err)
	}

	relA2, err := v.acquire(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := v.acquire(cctx, "a"); err != errViewTimeout {
		t.Fatalf("cancelled wait: %v, want errViewTimeout", err)
	}
	relA2()
	relB()
	if len(v.slots) != 0 || len(v.reading) != 0 {
		t.Fatalf("after release: %d slots, %d accounts reading", len(v.slots), len(v.reading))
	}
}

// V: once the account's vault entry is marked sealed, a row without the
// magic is counted as could not be shown and none of it is printed, as
// go-sync's own response guard refuses it (ADR 0012).
func TestViewerSealedAccount(t *testing.T) {
	e := newViewerEnv(t)
	key := e.dataKey()
	e.seedAll(key)
	secret := "PLANTED-UNSEALED-ROW"
	e.seed(nil, "planted", 32904, 9, bookmarkSpec("g-p", topFolders[0].uuid, secret, "https://planted.example/", false, []byte{9}), nil)
	c := e.sessionCookie()
	if body := e.get("/account/data/bookmarks", c).Body.String(); !strings.Contains(body, secret) {
		t.Fatal("before the mark, an unsealed row is read as it is")
	}
	if err := e.v.markSealed(testCID); err != nil {
		t.Fatal(err)
	}
	body := e.get("/account/data/bookmarks", c).Body.String()
	if strings.Contains(body, secret) || strings.Contains(body, "planted.example") ||
		!strings.Contains(body, "1 item could not be shown.") || !strings.Contains(body, "A bookmark") {
		t.Fatalf("sealed account:\n%s", body)
	}
}

// V: HEAD answers the page's headers with no body, and reads neither the
// vault nor the table. Signed out, it is the same redirect as GET.
func TestViewerHead(t *testing.T) {
	e := newViewerEnv(t)
	e.seedAll(e.dataKey())
	c := e.sessionCookie()
	for _, p := range viewerPaths {
		e.calls = nil
		req := httptest.NewRequest(http.MethodHead, p, nil)
		req.AddCookie(c)
		rec := e.do(req)
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Errorf("HEAD %s: %d, %d bytes", p, rec.Code, rec.Body.Len())
		}
		assertViewerHeaders(t, "HEAD "+p, rec)
		for _, call := range e.calls {
			if call != "session" {
				t.Errorf("HEAD %s: %v", p, e.calls)
			}
		}
		rec = e.do(httptest.NewRequest(http.MethodHead, p, nil))
		if rec.Code != http.StatusFound {
			t.Errorf("signed-out HEAD %s: %d", p, rec.Code)
		}
	}
	if n := e.dyn.requests(); n != 0 {
		t.Fatalf("HEAD read the table %d times", n)
	}
}

// V: the list page's counts read the table under the account's read slot.
// While the account's one read runs, the page has no counts and reads
// nothing.
func TestViewerListUsesSlot(t *testing.T) {
	e := newViewerEnv(t)
	e.seedAll(e.dataKey())
	c := e.sessionCookie()
	e.view.slotWait = 20 * time.Millisecond
	release, err := e.view.acquire(context.Background(), testCID)
	if err != nil {
		t.Fatal(err)
	}
	rec := e.get("/account/data", c)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `class="scount"`) {
		t.Fatalf("list page while the account reads: %d\n%s", rec.Code, rec.Body)
	}
	if n := e.dyn.requests(); n != 0 {
		t.Fatalf("the list page read the table %d times without a slot", n)
	}
	release()
	if body := e.get("/account/data", c).Body.String(); !strings.Contains(body, `class="scount"`) {
		t.Fatal("no counts once the slot is free")
	}
	if len(e.view.reading) != 0 || len(e.view.slots) != 0 {
		t.Fatal("the list page kept its slot")
	}
}
