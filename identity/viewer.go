package main

// The web viewer (#31, ADR 0013, docs/design/sync-data-lock.md "Web sign-ins
// (#25) and the web viewer"): read-only pages at id.ngp.one/account/data that
// show a signed-in person's synced bookmarks, history, open tabs and reading
// list. GET only, no form and no script. Passwords, payment data and every
// other data type are never opened (viewer_read.go).
//
// Every page needs a live web sign-in (sessionXID). The vault is asked in
// process, only after that check, with Vault.Get, which never creates a key;
// never through the vault's HTTP routes. The list page asks for no key.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// historyClearedLine is Or's wording (2026-12-07): the history page says,
// always, that history cleared in NGP can still show here (ADR 0013).
const historyClearedLine = "History you clear in NGP can show here for up to 14 days."

const (
	viewerReadSlots   = 2
	viewerSlotWait    = 5 * time.Second
	viewerReadTimeout = 20 * time.Second
	viewerLoginPath   = "/login?next=/account/data"
)

// viewer holds the seams the handlers use; registerViewerRoutes fills them
// from the App and tests replace them.
type viewer struct {
	// session is the signed-in X id, or "" (App.sessionXID).
	session func(*http.Request) string
	// clearStale clears a sign-in cookie that no longer counts.
	clearStale func(http.ResponseWriter, *http.Request)
	// live reports whether xid's account exists with no deletion in progress.
	live func(xid string) bool
	// key is xid's data key from the vault, found = false with no entry, and
	// sealed when the entry is marked sealed. errNoUser means the account is
	// gone or being deleted.
	key func(xid string) (key []byte, sealed, found bool, err error)
	// summary is the account page's per-type row counts (dynamo.go); nil
	// when the table is not configured.
	summary func(clientID string) ([]TypeCount, error)
	// rows reads the table; nil when it is not configured.
	rows *syncReader

	// slots bounds the reads the whole process runs at once; reading holds
	// the ClientIDs with a read running, one each, so one account cannot take
	// every slot. slotWait is how long a request waits for both.
	slots    chan struct{}
	slotWait time.Duration
	readMu   sync.Mutex
	reading  map[string]chan struct{}
	now      func() time.Time
}

var errNoSlot = errors.New("no read slot came free")

// acquire waits up to slotWait for this account's one read and then for one
// of the process's slots. Both are let go by release.
func (v *viewer) acquire(ctx context.Context, clientID string) (release func(), err error) {
	timer := time.NewTimer(v.slotWait)
	defer timer.Stop()
	for {
		v.readMu.Lock()
		busy, taken := v.reading[clientID]
		if !taken {
			v.reading[clientID] = make(chan struct{})
		}
		v.readMu.Unlock()
		if !taken {
			break
		}
		select {
		case <-busy:
		case <-timer.C:
			return nil, errNoSlot
		case <-ctx.Done():
			return nil, errViewTimeout
		}
	}
	leaveAccount := func() {
		v.readMu.Lock()
		close(v.reading[clientID])
		delete(v.reading, clientID)
		v.readMu.Unlock()
	}
	select {
	case v.slots <- struct{}{}:
		return func() { <-v.slots; leaveAccount() }, nil
	case <-timer.C:
		leaveAccount()
		return nil, errNoSlot
	case <-ctx.Done():
		leaveAccount()
		return nil, errViewTimeout
	}
}

// registerViewerRoutes adds the viewer's pages to mux. Any method but GET
// (and HEAD) is 405, and any other path under /account/data/ is 404, both
// with the viewer's headers.
func registerViewerRoutes(mux *http.ServeMux, a *App) {
	newAppViewer(a).register(mux)
}

func (v *viewer) register(mux *http.ServeMux) {
	mux.HandleFunc("/account/data", v.handleList)
	mux.HandleFunc("/account/data/", v.handleKind)
}

func newAppViewer(a *App) *viewer {
	v := &viewer{
		session:    a.sessionXID,
		clearStale: a.clearStaleSession,
		live: func(xid string) bool {
			return a.store.WithClientID(syncClientID(xid), func(string) error { return nil }) == nil
		},
		key: func(xid string) ([]byte, bool, bool, error) {
			if a.vault == nil {
				return nil, false, false, errVaultOff
			}
			clientID := syncClientID(xid)
			var key []byte
			var sealed, found bool
			err := a.store.WithClientID(clientID, func(string) error {
				var err error
				key, sealed, found, err = a.vault.Get(clientID)
				return err
			})
			return key, sealed, found, err
		},
		slots:    make(chan struct{}, viewerReadSlots),
		slotWait: viewerSlotWait,
		reading:  map[string]chan struct{}{},
		now:      time.Now,
	}
	if a.dynamo != nil {
		v.summary = a.dynamo.SyncSummary
		v.rows = &syncReader{d: a.dynamo}
	}
	return v
}

// viewerHeaders go on every viewer answer, redirects and errors included.
func viewerHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", viewerCSP)
}

// start sets the headers and checks the method; false when it answered.
func (v *viewer) start(w http.ResponseWriter, r *http.Request) bool {
	viewerHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// signedIn returns the signed-in X id, or redirects to the login and returns "".
func (v *viewer) signedIn(w http.ResponseWriter, r *http.Request) string {
	xid := v.session(r)
	if xid == "" {
		v.clearStale(w, r)
		http.Redirect(w, r, viewerLoginPath, http.StatusFound)
	}
	return xid
}

type kindLink struct {
	Name  string
	Href  string
	Count int
}

func (v *viewer) handleList(w http.ResponseWriter, r *http.Request) {
	if !v.start(w, r) {
		return
	}
	xid := v.signedIn(w, r)
	if xid == "" {
		return
	}
	if !v.live(xid) {
		http.Redirect(w, r, viewerLoginPath, http.StatusFound)
		return
	}
	if r.Method == http.MethodHead {
		headOK(w)
		return
	}
	counts := map[string]int{}
	countsOK := false
	if v.summary != nil {
		// The counts read the table too, so they take the account's read
		// slot; without one the page has no counts.
		clientID := syncClientID(xid)
		ctx, cancel := context.WithTimeout(r.Context(), viewerReadTimeout)
		release, err := v.acquire(ctx, clientID)
		if err != nil {
			log.Printf("viewer: counts for %s: %v", clientID, err)
		} else if s, err := v.summary(clientID); err != nil {
			log.Printf("viewer: counts for %s: the sync table could not be read", clientID)
		} else {
			countsOK = true
			for _, t := range s {
				counts[t.Name] = t.Count
			}
		}
		if release != nil {
			release()
		}
		cancel()
	}
	view := viewerView{
		Title:    "Your synced data",
		Heading:  "Your synced data",
		Back:     "/account",
		BackText: "Your account",
		Notes:    []string{"Read-only. Passwords and payment details are not shown on the web."},
		CountsOK: countsOK,
	}
	for _, k := range viewKinds {
		view.Kinds = append(view.Kinds, kindLink{Name: k.name, Href: "/account/data/" + k.path, Count: counts[k.name]})
	}
	renderViewer(w, http.StatusOK, view)
}

func kindByPath(p string) *viewKind {
	for _, k := range viewKinds {
		if k.path == p {
			return k
		}
	}
	return nil
}

func (v *viewer) handleKind(w http.ResponseWriter, r *http.Request) {
	if !v.start(w, r) {
		return
	}
	k := kindByPath(strings.TrimPrefix(r.URL.Path, "/account/data/"))
	if k == nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	xid := v.signedIn(w, r)
	if xid == "" {
		return
	}
	clientID := syncClientID(xid)

	var after *rowKey
	pageN := 1
	q := r.URL.Query()
	if k == kindHistory || k == kindReadingList {
		if s := q.Get("after"); s != "" {
			key, err := decodeAfter(s)
			if err != nil {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			after = &key
		}
	} else if s := q.Get("page"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1000 {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		pageN = n
	}

	if r.Method == http.MethodHead {
		// HEAD reads neither the vault nor the table.
		if !v.live(xid) {
			http.Redirect(w, r, viewerLoginPath, http.StatusFound)
			return
		}
		headOK(w)
		return
	}

	if v.rows == nil {
		v.unavailable(w, k, clientID, errViewTable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), viewerReadTimeout)
	defer cancel()
	release, err := v.acquire(ctx, clientID)
	if err != nil {
		v.unavailable(w, k, clientID, err)
		return
	}
	defer release()

	key, sealed, found, err := v.key(xid)
	if errors.Is(err, errNoUser) {
		http.Redirect(w, r, viewerLoginPath, http.StatusFound)
		return
	}
	if err != nil {
		v.unavailable(w, k, clientID, err)
		return
	}
	if !found {
		key, sealed = nil, false // no vault entry: no row is sealed, or none opens
	}
	defer clear(key)

	op := rowOpener{clientID: clientID, key: key, sealed: sealed}
	page, err := v.rows.readKind(ctx, k, op, after, pageN, v.now())
	if errors.Is(err, errNoSuchPage) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if err != nil {
		v.unavailable(w, k, clientID, err)
		return
	}
	view := viewerView{
		Title:    k.name,
		Heading:  k.name,
		Back:     "/account/data",
		BackText: "Your synced data",
		Page:     &page,
	}
	if k == kindHistory {
		// Or's disclosure (2026-12-07, ADR 0013): go-sync keeps cleared
		// history until it expires, so this line is always shown, first.
		view.Notes = []string{historyClearedLine, "Sync keeps the last 14 days of history.", "Times are in UTC."}
	}
	if page.Hidden > 0 {
		view.Hidden = hiddenLine(page.Hidden)
	}
	if page.Truncated {
		limit := viewBookmarkCap
		if k == kindTabs {
			limit = viewTabsCap
		}
		view.Truncated = "Only the first " + thousands(limit) + " are shown."
	}
	if page.Next != "" {
		view.Next = "/account/data/" + k.path + "?" + page.Next
	}
	if page.Prev != "" {
		view.Prev = "/account/data/" + k.path + "?" + page.Prev
	}
	renderViewer(w, http.StatusOK, view)
}

// unavailable is the 503 page. The log names the kind, the ClientID and the
// error, which is one of this package's own and holds no row data.
func (v *viewer) unavailable(w http.ResponseWriter, k *viewKind, clientID string, err error) {
	log.Printf("viewer: %s for %s: %v", k.path, clientID, err)
	renderViewer(w, http.StatusServiceUnavailable, viewerView{
		Title:    k.name,
		Heading:  k.name,
		Back:     "/account/data",
		BackText: "Your synced data",
		Notes:    []string{"Your synced data can’t be shown right now. Try again in a few minutes."},
	})
}

// headOK answers a signed-in HEAD: the page's headers and no body, with no
// read of the vault or the table.
func headOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
}

func hiddenLine(n int) string {
	if n == 1 {
		return "1 item could not be shown."
	}
	return strconv.Itoa(n) + " items could not be shown."
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// safeLink reports whether raw may be a link: net/url parses it, its scheme is
// http or https in any case, and it has a host. Anything else is shown as text.
func safeLink(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return s == "http" || s == "https"
}

type viewerView struct {
	Title, Heading string
	Back, BackText string
	Notes          []string
	Kinds          []kindLink
	CountsOK       bool
	Page           *kindPage
	Hidden         string
	Truncated      string
	Next, Prev     string
}

func renderViewer(w http.ResponseWriter, code int, view viewerView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := viewerTmpl.Execute(w, view); err != nil {
		log.Printf("viewer: render: %v", err)
	}
}

// viewerStyle is the pages' one style block. The CSP allows exactly it, by
// its hash, and no other style or script.
const viewerStyle = `
  :root{ --ink:#1b1b1f; --mut:#6b6b74; --bg:#fafafa; --card:#fff; --line:#e4e4e8; --link:#0b57d0; }
  @media (prefers-color-scheme:dark){ :root{ --ink:#ececf0; --mut:#9a9aa4; --bg:#131316; --card:#1d1d22; --line:#33333b; --link:#8ab4f8; } }
  *{ box-sizing:border-box; margin:0; padding:0; }
  body{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }
  .wrap{ max-width:44rem; margin:0 auto; padding:2.5rem 1.25rem 4rem; }
  .back{ font-size:.9rem; margin-bottom:1rem; }
  a{ color:var(--link); }
  h1{ font-size:1.45rem; margin-bottom:.4rem; }
  h2{ font-size:.78rem; text-transform:uppercase; letter-spacing:.06em; color:var(--mut); margin:1.8rem 0 .6rem; }
  .note{ font-size:.92rem; color:var(--mut); margin-top:.4rem; }
  .card{ background:var(--card); border:1px solid var(--line); border-radius:14px; margin-top:1rem; }
  .list{ list-style:none; padding:.3rem 1.2rem; }
  .srow{ display:flex; justify-content:space-between; padding:.6rem 0; border-top:1px solid var(--line); text-decoration:none; color:var(--ink); }
  .srow:first-child{ border-top:none; }
  .scount{ color:var(--mut); font-weight:600; font-variant-numeric:tabular-nums; }
  .list li{ padding:.55rem 0; border-top:1px solid var(--line); overflow-wrap:anywhere; }
  .list li:first-child{ border-top:none; }
  .item{ font-weight:500; }
  .url, .meta{ display:block; font-size:.82rem; color:var(--mut); }
  nav{ display:flex; gap:1.2rem; margin-top:1.4rem; }
`

var viewerCSP = func() string {
	sum := sha256.Sum256([]byte(viewerStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}()

var viewerTmpl = template.Must(template.New("viewer").Parse(`<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
<title>{{.Title}} · NGP</title>
<style>` + viewerStyle + `</style>
<div class="wrap">
<p class="back"><a href="{{.Back}}">{{.BackText}}</a></p>
<h1>{{.Heading}}</h1>
{{range .Notes}}<p class="note">{{.}}</p>
{{end}}
{{- if .Kinds}}<div class="card list">
{{range .Kinds}}<a class="srow" href="{{.Href}}"><span>{{.Name}}</span>{{if $.CountsOK}}<span class="scount">{{.Count}}</span>{{end}}</a>
{{end}}</div>
{{end}}
{{- with .Page}}
{{- if $.Hidden}}<p class="note">{{$.Hidden}}</p>
{{end}}
{{- if $.Truncated}}<p class="note">{{$.Truncated}}</p>
{{end}}
{{- if .Empty}}<p class="note">Nothing here yet.</p>
{{end}}
{{- range .Groups}}{{if .Heading}}<h2>{{.Heading}}</h2>
{{end}}<ul class="card list">
{{range .Items}}<li>{{if .Link}}<a class="item" href="{{.URL}}" rel="noreferrer noopener">{{.Text}}</a>{{else}}<span class="item">{{.Text}}</span>{{end}}
{{- if and .URL (ne .Text .URL)}}<span class="url">{{.URL}}</span>{{end}}
{{- if .Meta}}<span class="meta">{{.Meta}}</span>{{end}}</li>
{{end}}</ul>
{{end}}
{{- end}}
{{- if or .Prev .Next}}<nav>{{if .Prev}}<a href="{{.Prev}}">Previous</a>{{end}}{{if .Next}}<a href="{{.Next}}">Next</a>{{end}}</nav>
{{end}}</div>
`))
