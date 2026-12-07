package main

// Delete my account (ADR 0008). One confirmed POST, in this order:
//
//   1. every device of the account is signed out: refresh tokens, link codes,
//      pending phone requests;
//   2. go-sync wipes the account's synced data, through its admin endpoint
//      (gosync/0002-ngp-account-delete.patch), and from then on refuses every
//      access token issued before the wipe;
//   3. only when go-sync answers 200: the account's vault entry is destroyed,
//      so its data key is gone (vault.go, ADR 0010);
//   4. only when that succeeds: the user record and any refresh token are
//      deleted, and the session cleared.
//
// A failed wipe leaves the user record, the session and the vault entry, with
// the devices already signed out, and a retry is safe. So does a failed
// destroy: the wipe and the destroy both succeed again on the retry. Identity never writes the sync table: go-sync
// stays its only writer, and identity/dynamo.go stays read-only.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	// syncAdminTimeout is under go-sync's 30-second write timeout on the admin
	// listener, so identity gives up before go-sync would cut the answer off.
	syncAdminTimeout = 25 * time.Second
	syncAdminPath    = "/admin/account/delete"
)

// syncAdminClient calls go-sync's account-deletion endpoint on the backend
// network (SYNC_ADMIN_URL, http://gosync-backend:8296, ADR 0018) with SYNC_ADMIN_SECRET.
type syncAdminClient struct {
	url    string
	secret string
	http   *http.Client
}

// newSyncAdminFromEnv returns the client, or nil when SYNC_ADMIN_URL or
// SYNC_ADMIN_SECRET is unset: then Delete my account answers 503 and changes
// nothing.
func newSyncAdminFromEnv() *syncAdminClient {
	u := strings.TrimRight(os.Getenv("SYNC_ADMIN_URL"), "/")
	s := os.Getenv("SYNC_ADMIN_SECRET")
	if u == "" || s == "" {
		log.Printf("account deletion disabled: SYNC_ADMIN_URL and SYNC_ADMIN_SECRET are not both set")
		return nil
	}
	return &syncAdminClient{url: u, secret: s, http: &http.Client{Timeout: syncAdminTimeout}}
}

// deleteAccount asks go-sync to wipe x:<xid>. Anything but a 200 is an error.
// Errors name no account: they are logged.
func (c *syncAdminClient) deleteAccount(ctx context.Context, xid string) error {
	body, err := json.Marshal(map[string]string{"account_id": "x:" + xid})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+syncAdminPath, bytes.NewReader(body))
	if err != nil {
		return errors.New("bad SYNC_ADMIN_URL")
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("go-sync unreachable")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("go-sync answered %d", resp.StatusCode)
	}
	return nil
}

func (a *App) registerAccountDeleteRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /account/delete", a.handleAccountDeleteConfirm)
	mux.HandleFunc("POST /account/delete", a.handleAccountDelete)
	mux.HandleFunc("GET /account/deleted", handleAccountDeleted)
}

// handleAccountDeleteConfirm is the confirmation step: what is deleted, that
// it cannot be undone, and the one form that deletes.
func (a *App) handleAccountDeleteConfirm(w http.ResponseWriter, r *http.Request) {
	xid := a.sessionXID(r) // no user record, or an earlier account's session: ""
	if xid == "" {
		a.clearStaleSession(w, r)
		http.Redirect(w, r, "/login?next=/account/delete", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = accountDeleteTmpl.Execute(w, map[string]string{"CSRF": a.csrfToken(xid)})
}

func (a *App) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	xid, ok := a.postAuth(w, r)
	if !ok {
		return
	}
	if a.syncAdmin == nil {
		log.Printf("account deletion refused: not configured")
		writeDeletePage(w, http.StatusServiceUnavailable, accountDeleteUnavailableTmpl)
		return
	}

	// From here until this request ends, no refresh or access token is issued
	// for the account (Store.BeginDelete): a browser link code taken just
	// before the delete cannot mint a token whose iat is after go-sync's marker.
	a.store.BeginDelete(xid)
	defer a.store.EndDelete(xid)

	// 1. Sign every device out. No store or HTTP call is made under a.mu here.
	if _, err := a.store.RevokeAllDevices(xid); err != nil {
		log.Printf("account deletion: revoke devices: %v", err)
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	a.dropLinkCodes(xid)
	a.cancelPendingLinks(xid)

	// 2. Wipe the synced data.
	ctx, cancel := context.WithTimeout(r.Context(), syncAdminTimeout)
	defer cancel()
	if err := a.syncAdmin.deleteAccount(ctx, xid); err != nil {
		log.Printf("account deletion failed at the sync wipe: %v", err)
		writeDeletePage(w, http.StatusBadGateway, accountDeleteFailedTmpl)
		return
	}

	// 3. The data key. The destroy needs no master key: an off vault still
	// edits the file. No entry is success, so a retry after a failed record
	// save gets past it.
	if err := a.vaultForDelete().Destroy(syncClientID(xid)); err != nil {
		log.Printf("account deletion: destroy vault entry: %v", err)
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}

	// 4. The account record, then the session. A failed save leaves the record
	// and the session as they were (Store.DeleteAccount), so the same POST can
	// be sent again; go-sync answers 200 to a second wipe.
	if err := a.store.DeleteAccount(xid); err != nil {
		log.Printf("account deletion: delete record: %v", err)
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	a.dropLinkCodes(xid)
	a.cancelPendingLinks(xid)
	a.clearSession(w)
	log.Printf("account deleted")
	http.Redirect(w, r, "/account/deleted", http.StatusSeeOther)
}

// vaultForDelete is the vault, or, where none was opened (tests that build an
// App by hand), an off vault on the file beside the store's.
func (a *App) vaultForDelete() *Vault {
	if a.vault != nil {
		return a.vault
	}
	return offVault(vaultPathFor(a.store.path))
}

// handleAccountDeleted reads no session and names no one.
func handleAccountDeleted(w http.ResponseWriter, _ *http.Request) {
	writeDeletePage(w, http.StatusOK, accountDeletedTmpl)
}

func writeDeletePage(w http.ResponseWriter, code int, t *template.Template) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = t.Execute(w, nil)
}

// deleteStyle adds the danger button and the list to the account pages' look.
const deleteStyle = `<style>
  :root{ --danger:#c0362c; }
  @media (prefers-color-scheme:dark){ :root{ --danger:#ff6a5e; } }
  ul{ margin:.5rem 0 .2rem 1.2rem; }
  li{ margin:.25rem 0; }
  button.danger{ color:#fff; background:var(--danger); border-color:var(--danger); }
</style>`

const deleteHead = `<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
`

var accountDeleteTmpl = template.Must(template.New("account-delete").Parse(deleteHead +
	`<title>Delete your NGP account?</title>
` + pageStyle + deleteStyle + `
<div class="wrap">
  <h1>Delete your NGP account?</h1>
  <div class="card">
    <p>This permanently deletes:</p>
    <ul>
      <li>Your account record: your X id, handle, picture link and join date.</li>
      <li>Every linked device. Each one is signed out and stops syncing.</li>
      <li>All your synced data on sync.ngp.one.</li>
    </ul>
    <p class="note">This can&rsquo;t be undone. Data already on your own devices stays there. Signing in with X again starts a new, empty account.</p>
    <form method="post" action="/account/delete">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <button class="danger" type="submit">Delete my account permanently</button>
    </form>
  </div>
  <p class="back"><a href="/account">Cancel</a></p>
</div>
`))

var accountDeletedTmpl = template.Must(template.New("account-deleted").Parse(deleteHead +
	`<title>Your account was deleted · NGP</title>
` + pageStyle + `
<div class="wrap">
  <h1>Your account was deleted</h1>
  <div class="card">
    <p>Your account record, your linked devices and your synced data on sync.ngp.one are deleted. Data on your own devices is still there.</p>
  </div>
</div>
`))

var accountDeleteFailedTmpl = template.Must(template.New("account-delete-failed").Parse(deleteHead +
	`<title>Delete my account · NGP</title>
` + pageStyle + `
<div class="wrap">
  <h1>Delete my account</h1>
  <div class="card">
    <p>We couldn&rsquo;t delete your account. Your devices were signed out, but your account is still here. <a href="/account/delete">Try again</a>.</p>
  </div>
</div>
`))

var accountDeleteUnavailableTmpl = template.Must(template.New("account-delete-unavailable").Parse(deleteHead +
	`<title>Delete my account · NGP</title>
` + pageStyle + `
<div class="wrap">
  <h1>Delete my account</h1>
  <div class="card">
    <p>Account deletion isn&rsquo;t available right now. Nothing was changed.</p>
  </div>
  <p class="back"><a href="/account">Back to your account</a></p>
</div>
`))
