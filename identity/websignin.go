package main

// Web sign-ins on the account page (ADR 0014): each browser signed in to
// id.ngp.one is listed with its label and dates, and can be removed. Removing
// one deletes its record, so that browser is signed out on its next request.
//
//   POST /account/signin/remove      remove one (form field id = its key)
//   POST /account/signin/remove-all  Sign out everywhere: every web sign-in,
//                                    this one too; linked devices stay
//
// Both go through postAuth (session, origin, CSRF). The cookie itself is set
// and cleared only in session.go.

import (
	"log"
	"net/http"
	"strings"
	"time"
)

func (a *App) registerWebSignInRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /account/signin/remove", a.handleWebSignInRemove)
	mux.HandleFunc("POST /account/signin/remove-all", a.handleWebSignInRemoveAll)
}

// handleWebSignInRemove removes one of the account's web sign-ins. Removing
// the current one also clears the cookie and goes to /login; any other goes
// back to /account. An id that is not this account's removes nothing.
func (a *App) handleWebSignInRemove(w http.ResponseWriter, r *http.Request) {
	xid, ok := a.postAuth(w, r)
	if !ok {
		return
	}
	target := r.PostForm.Get("id")
	current, _, _ := a.currentWebSignIn(r)
	if _, err := a.store.RemoveWebSignIn(xid, target); err != nil {
		log.Printf("remove web sign-in: %v", err)
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	if target == current {
		a.clearSession(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// handleWebSignInRemoveAll is Sign out everywhere: every web sign-in of the
// account, this one included. It does not touch linked devices.
func (a *App) handleWebSignInRemoveAll(w http.ResponseWriter, r *http.Request) {
	xid, ok := a.postAuth(w, r)
	if !ok {
		return
	}
	if _, err := a.store.RemoveAllWebSignIns(xid); err != nil {
		log.Printf("remove all web sign-ins: %v", err)
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	a.clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// webSignInView is one row of the account page's Web sign-ins.
type webSignInView struct {
	ID       string // the record's key (the hash of the sign-in ID), the Remove target
	Label    string
	SignedIn string
	LastUsed string
	Current  bool // this browser
}

// webSignInViews is the account's web sign-ins for the page; current is the
// key of the request's own.
func (a *App) webSignInViews(xid, current string) []webSignInView {
	var out []webSignInView
	for _, s := range a.store.ListWebSignIns(xid) {
		last := s.LastUsed
		if d, err := time.Parse(dayLayout, s.LastUsed); err == nil {
			last = d.Format("Jan 2, 2006")
		}
		out = append(out, webSignInView{
			ID:       s.Key,
			Label:    s.Label,
			SignedIn: s.LoginAt.UTC().Format("Jan 2, 2006"),
			LastUsed: last,
			Current:  s.Key == current,
		})
	}
	return out
}

// browserLabel names a browser from its User-Agent, as "<browser>" or
// "<browser> on <OS>". It returns nothing outside these sets, so a record
// never holds any part of the User-Agent itself (ADR 0014):
//
//	browser: Chrome, Safari, Firefox, Edge, Opera, or "Web browser"
//	OS:      macOS, Windows, Linux, Android, iOS, ChromeOS, or left out
func browserLabel(ua string) string {
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(ua, s) {
				return true
			}
		}
		return false
	}
	browser := "Web browser"
	switch {
	case has("Edg/", "Edge/", "EdgA/", "EdgiOS/"):
		browser = "Edge"
	case has("OPR/", "Opera", "OPiOS/", "OPT/"):
		browser = "Opera"
	case has("Firefox/", "FxiOS/"):
		browser = "Firefox"
	case has("Chrome/", "CriOS/", "Chromium/"):
		browser = "Chrome"
	case has("Safari/") && has("Version/"):
		browser = "Safari"
	}
	os := ""
	switch {
	case has("iPhone", "iPad", "iPod"):
		os = "iOS"
	case has("Android"):
		os = "Android"
	case has("CrOS"):
		os = "ChromeOS"
	case has("Windows"):
		os = "Windows"
	case has("Macintosh", "Mac OS X"):
		os = "macOS"
	case has("Linux", "X11"):
		os = "Linux"
	}
	if os == "" {
		return browser
	}
	return browser + " on " + os
}
