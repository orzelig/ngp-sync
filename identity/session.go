package main

// Stateless signed-cookie web session for the account page. The cookie itself
// is the session (HMAC-signed with the shared secret); no server storage. This
// is separate from the sync access JWTs — it only gates the id.ngp.one account
// UI, never the sync server.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	sessionCookieName = "ngp_session"
	sessionTTL        = 30 * 24 * time.Hour
)

func (a *App) sessionSig(msg string) string {
	mac := hmac.New(sha256.New, a.cfg.JWTSecret)
	mac.Write([]byte("ngp-web-session|" + msg))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// signSession returns "<b64url(msg)>.<b64url(sig)>", msg = "<xid>|<exp-unix>".
func (a *App) signSession(xid string, exp int64) string {
	msg := xid + "|" + strconv.FormatInt(exp, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(msg)) + "." + a.sessionSig(msg)
}

// secureCookies is true in production (https base URL); false lets local http
// dev set the cookie.
func (a *App) secureCookies() bool { return strings.HasPrefix(a.cfg.BaseURL, "https://") }

func (a *App) setSession(w http.ResponseWriter, xid string) {
	exp := time.Now().Add(sessionTTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    a.signSession(xid, exp),
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secureCookies(),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(exp, 0),
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (a *App) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// sessionXID returns the signed-in X id from the session cookie, or "" if it is
// missing, tampered with, or expired, or if it is not a session of the account
// that exists now (currentAccount). Every page and POST that reads a session
// goes through here.
func (a *App) sessionXID(r *http.Request) string {
	xid, issuedAt, ok := a.sessionCookieClaims(r)
	if !ok || !a.currentAccount(xid, issuedAt) {
		return ""
	}
	return xid
}

// sessionCookieClaims reads the session cookie: the X id and when it was issued
// (the cookie is set only at login, expiring sessionTTL later, so its issue
// time is that expiry minus sessionTTL, in whole seconds). ok is false when the
// cookie is missing, tampered with, or expired. It does not look at the store.
func (a *App) sessionCookieClaims(r *http.Request) (xid string, issuedAt int64, ok bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return "", 0, false
	}
	dot := strings.IndexByte(c.Value, '.')
	if dot < 0 {
		return "", 0, false
	}
	msgB, err := base64.RawURLEncoding.DecodeString(c.Value[:dot])
	if err != nil {
		return "", 0, false
	}
	msg := string(msgB)
	if !hmac.Equal([]byte(a.sessionSig(msg)), []byte(c.Value[dot+1:])) {
		return "", 0, false
	}
	bar := strings.IndexByte(msg, '|')
	if bar < 0 {
		return "", 0, false
	}
	exp, err := strconv.ParseInt(msg[bar+1:], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", 0, false
	}
	return msg[:bar], exp - int64(sessionTTL/time.Second), true
}

// currentAccount reports whether a session or access token for xid, issued at
// issuedAt (unix seconds), belongs to the account that exists now: xid has a
// user record, and the credential is no older than that record's CreatedAt,
// compared in whole seconds. Sessions and access tokens are stateless and
// outlive a deleted account (ADR 0008); without the CreatedAt check, the
// person's next X sign-in, which makes a new record, would bring every older
// cookie and token of theirs back to life.
func (a *App) currentAccount(xid string, issuedAt int64) bool {
	u, ok := a.store.GetUser(xid)
	return ok && issuedAt >= u.CreatedAt.Unix()
}

// clearStaleSession clears a session cookie that is present but no longer
// valid, so the browser stops sending it.
func (a *App) clearStaleSession(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(sessionCookieName); err == nil {
		a.clearSession(w)
	}
}

// csrfToken is a stable per-account token tied to the signing secret, embedded
// in account forms and required on every state-changing POST.
func (a *App) csrfToken(xid string) string {
	mac := hmac.New(sha256.New, a.cfg.JWTSecret)
	mac.Write([]byte("ngp-web-csrf|" + xid))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *App) checkCSRF(xid, token string) bool {
	return token != "" && hmac.Equal([]byte(a.csrfToken(xid)), []byte(token))
}

// sameOrigin is a defense-in-depth check on state-changing POSTs: Origin must
// equal our base origin exactly (ADR 0006). With no Origin, the Referer's
// scheme and host must equal it. Never a prefix test: https://id.ngp.one.evil.com
// and https://id.ngp.one:8443 are other origins.
func (a *App) sameOrigin(r *http.Request) bool {
	base := urlOrigin(a.cfg.BaseURL)
	if base == "" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o == base
	}
	ref := r.Header.Get("Referer")
	return ref != "" && urlOrigin(ref) == base
}

// urlOrigin is the lower-cased "scheme://host[:port]" of an absolute http(s)
// URL, or "" when it is not one.
func urlOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// postAuth validates session + origin + CSRF for a state-changing POST and
// returns the signed-in xid. On failure it writes the response and returns
// ("", false). A session of a deleted account, or of an earlier account of the
// same X id, is no session (sessionXID, ADR 0008): its cookie is cleared.
func (a *App) postAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	xid := a.sessionXID(r)
	if xid == "" {
		a.clearStaleSession(w, r)
		http.Redirect(w, r, "/login", http.StatusFound)
		return "", false
	}
	if !a.sameOrigin(r) {
		http.Error(w, "bad origin", http.StatusForbidden)
		return "", false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return "", false
	}
	if !a.checkCSRF(xid, r.PostForm.Get("csrf")) {
		http.Error(w, "bad csrf", http.StatusForbidden)
		return "", false
	}
	return xid, true
}
