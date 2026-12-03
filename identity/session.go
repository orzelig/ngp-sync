package main

// The web sign-in for id.ngp.one (ADR 0014). Each sign-in is a record in the
// store (Store.WebSignIns); the cookie carries only its random ID and login
// time, HMAC-signed with the shared secret. A cookie whose record is gone is
// signed out, so Log out, Remove and Sign out everywhere need no secret
// rotation. This is separate from the sync access JWTs: it only gates the
// id.ngp.one account UI, never the sync server.
//
// This is the one file that sets a cookie: one cookie, host-only, and nothing
// else (a test reads every other file for SetCookie and Set-Cookie).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// webSessionCookieHost is the cookie's name under https: the __Host-
	// prefix makes the browser keep it Secure, Path=/ and host-only.
	webSessionCookieHost = "__Host-ngp_session"
	// webSessionCookiePlain is its name on a plain-http local stack, where
	// browsers refuse the __Host- prefix. It is also the name of the cookies
	// from before ADR 0014, which withSession expires under https.
	webSessionCookiePlain = "ngp_session"
	// webSessionLifetime is the cookie's Max-Age, renewed at most daily while
	// it is in use: the browsers' cap (Chrome: 400 days).
	webSessionLifetime = 400 * 24 * time.Hour
)

// sessionCookieName is the sign-in cookie's name for this base URL.
func (a *App) sessionCookieName() string {
	if a.secureCookies() {
		return webSessionCookieHost
	}
	return webSessionCookiePlain
}

func (a *App) sessionSig(msg string) string {
	mac := hmac.New(sha256.New, a.cfg.JWTSecret)
	mac.Write([]byte("ngp-web-signin|" + msg))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// signSession returns "<b64url(msg)>.<b64url(sig)>", msg = "<sign-in ID>|<login unix>".
func (a *App) signSession(id string, loginAt int64) string {
	msg := id + "|" + strconv.FormatInt(loginAt, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(msg)) + "." + a.sessionSig(msg)
}

// secureCookies is true in production (https base URL); false lets local http
// dev set the cookie.
func (a *App) secureCookies() bool { return strings.HasPrefix(a.cfg.BaseURL, "https://") }

// writeCookie adds c to the response, first removing any earlier Set-Cookie
// line of the same name, so a response never sets one name twice.
func writeCookie(w http.ResponseWriter, c *http.Cookie) {
	h := w.Header()
	lines := h.Values("Set-Cookie")
	h.Del("Set-Cookie")
	for _, line := range lines {
		if name, _, _ := strings.Cut(line, "="); strings.TrimSpace(name) != c.Name {
			h.Add("Set-Cookie", line)
		}
	}
	if v := c.String(); v != "" {
		h.Add("Set-Cookie", v)
	}
}

// putSessionCookie sets the sign-in cookie to value, with a fresh lifetime.
func (a *App) putSessionCookie(w http.ResponseWriter, value string) {
	writeCookie(w, &http.Cookie{
		Name:     a.sessionCookieName(),
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secureCookies(),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(webSessionLifetime),
		MaxAge:   int(webSessionLifetime / time.Second),
	})
}

// setSession signs xid in in this browser: a new web sign-in record, labelled
// from the request's User-Agent, and its cookie. When the request already
// carries a valid sign-in of xid, the new one replaces it, so signing in again
// in the same browser does not add a sign-in. On an error (a failed save, or
// no user record) no cookie is set.
func (a *App) setSession(w http.ResponseWriter, r *http.Request, xid string) error {
	replace := ""
	if key, rec, ok := a.currentWebSignIn(r); ok && rec.XID == xid {
		replace = key
	}
	id, loginAt, err := a.store.CreateWebSignIn(xid, browserLabel(r.UserAgent()), replace)
	if err != nil {
		return err
	}
	a.putSessionCookie(w, a.signSession(id, loginAt.Unix()))
	return nil
}

// clearSession expires the sign-in cookie. It does not touch the record.
func (a *App) clearSession(w http.ResponseWriter) {
	writeCookie(w, &http.Cookie{
		Name:     a.sessionCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secureCookies(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// sessionXID returns the signed-in X id from the sign-in cookie, or "" if it
// is missing or tampered with, its record is gone or idle, its login time is
// not the record's, or it is not a sign-in of the account that exists now
// (currentAccount). Every page and POST that reads a session goes through
// here. It writes nothing: renewal is withSession's.
func (a *App) sessionXID(r *http.Request) string {
	_, rec, ok := a.currentWebSignIn(r)
	if !ok {
		return ""
	}
	return rec.XID
}

// currentWebSignIn is the request's web sign-in, with every check sessionXID
// makes: its key (the hash of its ID) and its record.
func (a *App) currentWebSignIn(r *http.Request) (key string, rec WebSignIn, ok bool) {
	id, loginAt, ok := a.sessionCookieValue(r)
	if !ok {
		return "", WebSignIn{}, false
	}
	key = hashToken(id)
	rec, ok = a.store.WebSignIn(key)
	if !ok || rec.LoginAt.Unix() != loginAt || !a.currentAccount(rec.XID, loginAt) {
		return "", WebSignIn{}, false
	}
	return key, rec, true
}

// sessionCookieValue reads the sign-in cookie: the sign-in ID and the login
// time it was signed with. ok is false when the cookie is missing, malformed
// or tampered with, or is in the format from before ADR 0014 (signed under
// another prefix). It does not look at the store.
func (a *App) sessionCookieValue(r *http.Request) (id string, loginAt int64, ok bool) {
	c, err := r.Cookie(a.sessionCookieName())
	if err != nil {
		return "", 0, false
	}
	b64, sig, found := strings.Cut(c.Value, ".")
	if !found {
		return "", 0, false
	}
	msgB, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return "", 0, false
	}
	msg := string(msgB)
	if !hmac.Equal([]byte(a.sessionSig(msg)), []byte(sig)) {
		return "", 0, false
	}
	id, at, found := strings.Cut(msg, "|")
	if !found || id == "" {
		return "", 0, false
	}
	loginAt, err = strconv.ParseInt(at, 10, 64)
	if err != nil {
		return "", 0, false
	}
	return id, loginAt, true
}

// withSession wraps every route. When the request carries a valid sign-in,
// its last-used day moves to today and, when the day changed, the cookie is
// set again with the same value and a fresh webSessionLifetime: at most once a
// day, and the login time never moves. Under https it also expires a leftover
// ngp_session, so the browser holds one cookie. A failed save is logged and
// the request goes on, without a renewal.
//
// A response that carries a cookie set here is never cacheable: the wrapper
// forces Cache-Control: private, no-store as the header is sent, so a
// handler's own Cache-Control (GET /avatar/{xid} is public for a day) cannot
// put a working sign-in into a shared cache. A response with no cookie from
// here keeps the handler's Cache-Control.
func (a *App) withSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setCookie := false
		if key, _, ok := a.currentWebSignIn(r); ok {
			changed, err := a.store.TouchWebSignIn(key)
			if err != nil {
				log.Printf("web sign-in touch: %v", err)
			} else if changed {
				if c, err := r.Cookie(a.sessionCookieName()); err == nil {
					a.putSessionCookie(w, c.Value)
					setCookie = true
				}
			}
		}
		if a.sessionCookieName() != webSessionCookiePlain {
			if _, err := r.Cookie(webSessionCookiePlain); err == nil {
				writeCookie(w, &http.Cookie{
					Name:     webSessionCookiePlain,
					Value:    "",
					Path:     "/",
					HttpOnly: true,
					Secure:   true,
					SameSite: http.SameSiteLaxMode,
					MaxAge:   -1,
				})
				setCookie = true
			}
		}
		if !setCookie {
			next.ServeHTTP(w, r)
			return
		}
		nw := &noStoreWriter{ResponseWriter: w}
		next.ServeHTTP(nw, r)
		nw.force() // a handler that wrote nothing: the server sends this header
	})
}

// noStoreWriter forces Cache-Control: private, no-store on the response as
// its header is sent, whether WriteHeader or Write sends it, and when the
// handler sent nothing at all.
type noStoreWriter struct {
	http.ResponseWriter
	sent bool
}

func (w *noStoreWriter) force() {
	if !w.sent {
		w.ResponseWriter.Header().Set("Cache-Control", "private, no-store")
	}
}

func (w *noStoreWriter) WriteHeader(code int) {
	w.force()
	if code >= 200 { // a 1xx is informational; the final header is still to come
		w.sent = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *noStoreWriter) Write(b []byte) (int, error) {
	w.force()
	w.sent = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *noStoreWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// currentAccount reports whether a session or access token for xid, issued at
// issuedAt (unix seconds), belongs to the account that exists now: xid has a
// user record, and the credential is no older than that record's CreatedAt,
// compared in whole seconds. Access tokens are stateless and outlive a
// deleted account (ADR 0008); without the CreatedAt check, the person's next X
// sign-in, which makes a new record, would bring every older token of theirs
// back to life. Web sign-ins are deleted with the account (ADR 0014) and are
// checked here as well.
func (a *App) currentAccount(xid string, issuedAt int64) bool {
	u, ok := a.store.GetUser(xid)
	return ok && issuedAt >= u.CreatedAt.Unix()
}

// clearStaleSession clears a sign-in cookie that is present but no longer
// valid, so the browser stops sending it.
func (a *App) clearStaleSession(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(a.sessionCookieName()); err == nil {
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
// ("", false). A cookie whose web sign-in is gone, or of a deleted account,
// is no session (sessionXID): its cookie is cleared.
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
