package main

// The vault's routes (ADR 0010, ADR 0015, docs/design/sync-data-lock.md "The
// unwrap contract"), on their own listener, VAULT_ADDR (default :8302), which
// is on the compose network only: never published, never proxied by Caddy.
//
//	POST /vault/unwrap  Bearer VAULT_INTERNAL_SECRET, {"token"}     → 200 {"client_id","key","expires_in","sealed"}
//	POST /vault/create  Bearer SYNC_ADMIN_SECRET,     {"client_id"} → 201 {"key"} | 409 (nothing, ever) | 404
//	POST /vault/sealed  Bearer VAULT_INTERNAL_SECRET, {"token"}     → 204
//	                    Bearer SYNC_ADMIN_SECRET,     {"client_id"} → 204 | 404 account | 404 entry
//
// Every answer has Cache-Control: no-store; a refusal's body is
// {"error":"<word>"} and never has a key. Logs name the route, the answer and,
// once a token has checked out, the ClientID: never a header, a body, a token,
// a key or a secret.

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	vaultBodyMax   = 4096
	unwrapMaxCache = 900 // seconds go-sync may keep a key
	// gosyncUnwrapWait mirrors UnwrapTimeout in gosync/0003-ngp-seal.patch: how
	// long go-sync waits for /vault/unwrap and /vault/create. It is not set
	// here; a test reads it from the patch and checks the order
	// vaultProbeTimeout + 5 s <= gosyncUnwrapWait < vaultWriteTimeout.
	gosyncUnwrapWait = 25 * time.Second
	// vaultWriteTimeout is the vault server's WriteTimeout. It stays above
	// go-sync's 25 s wait, so an answer go-sync still waits for is never cut
	// off, and 10 s above vaultProbeTimeout, so a probe out of time still
	// answers its 503.
	vaultWriteTimeout = 30 * time.Second
)

var clientIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// vaultServer serves the vault's routes for one App and its vault.
type vaultServer struct {
	a *App
	v *Vault
}

// startVaultFromEnv opens the vault from the environment, starts its listener
// and returns it, ready or off; identity runs either way.
func startVaultFromEnv(app *App) *Vault {
	var probe probeFunc
	if d := app.dynamo; d != nil {
		probe = func(ctx context.Context, clientID string, from json.RawMessage) (bool, json.RawMessage, error) {
			return probeSealedRows(ctx, d, clientID, from)
		}
	}
	v := openVault(vaultConfig{
		Path:           vaultPathFor(app.cfg.DataFile),
		Master:         os.Getenv("VAULT_MASTER_KEY"),
		MasterOld:      os.Getenv("VAULT_MASTER_KEY_OLD"),
		InternalSecret: os.Getenv("VAULT_INTERNAL_SECRET"),
		JWTSecret:      string(app.cfg.JWTSecret),
		AdminSecret:    os.Getenv("SYNC_ADMIN_SECRET"),
		Probe:          probe,
	})
	addr := envOr("VAULT_ADDR", ":8302")
	srv := &http.Server{
		Addr:              addr,
		Handler:           (&vaultServer{a: app, v: v}).mux(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      vaultWriteTimeout,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		log.Printf("vault listening on %s (compose network only)", addr)
		if err := srv.ListenAndServe(); err != nil {
			log.Printf("vault listener stopped: %v", err)
		}
	}()
	return v
}

// mux answers only the three routes; any other path is 404. They are
// registered without a method so each handler answers 405 itself, first.
func (s *vaultServer) mux() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("/vault/unwrap", s.handleUnwrap)
	m.HandleFunc("/vault/create", s.handleCreate)
	m.HandleFunc("/vault/sealed", s.handleSealed)
	return m
}

// bearerIs compares the Authorization header with "Bearer <secret>" in
// constant time. An unset secret matches nothing.
func bearerIs(r *http.Request, secret string) bool {
	if secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) == 1
}

// vaultBody is either form of request body; which fields are present matters.
type vaultBody struct {
	Token    *string `json:"token"`
	ClientID *string `json:"client_id"`
}

// readVaultBody reads at most vaultBodyMax bytes of one JSON object.
func readVaultBody(w http.ResponseWriter, r *http.Request) (vaultBody, bool) {
	var b vaultBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, vaultBodyMax))
	if err := dec.Decode(&b); err != nil {
		return b, false
	}
	// Exactly one value: anything after it but whitespace, a second
	// object or stray bytes, is not that JSON.
	if _, err := dec.Token(); err != io.EOF {
		return b, false
	}
	return b, true
}

func (b vaultBody) tokenForm() (string, bool) {
	if b.Token == nil || *b.Token == "" || b.ClientID != nil {
		return "", false
	}
	return *b.Token, true
}

func (b vaultBody) clientIDForm() (string, bool) {
	if b.ClientID == nil || !clientIDRe.MatchString(*b.ClientID) || b.Token != nil {
		return "", false
	}
	return *b.ClientID, true
}

// refuse answers a refusal and logs it.
func refuse(w http.ResponseWriter, route string, code int, word, clientID string) {
	if clientID != "" {
		log.Printf("vault: %s %d %s client=%s", route, code, word, clientID)
	} else {
		log.Printf("vault: %s %d %s", route, code, word)
	}
	if code == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
	}
	if code == http.StatusConflict { // create's 409 returns nothing, ever
		w.WriteHeader(code)
		return
	}
	jsonError(w, code, word)
}

// signInRefusal maps a refusal from WithSignIn or the vault to its answer.
func signInRefusal(err error) (int, string) {
	switch {
	case errors.Is(err, errAccountGone):
		return http.StatusForbidden, "account"
	case errors.Is(err, errDeviceGone):
		return http.StatusForbidden, "device"
	case errors.Is(err, errLegacy):
		return http.StatusForbidden, "legacy"
	default:
		return http.StatusServiceUnavailable, "unavailable"
	}
}

// verifyToken is check 4: signature, expiry, audience and subject.
func (s *vaultServer) verifyToken(tok string) (*Claims, string, bool) {
	c, err := VerifyJWT(s.a.cfg.JWTSecret, tok)
	if err != nil || c.Aud != jwtAudience || !strings.HasPrefix(c.Sub, "x:") || len(c.Sub) == len("x:") {
		return nil, "", false
	}
	return c, strings.TrimPrefix(c.Sub, "x:"), true
}

// probe runs the search for sealed rows before a key is made, and logs what
// stops it. ok is false when no key may be made. The probe's cursor is never
// logged: it holds a row ID.
func (s *vaultServer) probe(ctx context.Context, route, clientID string) bool {
	found, err := s.v.probeSealed(ctx, clientID)
	if errors.Is(err, errProbeOutOfTime) {
		log.Printf("vault: %s probe out of time client=%s: the next request carries on", route, clientID)
		return false
	}
	if err != nil {
		log.Printf("vault: %s probe failed client=%s: %v", route, clientID, err)
		return false
	}
	if found {
		log.Printf("vault: %s refused client=%s: sealed without a key (restore vault.json from its backup)", route, clientID)
		return false
	}
	return true
}

func (s *vaultServer) handleUnwrap(w http.ResponseWriter, r *http.Request) {
	const route = "unwrap"
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		refuse(w, route, http.StatusMethodNotAllowed, "method", "")
		return
	}
	if !bearerIs(r, s.v.internalSecret) {
		refuse(w, route, http.StatusUnauthorized, "internal", "")
		return
	}
	body, ok := readVaultBody(w, r)
	tok, form := body.tokenForm()
	if !ok || !form {
		refuse(w, route, http.StatusBadRequest, "request", "")
		return
	}
	c, xid, ok := s.verifyToken(tok)
	if !ok {
		refuse(w, route, http.StatusUnauthorized, "token", "")
		return
	}
	clientID := syncClientID(xid)

	// Checks 5 to 9 under the store's lock, and whether there is an entry.
	var has bool
	err := s.a.store.WithSignIn(xid, c.Iat, c.Dev, func() error {
		if err := s.v.checkLegacy(c); err != nil {
			return err
		}
		var err error
		has, err = s.v.hasEntry(clientID)
		return err
	})
	if err != nil {
		code, word := signInRefusal(err)
		refuse(w, route, code, word, clientID)
		return
	}
	// No entry: probe for sealed rows with no lock held, then check again
	// and create under the locks.
	if !has && !s.probe(r.Context(), route, clientID) {
		refuse(w, route, http.StatusServiceUnavailable, "unavailable", clientID)
		return
	}
	var key []byte
	var sealed bool
	err = s.a.store.WithSignIn(xid, c.Iat, c.Dev, func() error {
		if err := s.v.checkLegacy(c); err != nil {
			return err
		}
		var err error
		key, sealed, err = s.v.getOrCreate(clientID, !has)
		return err
	})
	if err != nil {
		code, word := signInRefusal(err)
		refuse(w, route, code, word, clientID)
		return
	}
	expiresIn := c.Exp - time.Now().Unix()
	if expiresIn > unwrapMaxCache {
		expiresIn = unwrapMaxCache
	}
	out := map[string]any{
		"client_id":  clientID,
		"key":        base64.StdEncoding.EncodeToString(key),
		"expires_in": expiresIn,
		"sealed":     sealed,
	}
	clear(key)
	log.Printf("vault: %s 200 client=%s", route, clientID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *vaultServer) handleCreate(w http.ResponseWriter, r *http.Request) {
	const route = "create"
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		refuse(w, route, http.StatusMethodNotAllowed, "method", "")
		return
	}
	// The operator's secret, never VAULT_INTERNAL_SECRET: this makes a key
	// with no user token.
	if !bearerIs(r, s.v.adminSecret) {
		refuse(w, route, http.StatusUnauthorized, "internal", "")
		return
	}
	body, ok := readVaultBody(w, r)
	clientID, form := body.clientIDForm()
	if !ok || !form {
		refuse(w, route, http.StatusBadRequest, "request", "")
		return
	}
	if !s.v.Ready() {
		refuse(w, route, http.StatusServiceUnavailable, "unavailable", clientID)
		return
	}
	var has bool
	err := s.a.store.WithClientID(clientID, func(string) error {
		var err error
		has, err = s.v.hasEntry(clientID)
		return err
	})
	switch {
	case errors.Is(err, errNoUser):
		refuse(w, route, http.StatusNotFound, "account", clientID)
		return
	case err != nil:
		refuse(w, route, http.StatusServiceUnavailable, "unavailable", clientID)
		return
	case has:
		refuse(w, route, http.StatusConflict, "exists", clientID)
		return
	}
	if !s.probe(r.Context(), route, clientID) {
		refuse(w, route, http.StatusServiceUnavailable, "unavailable", clientID)
		return
	}
	var key []byte
	err = s.a.store.WithClientID(clientID, func(string) error {
		var err error
		key, err = s.v.create(clientID)
		return err
	})
	switch {
	case errors.Is(err, errNoUser):
		refuse(w, route, http.StatusNotFound, "account", clientID)
		return
	case errors.Is(err, errEntryExists):
		refuse(w, route, http.StatusConflict, "exists", clientID)
		return
	case err != nil:
		refuse(w, route, http.StatusServiceUnavailable, "unavailable", clientID)
		return
	}
	out := map[string]string{"key": base64.StdEncoding.EncodeToString(key)}
	clear(key)
	log.Printf("vault: %s 201 client=%s", route, clientID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(out)
}

func (s *vaultServer) handleSealed(w http.ResponseWriter, r *http.Request) {
	const route = "sealed"
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		refuse(w, route, http.StatusMethodNotAllowed, "method", "")
		return
	}
	// The bearer picks the form.
	internal, admin := bearerIs(r, s.v.internalSecret), bearerIs(r, s.v.adminSecret)
	if !internal && !admin {
		refuse(w, route, http.StatusUnauthorized, "internal", "")
		return
	}
	body, ok := readVaultBody(w, r)
	if !ok {
		refuse(w, route, http.StatusBadRequest, "request", "")
		return
	}

	var clientID string
	var err error
	if internal {
		// Form 1, go-sync's seal pass: unwrap's checks, in its order.
		tok, form := body.tokenForm()
		if !form {
			refuse(w, route, http.StatusBadRequest, "request", "")
			return
		}
		c, xid, ok := s.verifyToken(tok)
		if !ok {
			refuse(w, route, http.StatusUnauthorized, "token", "")
			return
		}
		clientID = syncClientID(xid)
		err = s.a.store.WithSignIn(xid, c.Iat, c.Dev, func() error {
			if err := s.v.checkLegacy(c); err != nil {
				return err
			}
			return s.v.markSealed(clientID)
		})
		if err != nil {
			code, word := signInRefusal(err)
			refuse(w, route, code, word, clientID)
			return
		}
	} else {
		// Form 2, the operator's seal-idle.
		var form bool
		clientID, form = body.clientIDForm()
		if !form {
			refuse(w, route, http.StatusBadRequest, "request", "")
			return
		}
		if !s.v.Ready() {
			refuse(w, route, http.StatusServiceUnavailable, "unavailable", clientID)
			return
		}
		err = s.a.store.WithClientID(clientID, func(string) error { return s.v.markSealed(clientID) })
		switch {
		case errors.Is(err, errNoUser):
			refuse(w, route, http.StatusNotFound, "account", clientID)
			return
		case errors.Is(err, errNoEntry):
			refuse(w, route, http.StatusNotFound, "entry", clientID)
			return
		case err != nil:
			refuse(w, route, http.StatusServiceUnavailable, "unavailable", clientID)
			return
		}
	}
	log.Printf("vault: %s 204 client=%s", route, clientID)
	w.WriteHeader(http.StatusNoContent)
}
