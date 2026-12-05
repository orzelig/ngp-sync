package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// vaultEnv is a test App with a vault beside its store and the vault's mux.
type vaultEnv struct {
	*testEnv
	v    *Vault
	vmux *http.ServeMux
	path string
}

func newVaultEnv(t *testing.T) *vaultEnv {
	t.Helper()
	return newVaultEnvWith(t, func(*vaultConfig) {})
}

func newVaultEnvWith(t *testing.T, mutate func(*vaultConfig)) *vaultEnv {
	t.Helper()
	e := newTestApp(t)
	c := testVaultConfig(filepath.Dir(e.app.store.path))
	mutate(&c)
	v := openVault(c)
	e.app.vault = v
	return &vaultEnv{testEnv: e, v: v, vmux: (&vaultServer{a: e.app, v: v}).mux(), path: c.Path}
}

func (e *vaultEnv) vpost(path, bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.vmux.ServeHTTP(rec, req)
	return rec
}

func tokenBody(tok string) string {
	b, _ := json.Marshal(map[string]string{"token": tok})
	return string(b)
}

func clientIDBody(id string) string {
	b, _ := json.Marshal(map[string]string{"client_id": id})
	return string(b)
}

func (e *vaultEnv) unwrap(tok string) *httptest.ResponseRecorder {
	return e.vpost("/vault/unwrap", testInternal, tokenBody(tok))
}

// device links a device to the test account and returns its refresh token
// and an access token minted for it.
func (e *vaultEnv) device(ttl time.Duration) (refresh, access string) {
	e.t.Helper()
	refresh, err := e.app.store.IssueRefreshToken(testXID, "laptop")
	if err != nil {
		e.t.Fatal(err)
	}
	access, err = e.app.mintAccessToken(testXID, hashToken(refresh), ttl)
	if err != nil {
		e.t.Fatal(err)
	}
	return refresh, access
}

// rawToken is a token identity signed, with any claims.
func (e *vaultEnv) rawToken(c Claims) string {
	e.t.Helper()
	tok, err := MintJWT(e.app.cfg.JWTSecret, c)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *vaultEnv) cutover() time.Time {
	e.t.Helper()
	cut, ok := e.v.cutover()
	if !ok {
		e.t.Fatal("no cutover")
	}
	return cut
}

// legacyToken has no dev, issued at iat, valid for an hour more.
func (e *vaultEnv) legacyToken(iat time.Time) string {
	return e.rawToken(Claims{Iss: testBase, Sub: "x:" + testXID, Aud: jwtAudience, Iat: iat.Unix(), Exp: time.Now().Add(time.Hour).Unix()})
}

func (e *vaultEnv) fileBytes() []byte {
	b, err := os.ReadFile(e.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		e.t.Fatal(err)
	}
	return b
}

type unwrapOK struct {
	ClientID  string `json:"client_id"`
	Key       string `json:"key"`
	ExpiresIn int64  `json:"expires_in"`
	Sealed    bool   `json:"sealed"`
}

func decodeUnwrap(t *testing.T, rec *httptest.ResponseRecorder) (unwrapOK, []byte) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("unwrap: %d %s", rec.Code, rec.Body)
	}
	var out unwrapOK
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	k, err := base64.StdEncoding.DecodeString(out.Key)
	if err != nil || len(k) != 32 {
		t.Fatalf("key is %d bytes (%v)", len(k), err)
	}
	return out, k
}

// assertRefusal checks the status, the word, no-store and that the body has
// no key.
func assertRefusal(t *testing.T, rec *httptest.ResponseRecorder, code int, word string) {
	t.Helper()
	if rec.Code != code {
		t.Errorf("status %d, want %d (%s)", rec.Code, code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("no Cache-Control: no-store")
	}
	if word == "" {
		if rec.Body.Len() != 0 {
			t.Errorf("body %q, want none", rec.Body)
		}
		return
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}
	if m["error"] != word || len(m) != 1 {
		t.Errorf("body %v, want only error %q", m, word)
	}
}

// H5: the listener answers only its routes; the main mux has none of them;
// 8302 is neither published nor proxied.
func TestVaultListener(t *testing.T) {
	e := newVaultEnv(t)
	for _, p := range []string{"/", "/vault", "/vault/other", "/healthz", "/verify", "/vault/unwrap/x"} {
		if rec := e.vpost(p, testInternal, "{}"); rec.Code != http.StatusNotFound {
			t.Errorf("%s on the vault listener: %d", p, rec.Code)
		}
	}
	e.app.registerAccountDeleteRoutes(e.mux)
	for _, p := range []string{"/vault/unwrap", "/vault/create", "/vault/sealed"} {
		req := httptest.NewRequest("POST", p, strings.NewReader(tokenBody("x")))
		if rec := e.do(req); rec.Code != http.StatusNotFound {
			t.Errorf("%s on the public mux: %d", p, rec.Code)
		}
	}
	compose, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range composePublishes(string(compose), 8302) {
		t.Errorf("docker-compose.yml publishes 8302: %q", m)
	}
	caddy, err := os.ReadFile("../caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(caddy), "8302") {
		t.Error("the Caddyfile names 8302")
	}
}

// composePublishes returns every line of a `ports:` block in a compose file
// that names port, as a number or inside a range, in any syntax: short
// ("127.0.0.1:8302:8302"), long (published: / target:), flow ([...]) or a
// range ("8300-8310:8300-8310"). Comments are not read.
func composePublishes(compose string, port int) []string {
	keyRe := regexp.MustCompile(`^(\s*)(?:-\s*)?ports\s*:(.*)$`)
	numRe := regexp.MustCompile(`(\d+)(?:\s*-\s*(\d+))?`)
	names := func(line string) bool {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		for _, m := range numRe.FindAllStringSubmatch(line, -1) {
			lo, _ := strconv.Atoi(m[1])
			hi := lo
			if m[2] != "" {
				hi, _ = strconv.Atoi(m[2])
			}
			if lo <= port && port <= hi {
				return true
			}
		}
		return false
	}
	var hits []string
	indent := -1 // the ports: key's indent while inside its block
	for _, line := range strings.Split(compose, "\n") {
		trimmed := strings.TrimSpace(line)
		if indent >= 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if len(line)-len(strings.TrimLeft(line, " \t")) > indent {
				if names(line) {
					hits = append(hits, trimmed)
				}
				continue
			}
			indent = -1
		}
		if m := keyRe.FindStringSubmatch(line); m != nil {
			indent = len(m[1])
			if names(m[2]) {
				hits = append(hits, trimmed)
			}
		}
	}
	return hits
}

// The port guard catches every way compose can publish a port.
func TestComposePublishes(t *testing.T) {
	for _, c := range []struct {
		name, compose string
		want          bool
	}{
		{"short", "  x:\n    ports:\n      - \"127.0.0.1:8302:8302\"\n", true},
		{"short, bare", "  x:\n    ports:\n      - 8302\n", true},
		{"long published", "  x:\n    ports:\n      - target: 80\n        published: 8302\n", true},
		{"long target", "  x:\n    ports:\n      - target: 8302\n        published: \"9000\"\n        protocol: tcp\n", true},
		{"range", "  x:\n    ports:\n      - \"8300-8310:8300-8310\"\n", true},
		{"flow", "  x:\n    ports: [\"8302:8302\"]\n", true},
		{"another port", "  x:\n    ports:\n      - \"127.0.0.1:8300:8300\"\n", false},
		{"a comment", "  x:\n    ports:\n      # 8302 is not published\n      - \"8300:8300\"\n", false},
		{"outside ports", "  x:\n    ports:\n      - \"8300:8300\"\n    environment:\n      - VAULT_ADDR=:8302\n", false},
	} {
		if got := len(composePublishes(c.compose, 8302)) > 0; got != c.want {
			t.Errorf("%s: publishes = %v, want %v", c.name, got, c.want)
		}
	}
}

// H6: a valid sign-in gets the account's key, the same key every time.
func TestVaultUnwrapSucceeds(t *testing.T) {
	e := newVaultEnv(t)
	cid := syncClientID(testXID)
	_, tok := e.device(30 * 24 * time.Hour)
	rec := e.unwrap(tok)
	out, k1 := decodeUnwrap(t, rec)
	if out.ClientID != cid || out.ExpiresIn != 900 || out.Sealed {
		t.Errorf("answer %+v", out)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("no Cache-Control: no-store")
	}
	if _, ok := readVaultFile(t, e.path).Keys[cid]; !ok {
		t.Error("the first unwrap created no entry")
	}
	_, k2 := decodeUnwrap(t, e.unwrap(tok))
	if !bytes.Equal(k1, k2) {
		t.Error("a second unwrap returned another key")
	}

	_, short := e.device(time.Minute)
	out, k3 := decodeUnwrap(t, e.unwrap(short))
	if out.ExpiresIn > 60 || out.ExpiresIn < 55 {
		t.Errorf("expires_in %d for a token with 60 seconds left", out.ExpiresIn)
	}
	if !bytes.Equal(k1, k3) {
		t.Error("another device got another key")
	}

	// A token without dev from before cutover, inside the 90 days, works.
	old := e.legacyToken(e.cutover().Add(-time.Minute))
	_, k4 := decodeUnwrap(t, e.unwrap(old))
	if !bytes.Equal(k1, k4) {
		t.Error("a legacy token got another key")
	}
}

// H7: one subtest per refusal, in the table's order. Each leaves vault.json's
// bytes as they were and returns no key.
func TestVaultUnwrapRefusals(t *testing.T) {
	type tc struct {
		name  string
		setup func(e *vaultEnv) *httptest.ResponseRecorder // sends the request
		env   func(*vaultConfig)
		code  int
		word  string
	}
	valid := func(e *vaultEnv) string { _, tok := e.device(time.Hour); return tok }
	cases := []tc{
		{"1 not POST", func(e *vaultEnv) *httptest.ResponseRecorder {
			req := httptest.NewRequest("GET", "/vault/unwrap", strings.NewReader(tokenBody(valid(e))))
			req.Header.Set("Authorization", "Bearer "+testInternal)
			rec := httptest.NewRecorder()
			e.vmux.ServeHTTP(rec, req)
			return rec
		}, nil, 405, "method"},
		{"2 no internal secret", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", "", tokenBody(valid(e)))
		}, nil, 401, "internal"},
		{"2 wrong internal secret", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal+"x", tokenBody(valid(e)))
		}, nil, 401, "internal"},
		{"2 admin secret", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testVaultAdmin, tokenBody(valid(e)))
		}, nil, 401, "internal"},
		{"2 internal secret too short to use", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", "short", tokenBody(valid(e)))
		}, func(c *vaultConfig) { c.InternalSecret = "short" }, 401, "internal"},
		{"3 body over 4 KB", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal, `{"token":"`+valid(e)+`","pad":"`+strings.Repeat("x", 4096)+`"}`)
		}, nil, 400, "request"},
		{"3 not JSON", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal, "token="+valid(e))
		}, nil, 400, "request"},
		{"3 a second JSON object after the body", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal, tokenBody(valid(e))+`{"extra":1}`)
		}, nil, 400, "request"},
		{"3 garbage after the body", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal, tokenBody(valid(e))+"x")
		}, nil, 400, "request"},
		{"3 a stray brace after the body", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal, tokenBody(valid(e))+"}")
		}, nil, 400, "request"},
		{"3 empty token", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal, tokenBody(""))
		}, nil, 400, "request"},
		{"3 client_id form", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.vpost("/vault/unwrap", testInternal, clientIDBody(syncClientID(testXID)))
		}, nil, 400, "request"},
		{"4 bad signature", func(e *vaultEnv) *httptest.ResponseRecorder {
			tok := valid(e)
			return e.unwrap(tok[:len(tok)-2] + "xx")
		}, nil, 401, "token"},
		{"4 expired", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.rawToken(Claims{Sub: "x:" + testXID, Aud: jwtAudience, Iat: time.Now().Add(-time.Hour).Unix(), Exp: time.Now().Add(-time.Second).Unix(), Dev: "d"}))
		}, nil, 401, "token"},
		{"4 wrong audience", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.rawToken(Claims{Sub: "x:" + testXID, Aud: "other", Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix()}))
		}, nil, 401, "token"},
		{"4 subject not x:", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.rawToken(Claims{Sub: testXID, Aud: jwtAudience, Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix()}))
		}, nil, 401, "token"},
		{"4 empty subject id", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.rawToken(Claims{Sub: "x:", Aud: jwtAudience, Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix()}))
		}, nil, 401, "token"},
		{"5 no user record", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.rawToken(Claims{Sub: "x:nobody", Aud: jwtAudience, Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(), Dev: "d"}))
		}, nil, 403, "account"},
		{"5 token older than the account", func(e *vaultEnv) *httptest.ResponseRecorder {
			r, _ := e.device(time.Hour)
			u, _ := e.app.store.GetUser(testXID)
			return e.unwrap(e.rawToken(Claims{Sub: "x:" + testXID, Aud: jwtAudience, Iat: u.CreatedAt.Unix() - 1, Exp: time.Now().Add(time.Hour).Unix(), Dev: hashToken(r)}))
		}, nil, 403, "account"},
		{"5 delete in progress", func(e *vaultEnv) *httptest.ResponseRecorder {
			tok := valid(e)
			e.app.store.BeginDelete(testXID)
			defer e.app.store.EndDelete(testXID)
			return e.unwrap(tok)
		}, nil, 403, "account"},
		{"6 dev that never existed", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.rawToken(Claims{Sub: "x:" + testXID, Aud: jwtAudience, Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(), Dev: hashToken("never")}))
		}, nil, 403, "device"},
		{"6 another account's device", func(e *vaultEnv) *httptest.ResponseRecorder {
			r, _ := e.app.store.IssueRefreshToken("other", "phone")
			return e.unwrap(e.rawToken(Claims{Sub: "x:" + testXID, Aud: jwtAudience, Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(), Dev: hashToken(r)}))
		}, nil, 403, "device"},
		{"7 no dev, issued after cutover", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.legacyToken(e.cutover().Add(time.Second)))
		}, nil, 403, "legacy"},
		{"8 no dev, past cutover + 90 days", func(e *vaultEnv) *httptest.ResponseRecorder {
			tok := e.legacyToken(e.cutover().Add(-time.Minute))
			cut := e.cutover()
			e.v.now = func() time.Time { return cut.Add(legacyTokenWindow + time.Second) }
			return e.unwrap(tok)
		}, nil, 403, "legacy"},
		{"9 vault off", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(valid(e))
		}, func(c *vaultConfig) { c.Master = "" }, 503, "unavailable"},
		{"9 vault off, token without dev", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(e.legacyToken(time.Now()))
		}, func(c *vaultConfig) { c.Master = "" }, 503, "unavailable"},
		{"9 entry does not open", func(e *vaultEnv) *httptest.ResponseRecorder {
			// Corrupt the entry in the file, then start the vault again.
			k, _ := parseMasterKey(testMasterA)
			bad, _ := wrapWith(k, make([]byte, 32), entryAAD(syncClientID("someone else"), 1))
			f := readVaultFile(t, e.path)
			f.Keys[syncClientID(testXID)] = vaultEntry{V: 1, Wrapped: bad, Created: time.Now().UTC()}
			b, _ := json.Marshal(f)
			if err := os.WriteFile(e.path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			v := mustReady(t, testVaultConfig(filepath.Dir(e.path)))
			e.v, e.app.vault, e.vmux = v, v, (&vaultServer{a: e.app, v: v}).mux()
			return e.unwrap(valid(e))
		}, nil, 503, "unavailable"},
		{"10 no entry and a sealed row", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(valid(e))
		}, func(c *vaultConfig) {
			c.Probe = sealedRowFound
		}, 503, "unavailable"},
		{"10 probe fails", func(e *vaultEnv) *httptest.ResponseRecorder {
			return e.unwrap(valid(e))
		}, func(c *vaultConfig) {
			c.Probe = func(_ context.Context, _ string, from json.RawMessage) (bool, json.RawMessage, error) {
				return false, from, errors.New("unreachable")
			}
		}, 503, "unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := c.env
			if env == nil {
				env = func(*vaultConfig) {}
			}
			e := newVaultEnvWith(t, env)
			before := e.fileBytes()
			var rec *httptest.ResponseRecorder
			if strings.HasPrefix(c.name, "9 entry") {
				rec = c.setup(e)
				before = e.fileBytes() // the setup wrote the file; compare across a second call
				rec2 := e.unwrap(func() string { _, tok := e.device(time.Hour); return tok }())
				assertRefusal(t, rec2, c.code, c.word)
			} else {
				rec = c.setup(e)
			}
			assertRefusal(t, rec, c.code, c.word)
			if after := e.fileBytes(); !bytes.Equal(before, after) {
				t.Errorf("vault.json changed:\n%s\n%s", before, after)
			}
		})
	}

	// 6, with a device removed after it unwrapped once.
	t.Run("6 device removed after an unwrap", func(t *testing.T) {
		e := newVaultEnv(t)
		r, tok := e.device(time.Hour)
		decodeUnwrap(t, e.unwrap(tok))
		before := e.fileBytes()
		if ok, err := e.app.store.RevokeDevice(testXID, hashToken(r)); !ok || err != nil {
			t.Fatal(ok, err)
		}
		assertRefusal(t, e.unwrap(tok), 403, "device")
		if !bytes.Equal(before, e.fileBytes()) {
			t.Error("vault.json changed")
		}
	})
}

// H8: a request wrong in two ways gets the earlier answer.
func TestVaultUnwrapOrder(t *testing.T) {
	e := newVaultEnv(t)
	assertRefusal(t, e.vpost("/vault/unwrap", "wrong", tokenBody("garbage")), 401, "internal")
	assertRefusal(t, e.vpost("/vault/unwrap", "wrong", "not json"), 401, "internal")
	assertRefusal(t, e.unwrap(e.rawToken(Claims{Sub: "x:nobody", Aud: "other", Exp: time.Now().Add(time.Hour).Unix()})), 401, "token")

	r, tok := e.device(time.Hour)
	if _, err := e.app.store.RevokeDevice(testXID, hashToken(r)); err != nil {
		t.Fatal(err)
	}
	if err := e.app.store.DeleteAccount(testXID); err != nil {
		t.Fatal(err)
	}
	assertRefusal(t, e.unwrap(tok), 403, "account")

	// A token without dev after cutover, on a vault that is off: the 503.
	off := newVaultEnvWith(t, func(c *vaultConfig) { c.Master = "" })
	assertRefusal(t, off.unwrap(off.legacyToken(time.Now())), 503, "unavailable")
	// A removed device still gets 403 device with the vault off.
	assertRefusal(t, off.unwrap(off.rawToken(Claims{Sub: "x:" + testXID, Aud: jwtAudience, Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(), Dev: "gone"})), 403, "device")
}

// H9: create takes the operator's secret only, makes a key only for a user
// with no entry, and never returns an existing key.
func TestVaultCreate(t *testing.T) {
	e := newVaultEnv(t)
	cid := syncClientID("other")
	create := func(bearer, id string) *httptest.ResponseRecorder {
		return e.vpost("/vault/create", bearer, clientIDBody(id))
	}

	before := e.fileBytes()
	assertRefusal(t, create(testInternal, cid), 401, "internal")
	assertRefusal(t, create("", cid), 401, "internal")
	assertRefusal(t, create(testVaultAdmin, cid[:63]), 400, "request")
	assertRefusal(t, create(testVaultAdmin, strings.ToUpper(cid)), 400, "request")
	assertRefusal(t, e.vpost("/vault/create", testVaultAdmin, tokenBody("x")), 400, "request")
	assertRefusal(t, e.vpost("/vault/create", testVaultAdmin, clientIDBody(cid)+`{"client_id":"x"}`), 400, "request")
	assertRefusal(t, e.vpost("/vault/create", testVaultAdmin, clientIDBody(cid)+"garbage"), 400, "request")
	assertRefusal(t, create(testVaultAdmin, syncClientID("nobody")), 404, "account")
	if !bytes.Equal(before, e.fileBytes()) {
		t.Fatal("a refused create changed the file")
	}

	// Trailing whitespace after the one object is still that JSON.
	rec := e.vpost("/vault/create", testVaultAdmin, clientIDBody(cid)+" \n")
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	created, err := base64.StdEncoding.DecodeString(out["key"])
	if err != nil || len(created) != 32 || len(out) != 1 {
		t.Fatalf("create answered %v", out)
	}
	wrapped := readVaultFile(t, e.path).Keys[cid].Wrapped

	assertRefusal(t, create(testVaultAdmin, cid), 409, "")
	if readVaultFile(t, e.path).Keys[cid].Wrapped != wrapped {
		t.Error("a second create changed the entry")
	}

	// The account's own unwrap gets the key create made.
	r, _ := e.app.store.IssueRefreshToken("other", "phone")
	tok, _ := e.app.mintAccessToken("other", hashToken(r), time.Hour)
	if _, k := decodeUnwrap(t, e.unwrap(tok)); !bytes.Equal(k, created) {
		t.Error("unwrap after create returned another key")
	}

	// An entry made by unwrap first: create answers 409 with nothing.
	_, tok2 := e.device(time.Hour)
	decodeUnwrap(t, e.unwrap(tok2))
	assertRefusal(t, create(testVaultAdmin, syncClientID(testXID)), 409, "")

	off := newVaultEnvWith(t, func(c *vaultConfig) { c.Master = "" })
	assertRefusal(t, off.vpost("/vault/create", testVaultAdmin, clientIDBody(cid)), 503, "unavailable")

	sealed := newVaultEnvWith(t, func(c *vaultConfig) {
		c.Probe = sealedRowFound
	})
	b := sealed.fileBytes()
	assertRefusal(t, sealed.vpost("/vault/create", testVaultAdmin, clientIDBody(cid)), 503, "unavailable")
	if !bytes.Equal(b, sealed.fileBytes()) {
		t.Error("create over a sealed partition changed the file")
	}
}

// The mark: both forms, chosen by the bearer; no key in any answer.
func TestVaultSealed(t *testing.T) {
	e := newVaultEnv(t)
	cid := syncClientID(testXID)
	_, tok := e.device(time.Hour)
	before := e.fileBytes()
	assertRefusal(t, e.vpost("/vault/sealed", testVaultAdmin, tokenBody(tok)), 400, "request")
	assertRefusal(t, e.vpost("/vault/sealed", testInternal, clientIDBody(cid)), 400, "request")
	assertRefusal(t, e.vpost("/vault/sealed", testInternal, tokenBody(tok)+`{}`), 400, "request")
	assertRefusal(t, e.vpost("/vault/sealed", testVaultAdmin, clientIDBody(cid)+"]"), 400, "request")
	assertRefusal(t, e.vpost("/vault/sealed", "other", tokenBody(tok)), 401, "internal")
	assertRefusal(t, e.vpost("/vault/sealed", testInternal, tokenBody(tok)), 503, "unavailable") // no entry yet
	assertRefusal(t, e.vpost("/vault/sealed", testVaultAdmin, clientIDBody(cid)), 404, "entry")
	assertRefusal(t, e.vpost("/vault/sealed", testVaultAdmin, clientIDBody(syncClientID("nobody"))), 404, "account")
	if !bytes.Equal(before, e.fileBytes()) {
		t.Fatal("a refused mark changed the file")
	}

	out, _ := decodeUnwrap(t, e.unwrap(tok))
	if out.Sealed {
		t.Fatal("sealed before the mark")
	}
	rec := e.vpost("/vault/sealed", testInternal, tokenBody(tok))
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("form 1: %d %q", rec.Code, rec.Body)
	}
	mark := readVaultFile(t, e.path).Keys[cid].Sealed
	if mark == nil {
		t.Fatal("no mark in the file")
	}
	if out, _ := decodeUnwrap(t, e.unwrap(tok)); !out.Sealed {
		t.Error("unwrap does not report the mark")
	}
	b := e.fileBytes()
	if rec := e.vpost("/vault/sealed", testVaultAdmin, clientIDBody(cid)); rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("form 2: %d %q", rec.Code, rec.Body)
	}
	if !bytes.Equal(b, e.fileBytes()) {
		t.Error("marking a marked entry changed the file")
	}

	// Form 2 marks an idle account without opening its key.
	other := syncClientID("other")
	if rec := e.vpost("/vault/create", testVaultAdmin, clientIDBody(other)); rec.Code != http.StatusCreated {
		t.Fatal(rec.Code)
	}
	if rec := e.vpost("/vault/sealed", testVaultAdmin, clientIDBody(other)); rec.Code != http.StatusNoContent {
		t.Fatalf("form 2 on an idle account: %d", rec.Code)
	}
	if readVaultFile(t, e.path).Keys[other].Sealed == nil {
		t.Error("idle account not marked")
	}

	// Form 1 runs unwrap's checks.
	r2, tok2 := e.device(time.Hour)
	_, _ = e.app.store.RevokeDevice(testXID, hashToken(r2))
	assertRefusal(t, e.vpost("/vault/sealed", testInternal, tokenBody(tok2)), 403, "device")
	assertRefusal(t, e.vpost("/vault/sealed", testInternal, tokenBody(e.legacyToken(e.cutover().Add(time.Second)))), 403, "legacy")
	req := httptest.NewRequest("GET", "/vault/sealed", nil)
	rec = httptest.NewRecorder()
	e.vmux.ServeHTTP(rec, req)
	assertRefusal(t, rec, 405, "method")
}

// H12: during a delete, no unwrap succeeds and none creates an entry.
func TestVaultUnwrapDuringDelete(t *testing.T) {
	e := newVaultEnv(t)
	tok := e.legacyToken(e.cutover().Add(-time.Minute))
	before := e.fileBytes()
	e.app.store.BeginDelete(testXID)
	assertRefusal(t, e.unwrap(tok), 403, "account")
	e.app.store.EndDelete(testXID)
	if !bytes.Equal(before, e.fileBytes()) {
		t.Error("an unwrap during a delete changed the file")
	}
}

// H13: nothing secret reaches the log, across a success, every refusal, a
// create, a mark, a rotation and a delete.
func TestVaultLogsHoldNoSecrets(t *testing.T) {
	logs := captureLog(t)
	e := newVaultEnv(t)
	e.withSyncAdmin(http.StatusOK)
	var secrets []string
	r, tok := e.device(time.Hour)
	secrets = append(secrets, r, tok)
	keyOf := func(rec *httptest.ResponseRecorder) {
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		if k, ok := m["key"].(string); ok {
			raw, _ := base64.StdEncoding.DecodeString(k)
			secrets = append(secrets, k, hex.EncodeToString(raw))
		}
	}
	keyOf(e.unwrap(tok))
	e.vpost("/vault/unwrap", "wrong", tokenBody(tok))
	e.vpost("/vault/unwrap", testInternal, "{")
	e.unwrap(tok + "x")
	legacy := e.legacyToken(e.cutover().Add(time.Second))
	secrets = append(secrets, legacy)
	e.unwrap(legacy)
	keyOf(e.vpost("/vault/create", testVaultAdmin, clientIDBody(syncClientID("other"))))
	e.vpost("/vault/create", testInternal, clientIDBody(syncClientID("other")))
	e.vpost("/vault/sealed", testInternal, tokenBody(tok))

	// Rotation, then a delete.
	c := testVaultConfig(filepath.Dir(e.path))
	c.Master, c.MasterOld = testMaster2, testMasterA
	v := mustReady(t, c)
	e.v, e.app.vault, e.vmux = v, v, (&vaultServer{a: e.app, v: v}).mux()
	keyOf(e.unwrap(tok))
	if rec := e.deleteAccount(); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	// Vault off, with secrets configured.
	openVault(vaultConfig{Path: c.Path, Master: "1:" + testMasterHexA[:10], InternalSecret: testInternal, JWTSecret: "test-secret", AdminSecret: testVaultAdmin, Probe: noSealedRows})
	openVault(vaultConfig{Path: c.Path, Master: testMasterA, InternalSecret: testMasterHexA, JWTSecret: "test-secret", AdminSecret: testVaultAdmin, Probe: noSealedRows})

	secrets = append(secrets, testMasterHexA, testMasterHex2, testMasterHexA[:10], testInternal, testVaultAdmin, "test-secret")
	out := logs.String()
	if !strings.Contains(out, "vault: unwrap 200") || !strings.Contains(out, "can be removed") || !strings.Contains(out, "account deleted") {
		t.Fatalf("the log missed the steps it should have:\n%s", out)
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			t.Errorf("the log contains a secret (%d chars)", len(s))
		}
	}
}

// composeServices splits docker-compose.yml's services into their text.
func composeServices(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	name := ""
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case line == "services:":
			in = true
			continue
		case in && len(line) > 0 && line[0] != ' ' && line[0] != '#':
			in = false
		}
		if !in {
			continue
		}
		if m := regexp.MustCompile(`^  ([a-z0-9-]+):\s*$`).FindStringSubmatch(line); m != nil {
			name = m[1]
			continue
		}
		if name != "" {
			out[name] += line + "\n"
		}
	}
	return out
}

// H14: compose requires both values on identity only; go-sync never sees the
// master key; .env.example names both with no value.
func TestVaultComposeAndEnv(t *testing.T) {
	svc := composeServices(t)
	id := svc["identity"]
	for _, want := range []string{
		"- VAULT_MASTER_KEY=${VAULT_MASTER_KEY:?",
		"- VAULT_INTERNAL_SECRET=${VAULT_INTERNAL_SECRET:?",
		"- VAULT_MASTER_KEY_OLD=${VAULT_MASTER_KEY_OLD:-}",
	} {
		if !strings.Contains(id, want) {
			t.Errorf("identity's environment lacks %q", want)
		}
	}
	if len(svc) < 5 {
		t.Fatalf("found only %d services", len(svc))
	}
	for name, text := range svc {
		if (name == "gosync" || strings.HasPrefix(name, "gosync-test")) && strings.Contains(text, "VAULT_MASTER_KEY") {
			t.Errorf("the %s service names VAULT_MASTER_KEY", name)
		}
		if name != "identity" && strings.Contains(text, "VAULT_MASTER_KEY") {
			t.Errorf("the %s service names VAULT_MASTER_KEY", name)
		}
	}
	env, err := os.ReadFile("../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"VAULT_MASTER_KEY=", "VAULT_INTERNAL_SECRET="} {
		if !regexp.MustCompile(`(?m)^` + want + `$`).Match(env) {
			t.Errorf(".env.example has no empty %s line", want)
		}
	}
}

// H15: what this change writes about the vault claims nothing it cannot.
func TestVaultDocsWording(t *testing.T) {
	texts := map[string]string{}
	for _, p := range []string{"../docs/runbooks/key-vault.md", "../docs/adr/0015-the-key-vault-fails-closed-and-identity-stays-up.md"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		texts[p] = string(b)
	}
	// The README's and AGENTS.md's lines about the vault.
	for _, p := range []string{"../README.md", "../AGENTS.md"} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(strings.ToLower(l), "vault") {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			t.Errorf("%s says nothing about the vault", p)
		}
		texts[p] = strings.Join(lines, "\n")
	}
	banned := regexp.MustCompile(`(?i)end-to-end|\be2e\b|zero-knowledge|passphrase|cannot read|can't read|can’t read|at rest`)
	for p, s := range texts {
		if m := banned.FindString(s); m != "" {
			t.Errorf("%s says %q", p, m)
		}
	}
	if !strings.Contains(texts["../docs/runbooks/key-vault.md"], "The server holds the keys and can read synced data.") {
		t.Error("the runbook does not say the server can read synced data")
	}
}

// newResumeEnv is a vault whose probe reads f with the real probeSealedRows,
// past vaultProbeSettle, with a short attempt.
func newResumeEnv(t *testing.T, f *fakeTable) *vaultEnv {
	t.Helper()
	e := newVaultEnvWith(t, func(c *vaultConfig) { c.Probe = f.probe() })
	e.v.openedAt = time.Now().Add(-vaultProbeSettle)
	e.v.probeTimeout = 300 * time.Millisecond
	return e
}

// The big partition (ADR 0016): more pages than one attempt can read. Each
// attempt answers 503 and keeps its place, the next carries on from it, and
// the key is made only once the whole partition has been read.
func TestVaultProbeResumesAcrossRequests(t *testing.T) {
	// Six pages; pages 3 and 5 do not answer the first time, so each of the
	// first two attempts runs out of time.
	want := []string{",row-1,row-2", "row-2,row-3,row-4", "row-4,row-5"}

	t.Run("unwrap", func(t *testing.T) {
		logs := captureLog(t)
		f := newFakeTable(t, 6, 0, 3, 5)
		e := newResumeEnv(t, f)
		cid := syncClientID(testXID)
		_, tok := e.device(time.Hour)
		for i := 0; i < 2; i++ {
			assertRefusal(t, e.unwrap(tok), 503, "unavailable")
			if q := strings.Join(f.queries(), ","); q != want[i] {
				t.Errorf("attempt %d asked for %q, want %q", i+1, q, want[i])
			}
			if _, ok := readVaultFile(t, e.path).Keys[cid]; ok {
				t.Fatalf("attempt %d made an entry", i+1)
			}
		}
		_, k := decodeUnwrap(t, e.unwrap(tok))
		if q := strings.Join(f.queries(), ","); q != want[2] {
			t.Errorf("the last attempt asked for %q, want %q", q, want[2])
		}
		if _, ok := readVaultFile(t, e.path).Keys[cid]; !ok || len(k) != 32 {
			t.Error("the last attempt made no entry")
		}
		l := logs.String()
		if strings.Count(l, "vault: unwrap probe out of time client="+cid+": the next request carries on") != 2 {
			t.Errorf("log: %s", l)
		}
		if strings.Contains(l, "row-") || strings.Contains(l, "probe failed") {
			t.Errorf("the log names the cursor, or calls a time-out a failure: %s", l)
		}
	})

	t.Run("create", func(t *testing.T) {
		f := newFakeTable(t, 6, 0, 3, 5)
		e := newResumeEnv(t, f)
		cid := syncClientID("other")
		for i := 0; i < 2; i++ {
			assertRefusal(t, e.vpost("/vault/create", testVaultAdmin, clientIDBody(cid)), 503, "unavailable")
			if q := strings.Join(f.queries(), ","); q != want[i] {
				t.Errorf("attempt %d asked for %q, want %q", i+1, q, want[i])
			}
		}
		if rec := e.vpost("/vault/create", testVaultAdmin, clientIDBody(cid)); rec.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", rec.Code, rec.Body)
		}
		if _, ok := readVaultFile(t, e.path).Keys[cid]; !ok {
			t.Error("create made no entry")
		}
	})

	t.Run("a sealed row on a resumed attempt", func(t *testing.T) {
		logs := captureLog(t)
		f := newFakeTable(t, 6, 5, 3)
		e := newResumeEnv(t, f)
		cid := syncClientID(testXID)
		_, tok := e.device(time.Hour)
		before := e.fileBytes()
		assertRefusal(t, e.unwrap(tok), 503, "unavailable")
		f.queries()
		assertRefusal(t, e.unwrap(tok), 503, "unavailable")
		if q := strings.Join(f.queries(), ","); q != "row-2,row-3,row-4" {
			t.Errorf("the resumed attempt asked for %q", q)
		}
		if !strings.Contains(logs.String(), "vault: unwrap refused client="+cid+": sealed without a key") {
			t.Errorf("log: %s", logs)
		}
		// The find dropped the cursor: the next attempt starts over.
		assertRefusal(t, e.unwrap(tok), 503, "unavailable")
		if q := f.queries(); len(q) == 0 || q[0] != "" {
			t.Errorf("the attempt after a find started at %q", q)
		}
		if !bytes.Equal(before, e.fileBytes()) {
			t.Error("vault.json changed")
		}
	})
}
