package main

// The key vault (ADR 0010, ADR 0015, docs/design/sync-data-lock.md): one
// 32-byte data key per account, keyed by the account's sync ClientID, each
// wrapped by a master key that only identity's environment holds
// (VAULT_MASTER_KEY). go-sync will seal synced rows with these keys (#30);
// it gets one only through the unwrap route (vault_http.go). The server holds
// the keys and can read synced data.
//
// vault.json sits beside DATA_FILE, mode 0600, saved by temp file and rename:
//
//	{"cutover": "<RFC 3339>",
//	 "check":   {"v": 1, "wrapped": "<base64>"},
//	 "keys":    {"<ClientID>": {"v": 1, "wrapped": "<base64>", "created": "<RFC 3339>", "sealed": "<RFC 3339, once marked>"}}}
//
// wrapped = 12-byte nonce | AES-256-GCM(master key version v, data key,
// aad "ngp-vault|" + ClientID + "|" + v). check wraps an empty plaintext with
// aad "ngp-vault-check|" + v, so a wrong key under the right version number
// keeps the vault off instead of wrapping new keys with it.
//
// A bad configuration turns the vault off and leaves identity running: the
// vault routes answer 503, and sign-in, the account page and deletion work.
// Destroying an entry needs no master key, so deletion destroys keys even
// with the vault off. Lock order: a.mu, the store's lock, then v.mu, which is
// held across the file's save and across no other lock and no HTTP call.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	vaultFileName = "vault.json"
	// vaultMinSecret is the shortest VAULT_INTERNAL_SECRET or SYNC_ADMIN_SECRET
	// the vault accepts (the rule ADR 0008 has for SYNC_ADMIN_SECRET).
	vaultMinSecret = 32
	// legacyTokenWindow is how long after cutover a token without dev is still
	// unwrapped: the longest lifetime identity ever gave one.
	legacyTokenWindow = 90 * 24 * time.Hour
	// vaultProbeTimeout bounds one attempt at the search for sealed rows before
	// a key is made, and it is a hard bound: a DynamoDB call still in flight at
	// the deadline is abandoned (probeSealedRows). It leaves 5 s inside
	// go-sync's 25 s wait for the unwrap (gosyncUnwrapWait) for the sign-in
	// checks and the save, and 10 s inside the vault server's 30 s
	// WriteTimeout (vaultWriteTimeout) for the 503. An attempt out of time
	// keeps its cursor for the next (ADR 0016).
	vaultProbeTimeout = 20 * time.Second
	// vaultProbeSettle is how long after the vault opens it keeps no probe
	// cursor. After a restart onto an older vault.json, go-sync can still hold
	// a key the vault no longer has, for at most unwrapMaxCache seconds in its
	// cache or 15 minutes in a seal-idle run, and that key could seal a row
	// behind a cursor. A minute more covers both (ADR 0016).
	vaultProbeSettle = unwrapMaxCache*time.Second + time.Minute
	dataKeySize      = 32
	gcmNonceSize     = 12
	gcmTagSize       = 16
)

// sealMagic starts every sealed row's Specifics (the sealed format, ADR 0010).
var sealMagic = []byte{0x00, 'N', 'G', 'S', 0x01}

var (
	errVaultOff    = errors.New("the vault is off")
	errEntryExists = errors.New("the entry exists")
	errNoEntry     = errors.New("no entry")
	errEntryBroken = errors.New("the entry does not open")
	errLegacy      = errors.New("token without dev refused")
	// errProbeOutOfTime is a probe attempt that ran out of time, or whose
	// request went away: its progress is kept for the next attempt.
	errProbeOutOfTime = errors.New("the probe ran past its time limit")
)

// probeFunc reports whether clientID's partition holds a sealed row, starting
// after from (an ExclusiveStartKey; empty is the beginning). reached is the
// last LastEvaluatedKey whose page was read in full and held no sealed row,
// returned with every error; it equals from when no page completed.
type probeFunc func(ctx context.Context, clientID string, from json.RawMessage) (found bool, reached json.RawMessage, err error)

// probeState is one ClientID's probe cursor, in memory only (ADR 0016). It
// lives only while the account has had no entry: sealing needs a key, and a
// key needs an entry, so no row behind it can have become sealed since.
type probeState struct {
	cursor json.RawMessage
}

type vaultEntry struct {
	V       int        `json:"v"`
	Wrapped string     `json:"wrapped"`
	Created time.Time  `json:"created"`
	Sealed  *time.Time `json:"sealed,omitempty"`
}

type vaultCheck struct {
	V       int    `json:"v"`
	Wrapped string `json:"wrapped"`
}

type vaultFile struct {
	Cutover time.Time             `json:"cutover"`
	Check   vaultCheck            `json:"check"`
	Keys    map[string]vaultEntry `json:"keys"`
}

type masterKey struct {
	version int
	key     []byte
	hex     string
}

// parseMasterKey reads "<version>:<64 hex>", version a decimal integer of 1
// or more. Its errors never contain the value.
func parseMasterKey(s string) (masterKey, error) {
	colon := strings.IndexByte(s, ':')
	if colon < 1 {
		return masterKey{}, errors.New("want <version>:<64 hex>")
	}
	vs := s[:colon]
	for _, c := range vs {
		if c < '0' || c > '9' {
			return masterKey{}, errors.New("the version is not a number")
		}
	}
	v, err := strconv.Atoi(vs)
	if err != nil || v < 1 || len(vs) > 9 {
		return masterKey{}, errors.New("the version must be 1 or more")
	}
	h := s[colon+1:]
	if len(h) != 2*dataKeySize {
		return masterKey{}, errors.New("the key is not 64 hex characters")
	}
	k, err := hex.DecodeString(h)
	if err != nil {
		return masterKey{}, errors.New("the key is not hex")
	}
	return masterKey{version: v, key: k, hex: strings.ToLower(h)}, nil
}

func entryAAD(clientID string, v int) string {
	return "ngp-vault|" + clientID + "|" + strconv.Itoa(v)
}

func checkAAD(v int) string { return "ngp-vault-check|" + strconv.Itoa(v) }

// wrapWith seals plaintext under k with a fresh nonce from crypto/rand. No
// code path takes a nonce from anywhere else.
func wrapWith(k masterKey, plaintext []byte, aad string) (string, error) {
	block, err := aes.NewCipher(k.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, plaintext, []byte(aad))), nil
}

// unwrapWith opens what wrapWith sealed. The tag is checked before any byte
// of the plaintext is returned.
func unwrapWith(k masterKey, wrapped, aad string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil || len(b) < gcmNonceSize+gcmTagSize {
		return nil, errEntryBroken
	}
	block, err := aes.NewCipher(k.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, b[:gcmNonceSize], b[gcmNonceSize:], []byte(aad))
	if err != nil {
		return nil, errEntryBroken
	}
	return out, nil
}

// vaultConfig is what openVault reads: the environment, in production
// (startVaultFromEnv).
type vaultConfig struct {
	Path           string
	Master         string // VAULT_MASTER_KEY
	MasterOld      string // VAULT_MASTER_KEY_OLD
	InternalSecret string // VAULT_INTERNAL_SECRET
	JWTSecret      string // SYNC_JWT_SECRET
	AdminSecret    string // SYNC_ADMIN_SECRET
	// Probe reports whether the account's partition holds a sealed row. nil
	// when the sync table is not configured, which keeps the vault off.
	Probe probeFunc
	Now   func() time.Time
}

type Vault struct {
	path string
	now  func() time.Time
	// syncFile flushes a file to disk; nil is (*os.File).Sync. Tests set it
	// to see what writeFile syncs, or to make a sync fail.
	syncFile func(*os.File) error

	// Set by openVault and never changed after.
	ready          bool
	cur            masterKey
	internalSecret string // "" matches no request
	adminSecret    string // "" matches no request
	probe          probeFunc
	openedAt       time.Time     // when openVault ran: no cursor before vaultProbeSettle after it
	probeTimeout   time.Duration // vaultProbeTimeout; tests shorten it

	mu   sync.Mutex
	file vaultFile // only when ready; memory never runs ahead of the file
	// resume holds each ClientID's probe cursor (ADR 0016). Never saved:
	// any restart starts every probe over.
	resume map[string]*probeState
}

func vaultPathFor(dataFile string) string {
	return filepath.Join(filepath.Dir(dataFile), vaultFileName)
}

// offVault is a vault that is off but can still destroy entries in the file
// at path.
func offVault(path string) *Vault { return &Vault{path: path, now: time.Now} }

// openVault returns the vault, ready or off; never nil. When it is off it
// logs one line saying why, which names no key and no secret.
func openVault(c vaultConfig) *Vault {
	v := offVault(c.Path)
	if c.Now != nil {
		v.now = c.Now
	}
	if len(c.InternalSecret) >= vaultMinSecret && c.InternalSecret != c.JWTSecret && c.InternalSecret != c.AdminSecret {
		v.internalSecret = c.InternalSecret
	}
	if len(c.AdminSecret) >= vaultMinSecret && c.AdminSecret != c.JWTSecret {
		v.adminSecret = c.AdminSecret
	}
	f, cur, err := v.start(c)
	if err != nil {
		log.Printf("vault is off: %v", err)
		return v
	}
	v.ready, v.cur, v.file, v.probe = true, cur, f, c.Probe
	v.openedAt, v.probeTimeout, v.resume = v.now(), vaultProbeTimeout, map[string]*probeState{}
	log.Printf("vault ready: master key version %d, %d entries", cur.version, len(f.Keys))
	return v
}

// reuses reports whether the master key's value equals secret.
func (k masterKey) reuses(raw, secret string) bool {
	return secret != "" && (secret == raw || strings.EqualFold(secret, k.hex))
}

// start checks the configuration, opens or creates the file and rotates. On
// any error the file on disk is unchanged (a new file is only written last).
func (v *Vault) start(c vaultConfig) (vaultFile, masterKey, error) {
	var none vaultFile
	if c.Master == "" {
		return none, masterKey{}, errors.New("VAULT_MASTER_KEY is not set, so the vault is not configured")
	}
	cur, err := parseMasterKey(c.Master)
	if err != nil {
		return none, masterKey{}, fmt.Errorf("VAULT_MASTER_KEY is malformed: %v", err)
	}
	if len(c.InternalSecret) < vaultMinSecret {
		return none, masterKey{}, fmt.Errorf("VAULT_INTERNAL_SECRET is not set or shorter than %d characters", vaultMinSecret)
	}
	others := []struct{ name, val string }{
		{"SYNC_JWT_SECRET", c.JWTSecret},
		{"SYNC_ADMIN_SECRET", c.AdminSecret},
		{"VAULT_INTERNAL_SECRET", c.InternalSecret},
	}
	for _, o := range others {
		if cur.reuses(c.Master, o.val) {
			return none, masterKey{}, fmt.Errorf("VAULT_MASTER_KEY equals %s", o.name)
		}
	}
	if c.InternalSecret == c.JWTSecret || c.InternalSecret == c.AdminSecret {
		return none, masterKey{}, errors.New("VAULT_INTERNAL_SECRET equals SYNC_JWT_SECRET or SYNC_ADMIN_SECRET")
	}
	var old *masterKey
	if c.MasterOld != "" {
		o, err := parseMasterKey(c.MasterOld)
		if err != nil {
			return none, masterKey{}, fmt.Errorf("VAULT_MASTER_KEY_OLD is malformed: %v", err)
		}
		if o.version >= cur.version || o.hex == cur.hex {
			return none, masterKey{}, errors.New("VAULT_MASTER_KEY_OLD must be a different key on a lower version than VAULT_MASTER_KEY")
		}
		for _, x := range others {
			if o.reuses(c.MasterOld, x.val) {
				return none, masterKey{}, fmt.Errorf("VAULT_MASTER_KEY_OLD equals %s", x.name)
			}
		}
		old = &o
	}
	if c.Probe == nil {
		return none, masterKey{}, errors.New("the sync table is not configured (AWS_ENDPOINT, TABLE_NAME), so the vault cannot check for sealed rows")
	}

	b, err := os.ReadFile(v.path)
	if errors.Is(err, os.ErrNotExist) {
		f := vaultFile{Cutover: v.now().UTC().Truncate(time.Second), Keys: map[string]vaultEntry{}}
		w, err := wrapWith(cur, nil, checkAAD(cur.version))
		if err != nil {
			return none, masterKey{}, err
		}
		f.Check = vaultCheck{V: cur.version, Wrapped: w}
		if err := v.save(f); err != nil {
			return none, masterKey{}, fmt.Errorf("cannot create %s: %v", vaultFileName, err)
		}
		log.Printf("vault: created %s, cutover %s", vaultFileName, f.Cutover.Format(time.RFC3339))
		return f, cur, nil
	}
	if err != nil {
		return none, masterKey{}, fmt.Errorf("%s is unreadable: %v", vaultFileName, err)
	}
	var f vaultFile
	if err := json.Unmarshal(b, &f); err != nil {
		return none, masterKey{}, fmt.Errorf("%s does not parse", vaultFileName)
	}
	if f.Keys == nil {
		f.Keys = map[string]vaultEntry{}
	}
	if f.Cutover.IsZero() || f.Cutover.Unix() <= 0 || f.Cutover.After(v.now()) {
		return none, masterKey{}, fmt.Errorf("%s has a missing, zero or future cutover", vaultFileName)
	}

	// Rotation: everything on the old version is opened with the old key and
	// wrapped again with the current one, in memory, then saved once.
	rotated := false
	keyFor := func(ver int) (masterKey, bool) {
		if ver == cur.version {
			return cur, true
		}
		if old != nil && ver == old.version {
			return *old, true
		}
		return masterKey{}, false
	}
	k, ok := keyFor(f.Check.V)
	if !ok {
		return none, masterKey{}, fmt.Errorf("the check value is on version %d, which matches neither master key", f.Check.V)
	}
	if _, err := unwrapWith(k, f.Check.Wrapped, checkAAD(k.version)); err != nil {
		return none, masterKey{}, fmt.Errorf("the check value does not open with the master key of version %d: wrong key", k.version)
	}
	if k.version != cur.version {
		w, err := wrapWith(cur, nil, checkAAD(cur.version))
		if err != nil {
			return none, masterKey{}, err
		}
		f.Check = vaultCheck{V: cur.version, Wrapped: w}
		rotated = true
	}
	keys := make(map[string]vaultEntry, len(f.Keys))
	for id, e := range f.Keys {
		k, ok := keyFor(e.V)
		if !ok {
			return none, masterKey{}, fmt.Errorf("an entry is on version %d, which matches neither master key", e.V)
		}
		if k.version != cur.version {
			dk, err := unwrapWith(k, e.Wrapped, entryAAD(id, k.version))
			if err != nil {
				return none, masterKey{}, fmt.Errorf("an entry on version %d does not open with VAULT_MASTER_KEY_OLD", k.version)
			}
			w, err := wrapWith(cur, dk, entryAAD(id, cur.version))
			clear(dk)
			if err != nil {
				return none, masterKey{}, err
			}
			e.V, e.Wrapped = cur.version, w
			rotated = true
		}
		keys[id] = e
	}
	f.Keys = keys
	if rotated {
		if err := v.save(f); err != nil {
			return none, masterKey{}, fmt.Errorf("cannot save the rotated %s: %v", vaultFileName, err)
		}
		log.Printf("vault: every entry is now on master key version %d", cur.version)
	}
	if old != nil {
		log.Printf("vault: nothing is on version %d any more; VAULT_MASTER_KEY_OLD can be removed", old.version)
	}
	return f, cur, nil
}

// save writes f to the file by temp file and rename, mode 0600. The caller
// holds v.mu, or owns v alone (start).
func (v *Vault) save(f vaultFile) error {
	b, err := json.MarshalIndent(&f, "", "  ")
	if err != nil {
		return err
	}
	return v.writeFile(b)
}

// writeFile returns only once vault.json and its folder entry are on disk:
// the temp file is synced and closed before the rename, and the folder is
// synced after it. A key is handed out only after a save, so a VM reset can
// never bring back a vault.json without a key that has already sealed rows.
// Any failed step is a failed save, and the caller rolls memory back.
func (v *Vault) writeFile(b []byte) error {
	tmp := v.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fail(err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fail(err)
	}
	if err := v.fsync(f); err != nil {
		_ = f.Close()
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, v.path); err != nil {
		return fail(err)
	}
	dir, err := os.Open(filepath.Dir(v.path))
	if err != nil {
		return err
	}
	err = v.fsync(dir)
	if cerr := dir.Close(); err == nil {
		err = cerr
	}
	return err
}

// fsync flushes f to disk; tests replace it through syncFile.
func (v *Vault) fsync(f *os.File) error {
	if v.syncFile != nil {
		return v.syncFile(f)
	}
	return f.Sync()
}

// Ready reports whether the vault started with a usable master key.
func (v *Vault) Ready() bool { return v.ready }

// cutover is when vault.json was first created; false when the vault is off.
func (v *Vault) cutover() (time.Time, bool) {
	if !v.ready {
		return time.Time{}, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.file.Cutover, true
}

// checkLegacy refuses a token without dev issued after cutover, or used more
// than legacyTokenWindow after it. With the vault off there is no cutover and
// nothing is refused here: the request gets the vault's 503 instead.
func (v *Vault) checkLegacy(c *Claims) error {
	if c.Dev != "" {
		return nil
	}
	cut, ok := v.cutover()
	if !ok {
		return nil
	}
	if c.Iat > cut.Unix() || v.now().After(cut.Add(legacyTokenWindow)) {
		return errLegacy
	}
	return nil
}

// hasEntry reports whether clientID has an entry.
func (v *Vault) hasEntry(clientID string) (bool, error) {
	if !v.ready {
		return false, errVaultOff
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.file.Keys[clientID]
	return ok, nil
}

// getOrCreate returns clientID's data key and whether the entry is marked
// sealed. With no entry it makes one only when mayCreate (the caller probed
// the partition and found no sealed row since it last saw no entry), and
// returns the key only after the save that holds it has succeeded.
func (v *Vault) getOrCreate(clientID string, mayCreate bool) ([]byte, bool, error) {
	if !v.ready {
		return nil, false, errVaultOff
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if e, ok := v.file.Keys[clientID]; ok {
		if e.V != v.cur.version {
			return nil, false, errEntryBroken
		}
		dk, err := unwrapWith(v.cur, e.Wrapped, entryAAD(clientID, e.V))
		if err != nil || len(dk) != dataKeySize {
			return nil, false, errEntryBroken
		}
		return dk, e.Sealed != nil, nil
	}
	if !mayCreate {
		return nil, false, errNoEntry
	}
	dk, err := v.createLocked(clientID)
	return dk, false, err
}

// Get returns clientID's data key when it has an entry, and found = false
// when it has none. It never creates an entry and never saves the file: the
// web viewer (viewer.go, ADR 0013) reads with it, and a key made there would
// make seal-idle skip the account for good (ADR 0012). The vault off, or an
// entry that does not open, is an error. sealed is whether the entry is
// marked sealed: then every row of the account carries the magic, and one
// without it is not read as it is (ADR 0012). The caller zeroes the key.
func (v *Vault) Get(clientID string) (key []byte, sealed, found bool, err error) {
	dk, sealed, err := v.getOrCreate(clientID, false)
	if errors.Is(err, errNoEntry) {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	return dk, sealed, true, nil
}

// create makes clientID's data key when it has no entry. It never opens an
// existing one: errEntryExists carries nothing.
func (v *Vault) create(clientID string) ([]byte, error) {
	if !v.ready {
		return nil, errVaultOff
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.file.Keys[clientID]; ok {
		return nil, errEntryExists
	}
	return v.createLocked(clientID)
}

func (v *Vault) createLocked(clientID string) ([]byte, error) {
	dk := make([]byte, dataKeySize)
	if _, err := rand.Read(dk); err != nil {
		return nil, err
	}
	w, err := wrapWith(v.cur, dk, entryAAD(clientID, v.cur.version))
	if err != nil {
		return nil, err
	}
	v.file.Keys[clientID] = vaultEntry{V: v.cur.version, Wrapped: w, Created: v.now().UTC().Truncate(time.Second)}
	if err := v.save(v.file); err != nil {
		delete(v.file.Keys, clientID)
		clear(dk)
		return nil, err
	}
	// From here a row can be sealed anywhere in the partition.
	delete(v.resume, clientID)
	return dk, nil
}

// markSealed records that clientID's partition has no row without the magic
// left. It never clears the mark, never opens the key and returns nothing.
func (v *Vault) markSealed(clientID string) error {
	if !v.ready {
		return errVaultOff
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	e, ok := v.file.Keys[clientID]
	if !ok {
		return errNoEntry
	}
	if e.Sealed != nil {
		return nil
	}
	now := v.now().UTC().Truncate(time.Second)
	marked := e
	marked.Sealed = &now
	v.file.Keys[clientID] = marked
	if err := v.save(v.file); err != nil {
		v.file.Keys[clientID] = e
		return err
	}
	return nil
}

// Destroy removes clientID's entry from vault.json. It needs no master key,
// so it works with the vault off. No entry, or no file, is success with no
// write; a file that does not parse is an error.
func (v *Vault) Destroy(clientID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ready {
		// The account may have had a key until now: whatever an earlier
		// probe covered is no longer known to be clean.
		delete(v.resume, clientID)
		e, ok := v.file.Keys[clientID]
		if !ok {
			return nil
		}
		delete(v.file.Keys, clientID)
		if err := v.save(v.file); err != nil {
			v.file.Keys[clientID] = e
			return err
		}
		return nil
	}
	// Off: edit the file as it is, keeping every other field byte for byte
	// in meaning.
	b, err := os.ReadFile(v.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return fmt.Errorf("%s does not parse", vaultFileName)
	}
	var keys map[string]json.RawMessage
	if raw, ok := top["keys"]; ok {
		if err := json.Unmarshal(raw, &keys); err != nil {
			return fmt.Errorf("%s does not parse", vaultFileName)
		}
	}
	if _, ok := keys[clientID]; !ok {
		return nil
	}
	delete(keys, clientID)
	kb, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	top["keys"] = kb
	out, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return err
	}
	return v.writeFile(out)
}

// probeSealed reports whether clientID's partition already holds a sealed
// row. One call is one attempt of at most v.probeTimeout; an attempt that
// does not finish keeps its cursor, and the next attempt for the same
// ClientID carries on from it (ADR 0016). The search is an HTTP call: v.mu is
// held only to take the cursor and to write it back, never across it.
func (v *Vault) probeSealed(ctx context.Context, clientID string) (bool, error) {
	if v.probe == nil {
		return false, errVaultOff
	}
	var st *probeState
	var from json.RawMessage
	v.mu.Lock()
	// Within vaultProbeSettle of opening, a key from before the restart may
	// still be sealing rows: start over and keep nothing.
	if !v.now().Before(v.openedAt.Add(vaultProbeSettle)) {
		st = v.resume[clientID]
		if st == nil {
			st = &probeState{}
			v.resume[clientID] = st
		}
		from = st.cursor
	}
	v.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, v.probeTimeout)
	defer cancel()
	found, reached, err := v.probe(ctx, clientID, from)

	if st != nil {
		v.mu.Lock()
		// A state deleted or replaced meanwhile (an entry was made or
		// destroyed) is never written back.
		if v.resume[clientID] == st {
			switch {
			case err == nil: // a sealed row found, or the end reached
				delete(v.resume, clientID)
			case bytes.Equal(st.cursor, from):
				st.cursor = reached
				// Otherwise another attempt moved it first: this one's
				// progress is dropped, never moved back.
			}
		}
		v.mu.Unlock()
	}
	return found, err
}

// probeSealedRows searches the account's partition in the sync table for a
// row whose Specifics begins with the seal magic: a base-table Query on
// ClientID, filtered by begins_with, projecting ID only, starting after from
// and following LastEvaluatedKey until the first match, the end of the
// partition, or ctx's end. It returns at ctx's end even with a Query in
// flight: that call ends by itself within the DynamoDB client's timeout
// (dynamo.go), and its answer is thrown away. reached is as probeFunc says.
// It only reads (ADR 0008: go-sync is the table's only writer).
func probeSealedRows(ctx context.Context, d *dynamoClient, clientID string, from json.RawMessage) (bool, json.RawMessage, error) {
	reached := from
	type answer struct {
		raw []byte
		err error
	}
	for {
		if ctx.Err() != nil {
			return false, reached, errProbeOutOfTime
		}
		body := map[string]any{
			"TableName":              d.table,
			"KeyConditionExpression": "ClientID = :c",
			"FilterExpression":       "begins_with(#sp, :m)",
			"ProjectionExpression":   "#id",
			"ExpressionAttributeNames": map[string]string{
				"#sp": "Specifics",
				"#id": "ID",
			},
			"ExpressionAttributeValues": map[string]any{
				":c": map[string]string{"S": clientID},
				":m": map[string]string{"B": base64.StdEncoding.EncodeToString(sealMagic)},
			},
		}
		if len(reached) > 0 {
			body["ExclusiveStartKey"] = reached
		}
		payload, err := json.Marshal(body)
		if err != nil {
			return false, reached, err
		}
		ch := make(chan answer, 1) // buffered: an abandoned call never blocks
		go func() {
			raw, err := d.call("DynamoDB_20120810.Query", payload)
			ch <- answer{raw, err}
		}()
		var a answer
		select {
		case a = <-ch:
		case <-ctx.Done():
			return false, reached, errProbeOutOfTime
		}
		if a.err != nil {
			return false, reached, errors.New("the sync table query failed")
		}
		var out struct {
			Items            []json.RawMessage `json:"Items"`
			LastEvaluatedKey json.RawMessage   `json:"LastEvaluatedKey"`
		}
		if err := json.Unmarshal(a.raw, &out); err != nil {
			return false, reached, errors.New("the sync table answered something unreadable")
		}
		if len(out.Items) > 0 {
			return true, reached, nil
		}
		if len(out.LastEvaluatedKey) == 0 || string(out.LastEvaluatedKey) == "null" {
			return false, nil, nil
		}
		reached = out.LastEvaluatedKey
	}
}
