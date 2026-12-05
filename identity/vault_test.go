package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	testMasterHexA = strings.Repeat("a1", 32)
	testMasterA    = "1:" + testMasterHexA
	testMasterB    = "1:" + strings.Repeat("b2", 32) // another key under version 1
	testMasterHex2 = strings.Repeat("c3", 32)
	testMaster2    = "2:" + testMasterHex2
	testInternal   = strings.Repeat("i9", 20)
	testVaultAdmin = strings.Repeat("d8", 20)
)

func noSealedRows(context.Context, string, json.RawMessage) (bool, json.RawMessage, error) {
	return false, nil, nil
}

func sealedRowFound(_ context.Context, _ string, from json.RawMessage) (bool, json.RawMessage, error) {
	return true, from, nil
}

// testVaultConfig is a ready configuration with its file in dir.
func testVaultConfig(dir string) vaultConfig {
	return vaultConfig{
		Path:           filepath.Join(dir, vaultFileName),
		Master:         testMasterA,
		InternalSecret: testInternal,
		JWTSecret:      "test-secret",
		AdminSecret:    testVaultAdmin,
		Probe:          noSealedRows,
	}
}

func mustReady(t *testing.T, c vaultConfig) *Vault {
	t.Helper()
	v := openVault(c)
	if !v.Ready() {
		t.Fatal("the vault is off")
	}
	return v
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readVaultFile(t *testing.T, path string) vaultFile {
	t.Helper()
	var f vaultFile
	if err := json.Unmarshal(readFile(t, path), &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// captureLog sends the standard logger to a buffer until the test ends.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return buf
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// V1: the file's mode, fields and wrapping, and a cutover that never changes.
func TestVaultFile(t *testing.T) {
	dir := t.TempDir()
	c := testVaultConfig(dir)
	v := mustReady(t, c)
	st, err := os.Stat(c.Path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
	if _, err := os.Stat(c.Path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a temp file remains: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(readFile(t, c.Path), &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"cutover", "check", "keys"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("vault.json has no %q", k)
		}
	}
	first := string(raw["cutover"])

	cid := syncClientID(testXID)
	if _, err := v.create(cid); err != nil {
		t.Fatal(err)
	}
	f := readVaultFile(t, c.Path)
	e := f.Keys[cid]
	b, err := base64.StdEncoding.DecodeString(e.Wrapped)
	if err != nil || len(b) != 12+32+16 {
		t.Fatalf("wrapped is %d bytes (%v), want 60", len(b), err)
	}
	k, _ := parseMasterKey(testMasterA)
	if _, err := unwrapWith(k, e.Wrapped, entryAAD(cid, 1)); err != nil {
		t.Errorf("the entry does not open with its own aad: %v", err)
	}
	if _, err := unwrapWith(k, e.Wrapped, entryAAD(syncClientID("other"), 1)); err == nil {
		t.Error("the entry opens under another ClientID")
	}
	if _, err := unwrapWith(k, e.Wrapped, entryAAD(cid, 2)); err == nil {
		t.Error("the entry opens under another version")
	}

	// A restart keeps cutover exactly.
	mustReady(t, c)
	if err := json.Unmarshal(readFile(t, c.Path), &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["cutover"]) != first {
		t.Errorf("cutover changed: %s, then %s", first, raw["cutover"])
	}
}

// V2: every bad configuration leaves the vault off and writes no file.
func TestVaultConfigRefused(t *testing.T) {
	cases := map[string]func(*vaultConfig){
		"unset":                       func(c *vaultConfig) { c.Master = "" },
		"no colon":                    func(c *vaultConfig) { c.Master = testMasterHexA },
		"version 0":                   func(c *vaultConfig) { c.Master = "0:" + testMasterHexA },
		"version not a number":        func(c *vaultConfig) { c.Master = "v1:" + testMasterHexA },
		"signed version":              func(c *vaultConfig) { c.Master = "+1:" + testMasterHexA },
		"63 hex":                      func(c *vaultConfig) { c.Master = "1:" + testMasterHexA[1:] },
		"not hex":                     func(c *vaultConfig) { c.Master = "1:" + strings.Repeat("zz", 32) },
		"equal to SYNC_JWT_SECRET":    func(c *vaultConfig) { c.JWTSecret = c.Master },
		"hex equal to SYNC_JWT":       func(c *vaultConfig) { c.JWTSecret = testMasterHexA },
		"equal to SYNC_ADMIN_SECRET":  func(c *vaultConfig) { c.AdminSecret = testMasterHexA },
		"equal to internal secret":    func(c *vaultConfig) { c.InternalSecret = testMasterHexA },
		"internal secret unset":       func(c *vaultConfig) { c.InternalSecret = "" },
		"internal secret 31 chars":    func(c *vaultConfig) { c.InternalSecret = strings.Repeat("x", 31) },
		"internal equals admin":       func(c *vaultConfig) { c.InternalSecret = c.AdminSecret },
		"internal equals JWT":         func(c *vaultConfig) { c.JWTSecret = c.InternalSecret },
		"no sync table":               func(c *vaultConfig) { c.Probe = nil },
		"old key malformed":           func(c *vaultConfig) { c.Master, c.MasterOld = testMaster2, "1:abc" },
		"old key on a higher version": func(c *vaultConfig) { c.MasterOld = testMaster2 },
		"old key is the new key":      func(c *vaultConfig) { c.Master, c.MasterOld = testMaster2, "1:"+testMasterHex2 },
		"old key equal to JWT":        func(c *vaultConfig) { c.Master, c.MasterOld, c.JWTSecret = testMaster2, testMasterA, testMasterHexA },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := testVaultConfig(t.TempDir())
			mutate(&c)
			v := openVault(c)
			if v.Ready() {
				t.Fatal("the vault is ready")
			}
			if _, err := os.Stat(c.Path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a file was written: %v", err)
			}
			if _, _, err := v.getOrCreate(syncClientID(testXID), true); !errors.Is(err, errVaultOff) {
				t.Errorf("getOrCreate on an off vault: %v", err)
			}
		})
	}
}

// V3: a wrong key under the right version number keeps the vault off and
// changes nothing in the file.
func TestVaultWrongKeyRightVersion(t *testing.T) {
	c := testVaultConfig(t.TempDir())
	v := mustReady(t, c)
	if _, err := v.create(syncClientID(testXID)); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, c.Path)
	c.Master = testMasterB
	if openVault(c).Ready() {
		t.Fatal("ready with the wrong key")
	}
	if !bytes.Equal(before, readFile(t, c.Path)) {
		t.Error("the file changed")
	}
}

// V4: rotation re-wraps every entry and the check in one save, with the same
// data keys and the same cutover; an entry on an unknown version, or a wrong
// old key, keeps the vault off and the file unchanged.
func TestVaultRotation(t *testing.T) {
	dir := t.TempDir()
	c := testVaultConfig(dir)
	v := mustReady(t, c)
	ids := []string{syncClientID("a"), syncClientID("b"), syncClientID("c")}
	keys := map[string][]byte{}
	for _, id := range ids {
		k, err := v.create(id)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = k
	}
	v1 := readFile(t, c.Path)
	cut := readVaultFile(t, c.Path).Cutover

	t.Run("unknown version", func(t *testing.T) {
		d := t.TempDir()
		cc := c
		cc.Path = filepath.Join(d, vaultFileName)
		f := readVaultFile(t, c.Path)
		e := f.Keys[ids[1]]
		e.V = 7
		f.Keys[ids[1]] = e
		b, _ := json.Marshal(f)
		if err := os.WriteFile(cc.Path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cc.Master, cc.MasterOld = testMaster2, testMasterA
		if openVault(cc).Ready() {
			t.Fatal("ready with an entry on version 7")
		}
		if !bytes.Equal(b, readFile(t, cc.Path)) {
			t.Error("the file changed")
		}
	})
	t.Run("wrong old key", func(t *testing.T) {
		cc := c
		cc.Master, cc.MasterOld = testMaster2, testMasterB
		if openVault(cc).Ready() {
			t.Fatal("ready with a wrong old key")
		}
		if !bytes.Equal(v1, readFile(t, c.Path)) {
			t.Error("the file changed")
		}
	})

	logs := captureLog(t)
	c.Master, c.MasterOld = testMaster2, testMasterA
	v2 := mustReady(t, c)
	f := readVaultFile(t, c.Path)
	if f.Check.V != 2 {
		t.Errorf("check on version %d", f.Check.V)
	}
	if !f.Cutover.Equal(cut) {
		t.Errorf("cutover %v, was %v", f.Cutover, cut)
	}
	for _, id := range ids {
		if f.Keys[id].V != 2 {
			t.Errorf("entry on version %d", f.Keys[id].V)
		}
		k, _, err := v2.getOrCreate(id, false)
		if err != nil || !bytes.Equal(k, keys[id]) {
			t.Errorf("data key changed by rotation (%v)", err)
		}
	}
	if !strings.Contains(logs.String(), "VAULT_MASTER_KEY_OLD can be removed") {
		t.Errorf("no removal line in the log: %s", logs)
	}
	// The old key no longer opens anything; the vault opens without it.
	c.MasterOld = ""
	mustReady(t, c)
	c.Master = testMasterA
	if openVault(c).Ready() {
		t.Error("ready on the old key after rotation")
	}
}

// V5: cutover must be present, not zero and not in the future.
func TestVaultCutoverValidated(t *testing.T) {
	for name, cut := range map[string]string{
		"missing": "",
		"zero":    `"cutover":"0001-01-01T00:00:00Z",`,
		"epoch":   `"cutover":"1970-01-01T00:00:00Z",`,
		"future":  `"cutover":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `",`,
	} {
		t.Run(name, func(t *testing.T) {
			c := testVaultConfig(t.TempDir())
			k, _ := parseMasterKey(testMasterA)
			w, _ := wrapWith(k, nil, checkAAD(1))
			b := []byte(`{` + cut + `"check":{"v":1,"wrapped":"` + w + `"},"keys":{}}`)
			if err := os.WriteFile(c.Path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if openVault(c).Ready() {
				t.Fatal("ready")
			}
			if !bytes.Equal(b, readFile(t, c.Path)) {
				t.Error("the file changed")
			}
		})
	}
}

// Destroying needs no master key, is idempotent, and keeps the rest.
func TestVaultDestroy(t *testing.T) {
	c := testVaultConfig(t.TempDir())
	v := mustReady(t, c)
	a, b := syncClientID("a"), syncClientID("b")
	for _, id := range []string{a, b} {
		if _, err := v.create(id); err != nil {
			t.Fatal(err)
		}
	}
	before := readFile(t, c.Path)
	if err := v.Destroy(syncClientID("none")); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, readFile(t, c.Path)) {
		t.Error("destroying a missing entry wrote the file")
	}
	if err := v.Destroy(a); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(readFile(t, c.Path)), a) {
		t.Error("the entry is still in the file")
	}

	// Off (no master key): the file is edited as it is.
	cut := readVaultFile(t, c.Path).Cutover
	wrappedB := readVaultFile(t, c.Path).Keys[b].Wrapped
	off := openVault(vaultConfig{Path: c.Path})
	if off.Ready() {
		t.Fatal("ready with no key")
	}
	if err := off.Destroy(b); err != nil {
		t.Fatal(err)
	}
	f := readVaultFile(t, c.Path)
	if _, ok := f.Keys[b]; ok || strings.Contains(string(readFile(t, c.Path)), wrappedB) {
		t.Error("the off vault left the entry")
	}
	if !f.Cutover.Equal(cut) || f.Check.Wrapped == "" {
		t.Error("the off vault lost cutover or check")
	}
	if st, _ := os.Stat(c.Path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	if err := off.Destroy(b); err != nil {
		t.Errorf("second destroy: %v", err)
	}
	if err := offVault(filepath.Join(t.TempDir(), vaultFileName)).Destroy(b); err != nil {
		t.Errorf("destroy with no file: %v", err)
	}
	bad := filepath.Join(t.TempDir(), vaultFileName)
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := offVault(bad).Destroy(b); err == nil {
		t.Error("destroy in a file that does not parse succeeded")
	}
}

// Two first unwraps end with one stored key, which both get; an unwrap racing
// a create ends with one key, and a create that loses gets nothing.
func TestVaultOneKeyPerAccount(t *testing.T) {
	c := testVaultConfig(t.TempDir())
	v := mustReady(t, c)
	id := syncClientID("race")
	var wg sync.WaitGroup
	got := make([][]byte, 8)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			k, _, err := v.getOrCreate(id, true)
			if err != nil {
				t.Error(err)
			}
			got[i] = k
		}(i)
	}
	wg.Wait()
	for _, k := range got[1:] {
		if !bytes.Equal(k, got[0]) {
			t.Fatal("two keys handed out for one account")
		}
	}
	if n := len(readVaultFile(t, c.Path).Keys); n != 1 {
		t.Errorf("%d entries", n)
	}

	id2 := syncClientID("race2")
	var created, unwrapped []byte
	var createErr error
	wg.Add(2)
	go func() { defer wg.Done(); created, createErr = v.create(id2) }()
	go func() { defer wg.Done(); unwrapped, _, _ = v.getOrCreate(id2, true) }()
	wg.Wait()
	if createErr == nil && !bytes.Equal(created, unwrapped) {
		t.Error("create and unwrap hold different keys")
	}
	if createErr != nil && (!errors.Is(createErr, errEntryExists) || created != nil) {
		t.Errorf("losing create: %v, key %v", createErr, created != nil)
	}
	if _, err := v.create(id2); !errors.Is(err, errEntryExists) {
		t.Errorf("create of an existing entry: %v", err)
	}
}

// A failed save returns no key and leaves no entry.
func TestVaultFailedSaveNoKey(t *testing.T) {
	c := testVaultConfig(t.TempDir())
	v := mustReady(t, c)
	v.path = filepath.Join(t.TempDir(), "missing", vaultFileName)
	id := syncClientID(testXID)
	if k, _, err := v.getOrCreate(id, true); err == nil || k != nil {
		t.Fatalf("getOrCreate with a failing save: %v", err)
	}
	if k, err := v.create(id); err == nil || k != nil {
		t.Fatalf("create with a failing save: %v", err)
	}
	if has, _ := v.hasEntry(id); has {
		t.Error("the entry stayed in memory")
	}
	v.path = c.Path
	if len(readVaultFile(t, c.Path).Keys) != 0 {
		t.Error("an entry reached the file")
	}
}

// A save syncs the temp file, holding the new bytes, before the rename, and
// the folder after it, all before the key is handed out.
func TestVaultSaveSyncsFileAndFolder(t *testing.T) {
	c := testVaultConfig(t.TempDir())
	v := mustReady(t, c)
	dir := filepath.Dir(c.Path)
	var synced []string
	v.syncFile = func(f *os.File) error {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.IsDir() {
			synced = append(synced, "dir:"+f.Name())
		} else {
			b, err := os.ReadFile(f.Name())
			if err != nil {
				return err
			}
			if _, err := os.Stat(c.Path); err == nil && bytes.Equal(readFile(t, c.Path), b) {
				t.Error("the temp file was synced after vault.json already held its bytes")
			}
			synced = append(synced, "file:"+f.Name())
		}
		return f.Sync()
	}
	id := syncClientID(testXID)
	k, _, err := v.getOrCreate(id, true)
	if err != nil || k == nil {
		t.Fatalf("getOrCreate: %v", err)
	}
	want := []string{"file:" + c.Path + ".tmp", "dir:" + dir}
	if strings.Join(synced, "\n") != strings.Join(want, "\n") {
		t.Fatalf("synced %q, want %q", synced, want)
	}
	if _, ok := readVaultFile(t, c.Path).Keys[id]; !ok {
		t.Error("the entry is not in vault.json")
	}
}

// A failed sync, of the temp file or of the folder, is a failed save: no key
// is handed out and memory rolls back.
func TestVaultFailedSyncNoKey(t *testing.T) {
	for _, which := range []string{"file", "dir"} {
		t.Run(which, func(t *testing.T) {
			c := testVaultConfig(t.TempDir())
			v := mustReady(t, c)
			before := readFile(t, c.Path)
			v.syncFile = func(f *os.File) error {
				st, err := f.Stat()
				if err != nil {
					return err
				}
				if st.IsDir() == (which == "dir") {
					return errors.New("injected sync failure")
				}
				return f.Sync()
			}
			id := syncClientID(testXID)
			if k, _, err := v.getOrCreate(id, true); err == nil || k != nil {
				t.Fatalf("getOrCreate with a failing sync: %v", err)
			}
			if k, err := v.create(id); err == nil || k != nil {
				t.Fatalf("create with a failing sync: %v", err)
			}
			if has, _ := v.hasEntry(id); has {
				t.Error("the entry stayed in memory")
			}
			if _, err := os.Stat(c.Path + ".tmp"); !os.IsNotExist(err) {
				t.Errorf("the temp file is left: %v", err)
			}
			if which == "file" && !bytes.Equal(readFile(t, c.Path), before) {
				t.Error("vault.json changed though the temp file never reached the disk")
			}
			if fi, err := os.Stat(c.Path); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("vault.json mode: %v %v", fi, err)
			}
		})
	}
}

// The probe asks for rows whose Specifics begins with the magic, follows
// LastEvaluatedKey past pages with no match, and fails closed.
func TestProbeSealedRows(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	pages := []string{
		`{"Items":[],"Count":0,"LastEvaluatedKey":{"ClientID":{"S":"c"},"ID":{"S":"200"}}}`,
		`{"Items":[{"ID":{"S":"201"}}],"Count":1}`,
	}
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		bodies = append(bodies, m)
		n, code := len(bodies), status
		mu.Unlock()
		w.WriteHeader(code)
		if n <= len(pages) {
			_, _ = io.WriteString(w, pages[n-1])
		} else {
			_, _ = io.WriteString(w, `{"Items":[],"Count":0}`)
		}
	}))
	defer srv.Close()
	d := &dynamoClient{endpoint: srv.URL, host: strings.TrimPrefix(srv.URL, "http://"), region: "us-west-2",
		accessKey: "k", secretKey: "s", table: "t", http: srv.Client()}

	found, _, err := probeSealedRows(context.Background(), d, "c", nil)
	if err != nil || !found {
		t.Fatalf("found %v, %v; want a sealed row on the second page", found, err)
	}
	if len(bodies) != 2 || bodies[0]["ExclusiveStartKey"] != nil || bodies[1]["ExclusiveStartKey"] == nil {
		t.Fatalf("did not follow LastEvaluatedKey: %v", bodies)
	}
	b := bodies[0]
	vals, _ := b["ExpressionAttributeValues"].(map[string]any)
	m, _ := vals[":m"].(map[string]any)
	names, _ := b["ExpressionAttributeNames"].(map[string]any)
	if b["FilterExpression"] != "begins_with(#sp, :m)" || m["B"] != "AE5HUwE=" || names["#sp"] != "Specifics" || b["ProjectionExpression"] != "#id" {
		t.Errorf("query: %v", b)
	}

	if found, reached, err := probeSealedRows(context.Background(), d, "c", nil); err != nil || found || reached != nil {
		t.Errorf("no sealed rows: %v %s %v", found, reached, err)
	}
	from := json.RawMessage(`{"ClientID":{"S":"c"},"ID":{"S":"100"}}`)
	mu.Lock()
	status = http.StatusInternalServerError
	mu.Unlock()
	if _, reached, err := probeSealedRows(context.Background(), d, "c", from); err == nil || string(reached) != string(from) {
		t.Errorf("a failed query: %s %v; want an error and the cursor unchanged", reached, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, reached, err := probeSealedRows(ctx, d, "c", from); !errors.Is(err, errProbeOutOfTime) || string(reached) != string(from) {
		t.Errorf("a probe past its deadline: %s %v", reached, err)
	}
}

// fakeTable is one partition of pages in a fake DynamoDB. Page n (from 1)
// answers to an ExclusiveStartKey whose ID is "row-<n-1>", and carries
// LastEvaluatedKey "row-<n>" unless it is the last. A page in holdOnce does
// not answer the first time it is asked for, until the test ends.
type fakeTable struct {
	pages    int
	sealedOn int // the page with a sealed row; 0 for none
	holdOnce map[int]bool

	mu      sync.Mutex
	starts  []string // each Query's ExclusiveStartKey ID, "" for none
	asked   map[int]int
	release chan struct{}
	srv     *httptest.Server
}

func newFakeTable(t *testing.T, pages, sealedOn int, holdOnce ...int) *fakeTable {
	t.Helper()
	f := &fakeTable{pages: pages, sealedOn: sealedOn, holdOnce: map[int]bool{}, asked: map[int]int{}, release: make(chan struct{})}
	for _, p := range holdOnce {
		f.holdOnce[p] = true
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	t.Cleanup(func() { close(f.release) }) // runs first: lets held pages go so Close returns
	return f
}

func (f *fakeTable) serve(w http.ResponseWriter, r *http.Request) {
	var m struct {
		ExclusiveStartKey struct {
			ID struct{ S string }
		}
	}
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &m)
	start := m.ExclusiveStartKey.ID.S
	page := 1
	if start != "" {
		n, _ := strconv.Atoi(strings.TrimPrefix(start, "row-"))
		page = n + 1
	}
	f.mu.Lock()
	f.starts = append(f.starts, start)
	f.asked[page]++
	hold := f.holdOnce[page] && f.asked[page] == 1
	f.mu.Unlock()
	if hold {
		select {
		case <-f.release:
		case <-r.Context().Done():
		}
		return
	}
	out := map[string]any{"Items": []any{}}
	if page == f.sealedOn {
		out["Items"] = []any{map[string]any{"ID": map[string]string{"S": "sealed"}}}
	}
	if page < f.pages {
		out["LastEvaluatedKey"] = map[string]any{"ClientID": map[string]string{"S": "c"}, "ID": map[string]string{"S": "row-" + strconv.Itoa(page)}}
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeTable) client() *dynamoClient {
	return &dynamoClient{endpoint: f.srv.URL, host: strings.TrimPrefix(f.srv.URL, "http://"), region: "us-west-2",
		accessKey: "k", secretKey: "s", table: "t", http: f.srv.Client()}
}

// queries returns each Query's ExclusiveStartKey ID since the last call.
func (f *fakeTable) queries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.starts
	f.starts = nil
	return s
}

func (f *fakeTable) probe() probeFunc {
	d := f.client()
	return func(ctx context.Context, clientID string, from json.RawMessage) (bool, json.RawMessage, error) {
		return probeSealedRows(ctx, d, clientID, from)
	}
}

// An attempt out of time returns at its deadline though a Query is still in
// flight, with the last page it read in full; the next starts after it and
// asks for none of the pages before.
func TestProbeSealedRowsResumes(t *testing.T) {
	f := newFakeTable(t, 5, 0, 3)
	d := f.client()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	began := time.Now()
	found, reached, err := probeSealedRows(ctx, d, "c", nil)
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("the probe returned %v after it began, long past its deadline", took)
	}
	if !errors.Is(err, errProbeOutOfTime) || found {
		t.Fatalf("found %v, err %v; want out of time", found, err)
	}
	var k struct{ ID struct{ S string } }
	if json.Unmarshal(reached, &k) != nil || k.ID.S != "row-2" {
		t.Fatalf("reached %s; want page 2's LastEvaluatedKey", reached)
	}
	if q := f.queries(); strings.Join(q, ",") != ",row-1,row-2" {
		t.Errorf("first attempt asked for %q", q)
	}

	found, reached, err = probeSealedRows(context.Background(), d, "c", reached)
	if err != nil || found || reached != nil {
		t.Fatalf("resumed attempt: %v %s %v; want a clean end", found, reached, err)
	}
	if q := f.queries(); strings.Join(q, ",") != "row-2,row-3,row-4" {
		t.Errorf("the resumed attempt asked for %q; want it to start after page 2", q)
	}
}

// probeStep is a fake probe the test answers call by call.
type probeStep struct{ calls chan probeCall }

type probeCall struct {
	from  json.RawMessage
	reply chan probeResult
}

type probeResult struct {
	found   bool
	reached json.RawMessage
	err     error
}

func (p *probeStep) fn(_ context.Context, _ string, from json.RawMessage) (bool, json.RawMessage, error) {
	c := probeCall{from: from, reply: make(chan probeResult)}
	p.calls <- c
	r := <-c.reply
	return r.found, r.reached, r.err
}

// begin starts one probeSealed and returns its call and a channel closed
// when it has returned.
func (p *probeStep) begin(v *Vault, clientID string) (probeCall, chan struct{}) {
	done := make(chan struct{})
	go func() {
		_, _ = v.probeSealed(context.Background(), clientID)
		close(done)
	}()
	return <-p.calls, done
}

// run is one whole attempt: it checks where it started and answers res.
func (p *probeStep) run(t *testing.T, v *Vault, clientID, wantFrom string, res probeResult) {
	t.Helper()
	c, done := p.begin(v, clientID)
	if string(c.from) != wantFrom {
		t.Errorf("the attempt started from %q, want %q", c.from, wantFrom)
	}
	c.reply <- res
	<-done
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// newCursorVault is a ready vault with a probeStep and a clock already past
// vaultProbeSettle, so cursors are kept.
func newCursorVault(t *testing.T) (*Vault, *probeStep, *testClock) {
	t.Helper()
	p := &probeStep{calls: make(chan probeCall)}
	clock := &testClock{t: time.Now()}
	c := testVaultConfig(t.TempDir())
	c.Probe, c.Now = p.fn, clock.now
	v := mustReady(t, c)
	clock.set(clock.now().Add(vaultProbeSettle))
	return v, p, clock
}

var errOutOfTime = fmt.Errorf("fake: %w", errProbeOutOfTime)

// No cursor outlives what makes it unsafe: an entry made or destroyed, or
// the probe's end.
func TestProbeCursorDropped(t *testing.T) {
	id := syncClientID(testXID)
	k1, k2 := `{"ID":{"S":"row-1"}}`, `{"ID":{"S":"row-2"}}`
	steps := map[string]func(*testing.T, *Vault, *probeStep){
		"create": func(t *testing.T, v *Vault, _ *probeStep) {
			if _, err := v.create(id); err != nil {
				t.Fatal(err)
			}
		},
		"getOrCreate": func(t *testing.T, v *Vault, _ *probeStep) {
			if _, _, err := v.getOrCreate(id, true); err != nil {
				t.Fatal(err)
			}
		},
		"destroy with no entry": func(t *testing.T, v *Vault, _ *probeStep) {
			if err := v.Destroy(id); err != nil {
				t.Fatal(err)
			}
		},
		"a sealed row found": func(t *testing.T, v *Vault, p *probeStep) {
			p.run(t, v, id, k1, probeResult{found: true, reached: json.RawMessage(k1)})
		},
		"a clean end": func(t *testing.T, v *Vault, p *probeStep) {
			p.run(t, v, id, k1, probeResult{})
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			v, p, _ := newCursorVault(t)
			p.run(t, v, id, "", probeResult{reached: json.RawMessage(k1), err: errOutOfTime})
			step(t, v, p)
			v.mu.Lock()
			kept := v.resume[id] != nil
			v.mu.Unlock()
			if kept {
				t.Error("the cursor was kept")
			}
			p.run(t, v, id, "", probeResult{reached: json.RawMessage(k2), err: errOutOfTime})
		})
	}

	// A failed Query keeps the cursor as well as a time-out does, and a
	// cursor is the ClientID's own.
	v, p, _ := newCursorVault(t)
	p.run(t, v, id, "", probeResult{reached: json.RawMessage(k1), err: errors.New("query failed")})
	p.run(t, v, syncClientID("other"), "", probeResult{reached: json.RawMessage(k2), err: errOutOfTime})
	p.run(t, v, id, k1, probeResult{reached: json.RawMessage(k2), err: errOutOfTime})
	p.run(t, v, id, k2, probeResult{reached: json.RawMessage(k2), err: errOutOfTime})
}

// In the first vaultProbeSettle after the vault opens, an attempt starts
// from the beginning and keeps nothing.
func TestProbeCursorSettle(t *testing.T) {
	id := syncClientID(testXID)
	k1, k2 := `{"ID":{"S":"row-1"}}`, `{"ID":{"S":"row-2"}}`
	v, p, clock := newCursorVault(t)
	p.run(t, v, id, "", probeResult{reached: json.RawMessage(k1), err: errOutOfTime})

	// A restart: a new vault on the same file, opened now.
	c := testVaultConfig(filepath.Dir(v.path))
	c.Probe, c.Now = p.fn, clock.now
	v = mustReady(t, c)
	opened := clock.now()
	for _, after := range []time.Duration{0, time.Minute, vaultProbeSettle - time.Second} {
		clock.set(opened.Add(after))
		p.run(t, v, id, "", probeResult{reached: json.RawMessage(k2), err: errOutOfTime})
	}
	v.mu.Lock()
	n := len(v.resume)
	v.mu.Unlock()
	if n != 0 {
		t.Errorf("%d cursors kept inside the settle window", n)
	}
	clock.set(opened.Add(vaultProbeSettle))
	p.run(t, v, id, "", probeResult{reached: json.RawMessage(k2), err: errOutOfTime})
	p.run(t, v, id, k2, probeResult{err: errOutOfTime, reached: json.RawMessage(k2)})
}

// An attempt that finishes after the ClientID's entry was made and destroyed
// writes nothing back; of two attempts from the same cursor, the first to
// finish moves it and the second does not move it back.
func TestProbeCursorRaces(t *testing.T) {
	id := syncClientID(testXID)
	k1, k2, k3 := `{"ID":{"S":"row-1"}}`, `{"ID":{"S":"row-2"}}`, `{"ID":{"S":"row-3"}}`

	t.Run("entry made and destroyed meanwhile", func(t *testing.T) {
		v, p, _ := newCursorVault(t)
		p.run(t, v, id, "", probeResult{reached: json.RawMessage(k1), err: errOutOfTime})
		c, done := p.begin(v, id)
		if _, err := v.create(id); err != nil {
			t.Fatal(err)
		}
		if err := v.Destroy(id); err != nil {
			t.Fatal(err)
		}
		c.reply <- probeResult{reached: json.RawMessage(k2), err: errOutOfTime}
		<-done
		p.run(t, v, id, "", probeResult{err: errOutOfTime})
	})

	t.Run("two attempts from one cursor", func(t *testing.T) {
		v, p, _ := newCursorVault(t)
		p.run(t, v, id, "", probeResult{reached: json.RawMessage(k1), err: errOutOfTime})
		a, aDone := p.begin(v, id)
		b, bDone := p.begin(v, id)
		if string(a.from) != k1 || string(b.from) != k1 {
			t.Fatalf("started from %s and %s", a.from, b.from)
		}
		a.reply <- probeResult{reached: json.RawMessage(k3), err: errOutOfTime}
		<-aDone
		b.reply <- probeResult{reached: json.RawMessage(k2), err: errOutOfTime}
		<-bDone
		p.run(t, v, id, k3, probeResult{reached: json.RawMessage(k3), err: errOutOfTime})
	})
}

// One attempt fits inside go-sync's wait with 5 s to spare, and that wait
// inside the vault server's WriteTimeout (ADR 0016). go-sync's number is read
// from the patch it is set in.
func TestProbeTimeoutsInOrder(t *testing.T) {
	b, err := os.ReadFile("../gosync/0003-ngp-seal.patch")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\+\s*UnwrapTimeout\s*=\s*(\d+) \* time\.Second$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("the 0003 patch sets no UnwrapTimeout")
	}
	secs, _ := strconv.Atoi(string(m[1]))
	if wait := time.Duration(secs) * time.Second; wait != gosyncUnwrapWait {
		t.Errorf("go-sync waits %v, gosyncUnwrapWait says %v", wait, gosyncUnwrapWait)
	}
	if vaultProbeTimeout+5*time.Second > gosyncUnwrapWait {
		t.Errorf("vaultProbeTimeout %v leaves under 5 s of go-sync's %v", vaultProbeTimeout, gosyncUnwrapWait)
	}
	if gosyncUnwrapWait >= vaultWriteTimeout {
		t.Errorf("go-sync's %v is not under the vault server's WriteTimeout %v", gosyncUnwrapWait, vaultWriteTimeout)
	}
	if vaultProbeSettle <= unwrapMaxCache*time.Second || vaultProbeSettle <= 15*time.Minute {
		t.Errorf("vaultProbeSettle %v does not outlast go-sync's cache or a seal-idle run", vaultProbeSettle)
	}
}

// K (check 4): Get opens an existing entry and never makes one.
func TestVaultGetNeverCreates(t *testing.T) {
	c := testVaultConfig(t.TempDir())
	v := mustReady(t, c)
	id := syncClientID("viewer")
	before := readFile(t, c.Path)
	k, sealed, found, err := v.Get(id)
	if err != nil || found || sealed || k != nil {
		t.Fatalf("Get with no entry: %v %v %v", k != nil, found, err)
	}
	if !bytes.Equal(before, readFile(t, c.Path)) {
		t.Fatal("Get with no entry changed vault.json")
	}
	if _, err := v.create(id); err != nil {
		t.Fatalf("create after Get: %v", err)
	}
	want, _, err := v.getOrCreate(id, false)
	if err != nil {
		t.Fatal(err)
	}
	got, sealed, found, err := v.Get(id)
	if err != nil || !found || sealed || !bytes.Equal(got, want) {
		t.Fatalf("Get of an existing entry: %v %v %v", found, sealed, err)
	}
	// The entry's sealed mark comes back with its key.
	if err := v.markSealed(id); err != nil {
		t.Fatal(err)
	}
	if got, sealed, found, err := v.Get(id); err != nil || !found || !sealed || !bytes.Equal(got, want) {
		t.Fatalf("Get of a sealed entry: %v %v %v", found, sealed, err)
	}

	off := openVault(vaultConfig{Path: filepath.Join(t.TempDir(), vaultFileName)})
	if _, _, _, err := off.Get(id); !errors.Is(err, errVaultOff) {
		t.Fatalf("Get with the vault off: %v", err)
	}
	broken := mustReady(t, c)
	broken.mu.Lock()
	e := broken.file.Keys[id]
	e.Wrapped = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 60))
	broken.file.Keys[id] = e
	broken.mu.Unlock()
	if _, _, _, err := broken.Get(id); !errors.Is(err, errEntryBroken) {
		t.Fatalf("Get of an entry that does not open: %v", err)
	}
}
