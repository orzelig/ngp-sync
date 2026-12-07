package main

import (
	"bytes"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

// captureStdLog sends identity's log to a buffer for the rest of the test.
func captureStdLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

// revokeOne removes the device of refresh; revokeAll removes every device.
func (e *testEnv) revokeOne(refresh string) int {
	form := url.Values{"csrf": {e.app.csrfToken(testXID)}, "id": {hashToken(refresh)}}
	rec := e.postForm("/account/revoke", testBase, form, true)
	if loc := rec.Header().Get("Location"); rec.Code == http.StatusSeeOther && loc != "/account" {
		e.t.Fatalf("revoke redirected to %q", loc)
	}
	return rec.Code
}

func (e *testEnv) revokeAll() int {
	rec := e.postForm("/account/revoke-all", testBase, url.Values{"csrf": {e.app.csrfToken(testXID)}}, true)
	if loc := rec.Header().Get("Location"); rec.Code == http.StatusSeeOther && loc != "/account" {
		e.t.Fatalf("revoke-all redirected to %q", loc)
	}
	return rec.Code
}

// Removing a device, or every device, asks go-sync once to forget the
// account's cached keys, with the admin secret and the account's id.
func TestRevokeForgetsSyncKeys(t *testing.T) {
	e := newTestApp(t)
	s := e.withSyncAdmin(http.StatusOK)
	refresh, _ := e.seedDevices()

	if code := e.revokeOne(refresh); code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", code)
	}
	if code := e.revokeAll(); code != http.StatusSeeOther {
		t.Fatalf("revoke-all: %d", code)
	}
	calls := s.callList()
	if len(calls) != 2 {
		t.Fatalf("%d calls to go-sync, want 2: %+v", len(calls), calls)
	}
	for _, c := range calls {
		if c.Method != http.MethodPost || c.Path != "/admin/vault/forget" ||
			c.Auth != "Bearer "+testAdminSecret || c.Body != `{"account_id":"x:`+testXID+`"}` {
			t.Errorf("call %+v", c)
		}
	}
	if n := len(e.app.store.ListDevices(testXID)); n != 0 {
		t.Fatalf("%d devices left", n)
	}
}

// go-sync answering 500, or not answering at all, changes nothing for the
// person: the device is removed and the page redirects. The log names neither
// the admin secret nor the X id.
func TestRevokeStandsWhenForgetFails(t *testing.T) {
	for _, closed := range []bool{false, true} {
		e := newTestApp(t)
		s := e.withSyncAdmin(http.StatusInternalServerError)
		if closed {
			s.srv.Close()
		}
		buf := captureStdLog(t)
		refresh, _ := e.seedDevices()
		before := len(e.app.store.ListDevices(testXID))

		if code := e.revokeOne(refresh); code != http.StatusSeeOther {
			t.Fatalf("closed=%v revoke: %d", closed, code)
		}
		if n := len(e.app.store.ListDevices(testXID)); n != before-1 {
			t.Fatalf("closed=%v: %d devices, want %d", closed, n, before-1)
		}
		if code := e.revokeAll(); code != http.StatusSeeOther {
			t.Fatalf("closed=%v revoke-all: %d", closed, code)
		}
		if n := len(e.app.store.ListDevices(testXID)); n != 0 {
			t.Fatalf("closed=%v: %d devices left", closed, n)
		}
		logged := buf.String()
		if !strings.Contains(logged, "did not forget") {
			t.Errorf("closed=%v: the failure was not logged: %q", closed, logged)
		}
		if strings.Contains(logged, testAdminSecret) || strings.Contains(logged, testXID) {
			t.Errorf("closed=%v: the log names the secret or the X id: %q", closed, logged)
		}
	}
}

// With account deletion not configured, removing a device calls nothing.
func TestRevokeWithoutSyncAdmin(t *testing.T) {
	e := newTestApp(t)
	refresh, _ := e.seedDevices()
	if e.app.syncAdmin != nil {
		t.Fatal("test app has a sync admin client")
	}
	if code := e.revokeOne(refresh); code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", code)
	}
}

// The gosync service has the vault's URL and its internal secret, required,
// and neither the master key nor NGP_SEAL; only gosync-test turns sealing
// off, and it names no VAULT_ variable.
func TestGoSyncSealCompose(t *testing.T) {
	svc := composeServices(t)
	g, test := svc["gosync"], svc["gosync-test"]
	for _, want := range []string{"- VAULT_URL=http://identity-backend:8302\n", "- VAULT_INTERNAL_SECRET=${VAULT_INTERNAL_SECRET:?"} {
		if !strings.Contains(g, want) {
			t.Errorf("gosync's environment lacks %q", want)
		}
	}
	for _, banned := range []string{"VAULT_MASTER_KEY", "NGP_SEAL"} {
		if strings.Contains(g, banned) {
			t.Errorf("the gosync service names %s", banned)
		}
	}
	if !strings.Contains(test, "- NGP_SEAL=off\n") {
		t.Error("gosync-test does not set NGP_SEAL=off")
	}
	if strings.Contains(test, "VAULT_") {
		t.Error("gosync-test names a VAULT_ variable")
	}
	for name, text := range svc {
		if name != "gosync-test" && strings.Contains(text, "NGP_SEAL") {
			t.Errorf("the %s service names NGP_SEAL", name)
		}
	}
	df, err := os.ReadFile("../gosync/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)git apply --index /tmp/0002-ngp-account-delete.patch.*git apply --index /tmp/0003-ngp-seal.patch`).Match(df) {
		t.Error("gosync/Dockerfile does not apply 0003 after 0002")
	}
}

// go-sync is built at the pinned commit unless .env names another, never at a
// moving branch: compose's defaults, the Dockerfile's and .env.example's are
// the same commit. gosync starts after identity, whose vault every sync asks,
// and its Dockerfile cross-compiles, so the VM's image is never built there.
func TestGoSyncPinnedAndOrdered(t *testing.T) {
	env, err := os.ReadFile("../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^GO_SYNC_REF=([0-9a-f]{40})$`).FindSubmatch(env)
	if m == nil {
		t.Fatal(".env.example pins no 40-character GO_SYNC_REF")
	}
	pinned := string(m[1])
	svc := composeServices(t)
	for _, name := range []string{"gosync", "gosync-test"} {
		if !strings.Contains(svc[name], "GO_SYNC_REF: ${GO_SYNC_REF:-"+pinned+"}\n") {
			t.Errorf("the %s service does not default GO_SYNC_REF to %s", name, pinned)
		}
	}
	if !regexp.MustCompile(`(?s)depends_on:.*\n      identity:[ \t]*(#[^\n]*)?\n`).MatchString(svc["gosync"]) {
		t.Error("gosync does not depend on identity")
	}
	df, err := os.ReadFile("../gosync/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ARG GO_SYNC_REF=" + pinned + "\n",
		"FROM --platform=$BUILDPLATFORM ",
		`GOARCH="${TARGETARCH}"`,
	} {
		if !strings.Contains(string(df), want) {
			t.Errorf("gosync/Dockerfile lacks %q", want)
		}
	}
	if strings.Contains(string(df), "GO_SYNC_REF=master") {
		t.Error("gosync/Dockerfile defaults GO_SYNC_REF to master")
	}
}

// sealDocs is what this change wrote about sealing: ADR 0012, the runbook's
// go-sync section, and the README and AGENTS.md lines that name the patch or
// the seal.
func sealDocs(t *testing.T) map[string]string {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	out := map[string]string{
		"ADR 0012": read("../docs/adr/0012-go-sync-seals-in-a-datastore-wrapper-and-fails-closed.md"),
	}
	rb := read("../docs/runbooks/key-vault.md")
	i := strings.Index(rb, "\n## go-sync and the sealed rows")
	if i < 0 {
		t.Fatal("the runbook has no go-sync section")
	}
	section := rb[i+1:]
	if j := strings.Index(section[3:], "\n## "); j >= 0 {
		section = section[:j+3]
	}
	out["runbook"] = section
	for _, p := range []string{"../README.md", "../AGENTS.md"} {
		var lines []string
		for _, l := range strings.Split(read(p), "\n") {
			if strings.Contains(l, "0003") || strings.Contains(strings.ToLower(l), "seal") {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			t.Fatalf("%s says nothing about the seal", p)
		}
		out[p] = strings.Join(lines, "\n")
	}
	return out
}

// No text about the seal claims more than it does: the server holds the keys
// and can read synced data.
func TestSealDocsWording(t *testing.T) {
	banned := regexp.MustCompile(`(?i)end-to-end|\be2e\b|zero-knowledge|passphrase|at rest|cannot read|can't read|can’t read`)
	docs := sealDocs(t)
	for name, text := range docs {
		if m := banned.FindString(text); m != "" {
			t.Errorf("%s says %q", name, m)
		}
	}
	// A copy of the table shows ciphertext only for the rows sealed so far, and
	// the docs list what stays readable.
	overclaim := regexp.MustCompile(`(?i)shows\s+only\s+ciphertext\s+for\s+contents`)
	for name, text := range docs {
		if m := overclaim.FindString(text); m != "" {
			t.Errorf("%s says %q of every row", name, m)
		}
	}
	for _, want := range []string{"the rows sealed so far", "What such a copy still", "client-tag hashes"} {
		if !strings.Contains(strings.Join(strings.Fields(docs["runbook"]), " "), want) {
			t.Errorf("the runbook's go-sync section lacks %q", want)
		}
	}
	if !strings.Contains(docs["runbook"], "The server holds the keys and can read synced data.") {
		t.Error("the runbook's go-sync section does not say the server can read synced data")
	}
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(string(readme)), " "), "The server holds the keys and can read synced data.") {
		t.Error("README.md does not say the server can read synced data")
	}
}
