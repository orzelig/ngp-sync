package main

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Compose's two networks (ADR 0018, docs/runbooks/key-vault.md, "The
// networks"): Caddy reaches gosync:8295 and identity:8300 on edge; go-sync and
// identity reach each other, DynamoDB and Redis on backend, which Caddy is not
// on. The file is read as text, as the tests beside these do, so each
// service's networks: block keeps the long mapping form (edge:, backend: with
// aliases).

// serviceNetworks returns the networks a service's networks: block names, each
// with the text nested under it (its aliases).
func serviceNetworks(service string) map[string]string {
	out := map[string]string{}
	in, cur := false, ""
	for _, line := range strings.Split(service, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 4 {
			in = trimmed == "networks:"
			cur = ""
			continue
		}
		if !in {
			continue
		}
		if m := regexp.MustCompile(`^      ([a-z0-9_-]+):\s*$`).FindStringSubmatch(line); m != nil {
			cur = m[1]
			out[cur] += ""
			continue
		}
		if indent > 6 && cur != "" {
			out[cur] += trimmed + "\n"
		}
	}
	return out
}

func readCompose(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// topLevelNetworks returns the names under the file's top-level networks: key.
func topLevelNetworks(compose string) []string {
	var names []string
	in := false
	for _, line := range strings.Split(compose, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' {
			in = line == "networks:"
			continue
		}
		if m := regexp.MustCompile(`^  ([a-z0-9_-]+):`).FindStringSubmatch(line); in && m != nil {
			names = append(names, m[1])
		}
	}
	sort.Strings(names)
	return names
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Exactly edge and backend, neither internal; Caddy on edge only; go-sync and
// identity on both, with a backend-only alias each; the datastores on backend
// only; nothing but caddy, gosync and identity on edge.
func TestComposeNetworks(t *testing.T) {
	compose := readCompose(t)
	if got := strings.Join(topLevelNetworks(compose), ","); got != "backend,edge" {
		t.Errorf("top-level networks %q, want backend and edge", got)
	}
	if strings.Contains(compose, "internal: true") {
		t.Error("a network is internal: identity would lose its way to X")
	}
	svc := composeServices(t)
	want := map[string]string{
		"caddy":       "edge",
		"gosync":      "backend,edge",
		"identity":    "backend,edge",
		"dynamo":      "backend",
		"redis":       "backend",
		"dynamo-init": "backend",
	}
	for name, nets := range want {
		text, ok := svc[name]
		if !ok {
			t.Errorf("no %s service", name)
			continue
		}
		if got := strings.Join(keys(serviceNetworks(text)), ","); got != nets {
			t.Errorf("%s is on %q, want %q", name, got, nets)
		}
	}
	for name, text := range svc {
		if _, ok := serviceNetworks(text)["edge"]; ok && name != "caddy" && name != "gosync" && name != "identity" {
			t.Errorf("%s is on edge", name)
		}
	}
	for name, alias := range map[string]string{"gosync": "gosync-backend", "identity": "identity-backend"} {
		nets := serviceNetworks(svc[name])
		if !strings.Contains(nets["backend"], "aliases: ["+alias+"]") {
			t.Errorf("%s has no %s alias on backend: %q", name, alias, nets["backend"])
		}
		for other, text := range nets {
			if other != "backend" && strings.Contains(text, alias) {
				t.Errorf("%s's alias %s is on %s", name, alias, other)
			}
		}
	}
}

// The admin and vault listeners bind the backend-only aliases, and the two
// services name each other only by them.
func TestComposeInternalAddresses(t *testing.T) {
	compose := readCompose(t)
	svc := composeServices(t)
	for name, lines := range map[string][]string{
		"gosync":   {"- SYNC_ADMIN_ADDR=gosync-backend:8296\n", "- VAULT_URL=http://identity-backend:8302\n"},
		"identity": {"- VAULT_ADDR=identity-backend:8302\n", "- SYNC_ADMIN_URL=http://gosync-backend:8296\n"},
	} {
		for _, l := range lines {
			if !strings.Contains(svc[name], l) {
				t.Errorf("%s's environment lacks %q", name, strings.TrimSpace(l))
			}
		}
	}
	for _, old := range []string{"http://gosync:8296", "http://identity:8302"} {
		if strings.Contains(compose, old) {
			t.Errorf("docker-compose.yml still names %s, which resolves on edge too", old)
		}
	}
}

// composePorts returns every line of every ports: block, comments and
// trailing comments left out.
func composePorts(compose string) []string {
	var out []string
	indent := -1
	for _, line := range strings.Split(compose, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lead := len(line) - len(strings.TrimLeft(line, " "))
		if indent >= 0 && lead > indent {
			out = append(out, strings.Trim(strings.TrimPrefix(trimmed, "- "), `"' `))
			continue
		}
		indent = -1
		if strings.HasPrefix(trimmed, "ports:") {
			indent = lead
			if rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "ports:")); rest != "" {
				out = append(out, rest)
			}
		}
	}
	sort.Strings(out)
	return out
}

// No port is added or removed: the published set is the five there were.
func TestComposePublishedPortsUnchanged(t *testing.T) {
	want := []string{"127.0.0.1:8295:8295", "127.0.0.1:8300:8300", "127.0.0.1:8301:8301", "443:443", "80:80"}
	if got := composePorts(readCompose(t)); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("published ports %q, want %q", got, want)
	}
}

// Caddy drops NET_RAW, and proxies neither backend alias.
func TestComposeCaddyHardened(t *testing.T) {
	caddy := composeServices(t)["caddy"]
	if !regexp.MustCompile(`(?m)^    cap_drop:\s*\[\s*NET_RAW\s*\]\s*$`).MatchString(caddy) {
		t.Error("caddy does not set cap_drop: [NET_RAW]")
	}
	file, err := os.ReadFile("../caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"gosync-backend", "identity-backend"} {
		if strings.Contains(string(file), alias) {
			t.Errorf("the Caddyfile names %s", alias)
		}
	}
}

// The helpers read the shapes the compose file uses, and catch a stray port.
func TestComposeNetworkHelpers(t *testing.T) {
	svc := "    image: x\n    networks:\n      edge:\n      backend:\n        aliases: [x-backend]\n    ports:\n      - \"1:1\"\n"
	nets := serviceNetworks(svc)
	if strings.Join(keys(nets), ",") != "backend,edge" || nets["backend"] != "aliases: [x-backend]\n" || nets["edge"] != "" {
		t.Errorf("serviceNetworks: %q", nets)
	}
	if n := serviceNetworks("    image: x\n"); len(n) != 0 {
		t.Errorf("no networks: block gave %q", n)
	}
	compose := "services:\n  a:\n    ports:\n      - \"80:80\"   # web\n      # - \"9:9\"\n    networks:\n      edge:\n  b:\n    ports: [\"1:1\"]\nnetworks:\n  edge:\n  backend:\n"
	if got := strings.Join(composePorts(compose), ","); got != "80:80,[\"1:1\"]" {
		t.Errorf("composePorts: %q", got)
	}
	if got := strings.Join(topLevelNetworks(compose), ","); got != "backend,edge" {
		t.Errorf("topLevelNetworks: %q", got)
	}
}
