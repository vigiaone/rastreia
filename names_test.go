package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestChecksEnv: every command refuses the retired variables, a bare `rastreia` (a checker run
// on $RASTREIA_CONFIG) included; only the container's healthcheck skips the check.
func TestChecksEnv(t *testing.T) {
	for args, want := range map[string]bool{"": true, "-c x.yaml": true, "serve": true, "worker -c x": true, "user list": true,
		"config check x": true, "-healthcheck": false, "--healthcheck": false} {
		if got := checksEnv(strings.Fields(args)); got != want {
			t.Errorf("%q: %v, want %v", args, got, want)
		}
	}
}

// envOnly are rastreia's variables the panel still reads from the environment (decision 0015):
// places and fixed secrets. Everything else it asks for is a key of the file.
var envOnly = []string{"RASTREIA_LISTEN", "RASTREIA_DB", "RASTREIA_DATA", "RASTREIA_AUTH_DB", "RASTREIA_SECRET", "RASTREIA_AUTH_KEY"}

// TestOnlySettingsAndPlacesAsked: every RASTREIA_* name loadConfigFrom (with goweb's sign-in)
// asks for, for each provider type, is a key of the file or one of envOnly, so a goweb release
// that reads a new setting cannot quietly take it from the environment.
func TestOnlySettingsAndPlacesAsked(t *testing.T) {
	b, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	clearAppEnv(t)
	t.Setenv("RASTREIA_DATA", t.TempDir())
	t.Setenv("RASTREIA_SECRET", strings.Repeat("s", 32))
	t.Setenv("RASTREIA_AUTH_KEY", strings.Repeat("k", 32))
	t.Setenv("RASTREIA_CLIENT_SECRET", "client-secret")
	// the example sets every key; goweb takes roles_org (with Zitadel's project roles claim) or
	// org_roles_claim, not both: one oidc shape each
	oneOrg := bytes.Replace(b, []byte("roles_claim: groups"), []byte("roles_claim: \"urn:zitadel:iam:org:project:1:roles\""), 1)
	oneOrg = bytes.Replace(oneOrg, []byte("      org_roles_claim: urn:example:org_roles\n"), nil, 1)
	manyOrgs := bytes.Replace(b, []byte("      roles_org: \"1234\"\n"), nil, 1)
	for name, doc := range map[string][]byte{
		"local": b, "mastodon": b, "oidc": oneOrg, "oidc-orgs": manyOrgs,
	} {
		typ, _, _ := strings.Cut(name, "-")
		f, err := parseConfigFile("config.example.yaml", bytes.Replace(doc, []byte("type: local"), []byte("type: "+typ), 1))
		if err != nil {
			t.Fatal(err)
		}
		var asked []string
		get := f.over(os.Getenv)
		if _, err := loadConfigFrom(func(k string) string { asked = append(asked, k); return get(k) }); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, k := range asked {
			if _, isKey := keyOf(k); strings.HasPrefix(k, "RASTREIA_") && !isKey && !slices.Contains(envOnly, k) {
				t.Errorf("%s: %s is read from the environment: add a fileKeys entry or say why in envOnly", name, k)
			}
		}
	}
}

// TestDefaultDatabaseName: without RASTREIA_DB the SQLite file is still cve-watch.db, the
// name from before 0.17: an existing development database is found (decision 0015).
func TestDefaultDatabaseName(t *testing.T) {
	clearAppEnv(t)
	if envDB() != "cve-watch.db" {
		t.Fatal(envDB())
	}
	c, err := loadConfigFrom(panelView(t, map[string]string{"RASTREIA_DATA": ""}))
	if err != nil || c.db != "cve-watch.db" || c.data != "." {
		t.Fatalf("%v %s %s", err, c.db, c.data)
	}
}
